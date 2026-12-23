package sshagent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/pinremote"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

const (
	serial  = "12345678"
	cardPIN = "123456"
)

type fakeGPG struct {
	t       *testing.T
	signer  ssh.Signer
	handles *pinunlock.Handles

	mu       sync.Mutex
	unlocked bool
	missing  bool
	noTag    bool
	tries    int
	dialogs  int
	signs    int
	others   []byte
}

func (g *fakeGPG) set(f func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	f()
}

func (g *fakeGPG) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go g.conn(c)
	}
}

func (g *fakeGPG) conn(c net.Conn) {
	defer func() { _ = c.Close() }()
	handle := ""
	for {
		msg, err := readMessage(c)
		if err != nil {
			return
		}
		resp := failure
		switch msg[0] {
		case msgRequestIdentities:
			b := []byte{12, 0, 0, 0, 1}
			b = appendString(b, g.signer.PublicKey().Marshal())
			resp = appendString(b, []byte("cardno:12_345_678"))
		case msgExtension:
			r := reader{b: msg[1:]}
			name, k, v := string(r.str()), string(r.str()), string(r.str())
			g.mu.Lock()
			if name == extEnv && k == "PINENTRY_USER_DATA" && !g.noTag {
				handle, resp = strings.TrimPrefix(v, "gatekeeper:"), success
			}
			g.mu.Unlock()
		case msgSignRequest:
			resp = g.sign(handle, msg)
		default:
			g.set(func() { g.others = append(g.others, msg[0]) })
		}
		if writeMessage(c, resp) != nil {
			return
		}
	}
}

func (g *fakeGPG) sign(handle string, msg []byte) []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.signs++
	if g.missing {
		if handle == "" {
			g.dialogs++
		} else {
			g.handles.Answer(handle, pinunlock.EventConfirm, "")
		}
		return failure
	}
	if !g.unlocked {
		if handle == "" {
			g.dialogs++
			return failure
		}
		pin := g.handles.Answer(handle, pinunlock.EventGetPIN, serial)
		if pin == nil {
			return failure
		}
		if string(pin) != cardPIN {
			g.tries--
			return failure
		}
		g.unlocked = true
	}
	q, err := parseSign(msg)
	if err != nil {
		return failure
	}
	sig, err := g.signer.Sign(rand.Reader, q.data)
	if err != nil {
		return failure
	}
	return appendString([]byte{msgSignResponse}, ssh.Marshal(sig))
}

type fakePhone struct {
	mu      sync.Mutex
	calls   []pinremote.SSHCall
	reports []string
	used    []bool
	pin     string
	err     error
	gate    chan struct{}
}

func (p *fakePhone) UnlockSSH(ctx context.Context, c pinremote.SSHCall) ([]byte, string, error) {
	p.mu.Lock()
	p.calls = append(p.calls, c)
	pin, err, gate := p.pin, p.err, p.gate
	p.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}
	if err != nil {
		return nil, "req", err
	}
	return []byte(pin), "req", nil
}

func (p *fakePhone) Report(_, state string, used bool, _ int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reports = append(p.reports, state)
	p.used = append(p.used, used)
}

func (p *fakePhone) asked() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.calls)
}

type rig struct {
	t     *testing.T
	gpg   *fakeGPG
	phone *fakePhone
	sock  string
	svc   *Service
	srv   *Server

	mu     sync.Mutex
	caller Caller
	now    time.Time
	needs  []actions.Kind
	audit  []audit.Record
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func listen(t *testing.T, path string) net.Listener {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir, err := os.MkdirTemp("", "gk-ssh-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	h := pinunlock.NewHandles()
	r := &rig{
		t: t, gpg: &fakeGPG{t: t, signer: newSigner(t), handles: h, tries: 3}, phone: &fakePhone{pin: cardPIN},
		sock: filepath.Join(dir, "gk.sock"), caller: Caller{Name: "aoe session 0123456789abcdef", Agent: true}, now: time.Unix(1000, 0),
	}
	up := filepath.Join(dir, "gpg.sock")
	go r.gpg.serve(listen(t, up))
	r.svc = New(Options{
		Upstream: up, Handles: h, PIN: r.phone,
		Tries: func(context.Context, string) (int, error) {
			r.gpg.mu.Lock()
			defer r.gpg.mu.Unlock()
			return r.gpg.tries, nil
		},
		Need:       func(k actions.Kind) error { r.mu.Lock(); defer r.mu.Unlock(); r.needs = append(r.needs, k); return nil },
		Audit:      func(a audit.Record) { r.mu.Lock(); defer r.mu.Unlock(); r.audit = append(r.audit, a) },
		KnownHosts: []string{filepath.Join(dir, "known_hosts")},
		Caller:     func(int) Caller { r.mu.Lock(); defer r.mu.Unlock(); return r.caller },
		Now:        func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.now },
	})
	srv := NewServer(r.svc)
	r.srv = srv
	ln := listen(t, r.sock)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = ln.Close()
		srv.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return r
}

func (r *rig) service() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.caller = Caller{Name: "tunnel.service", Service: true}
}

func (r *rig) advance(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.now = r.now.Add(d)
}

func (r *rig) dial() net.Conn {
	r.t.Helper()
	c, err := net.Dial("unix", r.sock)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = c.Close() })
	return c
}

func authData(session string, user string, key ssh.PublicKey) []byte {
	b := appendString(nil, []byte(session))
	b = append(b, userauthMsg)
	for _, f := range []string{user, "ssh-connection", "publickey"} {
		b = appendString(b, []byte(f))
	}
	b = append(b, 1)
	b = appendString(b, []byte(key.Type()))
	return appendString(b, key.Marshal())
}

func bindMessage(t *testing.T, host ssh.Signer, session string, forwarded bool) []byte {
	t.Helper()
	sig, err := host.Sign(rand.Reader, []byte(session))
	if err != nil {
		t.Fatal(err)
	}
	b := appendString(nil, host.PublicKey().Marshal())
	b = appendString(b, []byte(session))
	b = appendString(b, ssh.Marshal(sig))
	if forwarded {
		return append(b, 1)
	}
	return append(b, 0)
}

func (r *rig) login() error {
	key := r.gpg.signer.PublicKey()
	data := authData("session-1", "git", key)
	sig, err := agent.NewClient(r.dial()).Sign(key, data)
	if err != nil {
		return err
	}
	return key.Verify(data, sig)
}

func TestListsKeysAndSignsWithoutThePhoneWhenUnlocked(t *testing.T) {
	r := newRig(t)
	r.gpg.set(func() { r.gpg.unlocked = true })
	keys, err := agent.NewClient(r.dial()).List()
	if err != nil || len(keys) != 1 || keys[0].Comment != "cardno:12_345_678" {
		t.Fatalf("keys %v %v", keys, err)
	}
	if err := r.login(); err != nil {
		t.Fatal(err)
	}
	if r.phone.asked() != 0 {
		t.Fatal("the phone was asked although the card is unlocked")
	}
}

func TestLockedCardAsksThePhoneAndSigns(t *testing.T) {
	r := newRig(t)
	host := newSigner(t)
	line := "git.example.com,192.0.2.1 " + string(ssh.MarshalAuthorizedKey(host.PublicKey()))
	if err := os.WriteFile(r.svc.o.KnownHosts[0], []byte("# a comment\n"+line), 0o600); err != nil {
		t.Fatal(err)
	}
	c := agent.NewClient(r.dial())
	if _, err := c.Extension(extSessionBind, bindMessage(t, host, "session-1", false)); err != nil {
		t.Fatal(err)
	}
	key := r.gpg.signer.PublicKey()
	data := authData("session-1", "git", key)
	sig, err := c.Sign(key, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := key.Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	want := pinremote.SSHCall{Serial: serial, Login: pinremote.SSHLogin{
		User: "git", Host: "git.example.com, 192.0.2.1", HostKey: ssh.FingerprintSHA256(host.PublicKey()),
		Key: ssh.FingerprintSHA256(key), Caller: "aoe session 0123456789abcdef",
	}}
	if len(r.phone.calls) != 1 || r.phone.calls[0] != want {
		t.Fatalf("calls %+v", r.phone.calls)
	}
	if len(r.phone.reports) != 1 || r.phone.reports[0] != pinremote.StateUnlocked || !r.phone.used[0] || r.gpg.dialogs != 0 {
		t.Fatalf("reports %v used %v dialogs %d", r.phone.reports, r.phone.used, r.gpg.dialogs)
	}
}

func TestAPINTheCardNeverSawIsReportedAsUnused(t *testing.T) {
	r := newRig(t)
	gate := make(chan struct{})
	r.phone.gate, r.phone.pin = gate, "999999"
	done := make(chan error, 1)
	go func() { done <- r.login() }()
	r.waitAsked(1)
	r.gpg.set(func() { r.gpg.unlocked = true })
	close(gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(r.phone.reports) != 1 || r.phone.reports[0] != pinremote.StateUnlocked || r.phone.used[0] {
		t.Fatalf("reports %v used %v", r.phone.reports, r.phone.used)
	}
}

func TestABindingForAnotherSessionDoesNotNameTheHost(t *testing.T) {
	r := newRig(t)
	host := newSigner(t)
	line := "git.example.com " + string(ssh.MarshalAuthorizedKey(host.PublicKey()))
	if err := os.WriteFile(r.svc.o.KnownHosts[0], []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	c := agent.NewClient(r.dial())
	if _, err := c.Extension(extSessionBind, bindMessage(t, host, "other-session", false)); err != nil {
		t.Fatal(err)
	}
	key := r.gpg.signer.PublicKey()
	if _, err := c.Sign(key, authData("session-1", "git", key)); err != nil {
		t.Fatal(err)
	}
	if l := r.phone.calls[0].Login; l.Host != "" || l.HostKey != "" {
		t.Fatalf("login %+v", l)
	}
}

func TestABindingWithAWrongSignatureIsRefused(t *testing.T) {
	r := newRig(t)
	host := newSigner(t)
	b := bindMessage(t, host, "session-1", false)
	other := bindMessage(t, newSigner(t), "session-1", false)
	copy(b, other[:4+len(host.PublicKey().Marshal())])
	if _, err := agent.NewClient(r.dial()).Extension(extSessionBind, b); err == nil {
		t.Fatal("a binding not signed by its host key was accepted")
	}
}

func TestAForwardedConnectionNeverAsksForThePIN(t *testing.T) {
	r := newRig(t)
	c := agent.NewClient(r.dial())
	if _, err := c.Extension(extSessionBind, bindMessage(t, newSigner(t), "hop", true)); err != nil {
		t.Fatal(err)
	}
	key := r.gpg.signer.PublicKey()
	if _, err := c.Sign(key, authData("session-1", "git", key)); err == nil {
		t.Fatal("signed")
	}
	if r.phone.asked() != 0 || r.gpg.dialogs != 0 {
		t.Fatalf("asked %d dialogs %d", r.phone.asked(), r.gpg.dialogs)
	}
	r.gpg.set(func() { r.gpg.unlocked = true })
	if _, err := c.Sign(key, authData("session-1", "git", key)); err != nil {
		t.Fatalf("an unlocked card still serves forwarded connections: %v", err)
	}
}

func TestARejectedBindingNeverAsksForThePIN(t *testing.T) {
	r := newRig(t)
	c := agent.NewClient(r.dial())
	if _, err := c.Extension(extSessionBind, []byte("garbage")); err == nil {
		t.Fatal("bound")
	}
	key := r.gpg.signer.PublicKey()
	if _, err := c.Sign(key, authData("session-1", "git", key)); err == nil {
		t.Fatal("signed")
	}
	if r.phone.asked() != 0 || r.gpg.dialogs != 0 {
		t.Fatalf("asked %d dialogs %d", r.phone.asked(), r.gpg.dialogs)
	}
}

func TestAForwardedConnectionNeverNotifiesOrOpensADialog(t *testing.T) {
	for name, set := range map[string]func(*fakeGPG){
		"card missing": func(g *fakeGPG) { g.missing = true },
		"no extension": func(g *fakeGPG) { g.noTag = true },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.gpg.set(func() { set(r.gpg) })
			c := agent.NewClient(r.dial())
			if _, err := c.Extension(extSessionBind, bindMessage(t, newSigner(t), "hop", true)); err != nil {
				t.Fatal(err)
			}
			key := r.gpg.signer.PublicKey()
			if _, err := c.Sign(key, authData("session-1", "git", key)); err == nil {
				t.Fatal("signed")
			}
			if len(r.needs) != 0 || r.gpg.dialogs != 0 || r.phone.asked() != 0 {
				t.Fatalf("needs %v dialogs %d asked %d", r.needs, r.gpg.dialogs, r.phone.asked())
			}
		})
	}
}

func TestAServiceOpensNoDialogWithoutTheExtension(t *testing.T) {
	r := newRig(t)
	r.service()
	r.gpg.set(func() { r.gpg.noTag = true })
	if err := r.login(); err == nil || r.gpg.dialogs != 0 {
		t.Fatalf("err %v dialogs %d", err, r.gpg.dialogs)
	}
}

func TestAClientThatLeftFreesItsSlot(t *testing.T) {
	r := newRig(t)
	r.phone.gate = make(chan struct{})
	defer close(r.phone.gate)
	key := r.gpg.signer.PublicKey()
	for range maxPerCaller + 4 {
		c := r.dial()
		r.gpg.mu.Lock()
		before := r.gpg.signs
		r.gpg.mu.Unlock()
		go func() { _, _ = agent.NewClient(c).Sign(key, authData("session-1", "git", key)) }()
		r.waitSigns(before + 1)
		_ = c.Close()
		r.waitConns(0)
	}
}

func (r *rig) waitConns(n int) {
	r.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r.srv.mu.Lock()
		got := len(r.srv.conns)
		r.srv.mu.Unlock()
		if got == n {
			return
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("%d connections, want %d", got, n)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestOneCallerCannotTakeEveryConnection(t *testing.T) {
	r := newRig(t)
	for range maxPerCaller {
		if _, err := agent.NewClient(r.dial()).List(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := agent.NewClient(r.dial()).List(); err == nil {
		t.Fatal("over the limit")
	}
	r.service()
	if _, err := agent.NewClient(r.dial()).List(); err != nil {
		t.Fatalf("another caller is locked out: %v", err)
	}
}

func TestAServiceThatHungUpStillGoesQuiet(t *testing.T) {
	r := newRig(t)
	r.service()
	r.phone.gate, r.phone.err = make(chan struct{}), pinremote.ErrTimeout
	c := r.dial()
	key := r.gpg.signer.PublicKey()
	go func() { _, _ = agent.NewClient(c).Sign(key, authData("session-1", "git", key)) }()
	r.waitAsked(1)
	_ = c.Close()
	r.waitConns(0)
	close(r.phone.gate)
	deadline := time.Now().Add(5 * time.Second)
	for !r.svc.isQuiet(quietPIN + "tunnel.service") {
		if time.Now().After(deadline) {
			t.Fatal("not quiet after the timeout")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDisabledAtRuntimeDoesNotAskThePhone(t *testing.T) {
	r := newRig(t)
	r.svc.o.Enabled = func() bool { return false }
	if _, err := r.svc.unlock(pinremote.SSHCall{}, nil); !errors.Is(err, pinremote.ErrNotApplicable) || !strings.Contains(err.Error(), "phone signing is off") {
		t.Fatalf("%v", err)
	}
	r.svc.o.Enabled = func() bool { return false }
	_ = r.login()
	if r.phone.asked() != 0 || r.gpg.dialogs != 0 {
		t.Fatalf("asked %d dialogs %d", r.phone.asked(), r.gpg.dialogs)
	}
}

func TestQuietGroups(t *testing.T) {
	for name, want := range map[string]string{
		"tunnel.service": "tunnel.service", "sync@a.service": "sync@*.service", "run-u42.service": "run-*.service",
		"run-r0123456789abcdef0123456789abcdef.service": "run-*.service", "run-p12-i34.service": "run-*.service", "run-backup.service": "run-backup.service",
	} {
		if got := (Caller{Name: name, Service: true}).group(); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

func TestWrongPINIsReportedAndFails(t *testing.T) {
	r := newRig(t)
	r.phone.pin = "999999"
	if err := r.login(); err == nil {
		t.Fatal("signed")
	}
	if len(r.phone.reports) != 1 || r.phone.reports[0] != pinremote.StateWrongPIN || r.gpg.tries != 2 {
		t.Fatalf("reports %v tries %d", r.phone.reports, r.gpg.tries)
	}
}

func TestThePINIsNotUsedWithOneTryLeft(t *testing.T) {
	r := newRig(t)
	r.gpg.tries = 1
	if err := r.login(); err == nil {
		t.Fatal("signed")
	}
	if len(r.phone.reports) != 1 || r.phone.reports[0] != pinremote.StateFailed || r.gpg.signs != 1 {
		t.Fatalf("reports %v signs %d", r.phone.reports, r.gpg.signs)
	}
}

func (r *rig) waitAsked(n int) {
	r.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for r.phone.asked() < n {
		if time.Now().After(deadline) {
			r.t.Fatalf("asked %d times, want %d", r.phone.asked(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

func (r *rig) waitSigns(n int) {
	r.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r.gpg.mu.Lock()
		got := r.gpg.signs
		r.gpg.mu.Unlock()
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("%d signatures tried, want %d", got, n)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestParallelLoginsShareOneRequest(t *testing.T) {
	r := newRig(t)
	r.phone.gate = make(chan struct{})
	errs := make(chan error, 3)
	for range 3 {
		go func() { errs <- r.login() }()
	}
	r.waitAsked(1)
	r.waitSigns(3)
	close(r.phone.gate)
	for range 3 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if n := r.phone.asked(); n != 1 {
		t.Fatalf("asked %d times", n)
	}
}

func TestThePINStillUnlocksAfterTheClientLeft(t *testing.T) {
	r := newRig(t)
	r.phone.gate = make(chan struct{})
	c := r.dial()
	key := r.gpg.signer.PublicKey()
	go func() { _, _ = agent.NewClient(c).Sign(key, authData("session-1", "git", key)) }()
	r.waitAsked(1)
	_ = c.Close()
	close(r.phone.gate)
	r.waitSigns(2)
	if err := r.login(); err != nil {
		t.Fatal(err)
	}
	if n := r.phone.asked(); n != 1 {
		t.Fatalf("asked %d times", n)
	}
}

func TestAServiceAsksOnceThenStaysQuietForAnHour(t *testing.T) {
	r := newRig(t)
	r.service()
	r.phone.err = pinremote.ErrTimeout
	for range 3 {
		if err := r.login(); err == nil {
			t.Fatal("signed")
		}
	}
	if n := r.phone.asked(); n != 1 {
		t.Fatalf("asked %d times", n)
	}
	r.advance(QuietFor - time.Second)
	_ = r.login()
	if n := r.phone.asked(); n != 1 {
		t.Fatalf("asked %d times before the hour was over", n)
	}
	r.advance(time.Second)
	_ = r.login()
	if n := r.phone.asked(); n != 2 {
		t.Fatalf("asked %d times after the hour", n)
	}
	if r.gpg.dialogs != 0 {
		t.Fatal("a service opened the laptop dialog")
	}
}

func TestAServiceMayAskAgainOnceTheCardWasUnlocked(t *testing.T) {
	r := newRig(t)
	r.service()
	r.phone.err = pinremote.ErrRefused
	_ = r.login()
	r.gpg.set(func() { r.gpg.unlocked = true })
	if err := r.login(); err != nil {
		t.Fatalf("quiet services still sign with an unlocked card: %v", err)
	}
	r.gpg.set(func() { r.gpg.unlocked = false })
	_ = r.login()
	if n := r.phone.asked(); n != 2 {
		t.Fatalf("asked %d times", n)
	}
}

func TestASessionIsAskedAgainAfterATimeout(t *testing.T) {
	r := newRig(t)
	r.phone.err = pinremote.ErrTimeout
	_ = r.login()
	r.phone.err = nil
	if err := r.login(); err != nil {
		t.Fatal(err)
	}
}

func TestWithoutAReachablePhone(t *testing.T) {
	r := newRig(t)
	r.phone.err = pinremote.ErrNotApplicable
	if err := r.login(); err == nil {
		t.Fatal("signed")
	}
	if r.gpg.dialogs != 0 || len(r.needs) != 1 || r.needs[0] != actions.PINNeeded {
		t.Fatalf("a session never gets the laptop dialog: dialogs %d needs %v", r.gpg.dialogs, r.needs)
	}
	_ = r.login()
	if len(r.needs) != 2 {
		t.Fatalf("a session is asked again every time: needs %v", r.needs)
	}
	r.service()
	_ = r.login()
	_ = r.login()
	if r.gpg.dialogs != 0 || len(r.needs) != 3 {
		t.Fatalf("a service notifies once and opens no dialog: dialogs %d needs %v", r.gpg.dialogs, r.needs)
	}
	r.phone.err = nil
	if err := r.login(); err != nil {
		t.Fatalf("the phone is asked as soon as it is reachable: %v", err)
	}
}

func TestABusyCardFailsWithoutADialog(t *testing.T) {
	r := newRig(t)
	r.phone.err = pinremote.ErrBusy
	if err := r.login(); err == nil || r.gpg.dialogs != 0 {
		t.Fatalf("err %v dialogs %d", err, r.gpg.dialogs)
	}
}

func TestMissingCardNotifies(t *testing.T) {
	r := newRig(t)
	r.gpg.set(func() { r.gpg.missing = true })
	r.service()
	_ = r.login()
	_ = r.login()
	if len(r.needs) != 1 || r.needs[0] != actions.CardMissing || r.gpg.dialogs != 0 || r.phone.asked() != 0 {
		t.Fatalf("needs %v dialogs %d asked %d", r.needs, r.gpg.dialogs, r.phone.asked())
	}
	r.gpg.set(func() { r.gpg.missing = false })
	if err := r.login(); err != nil {
		t.Fatalf("a missing card does not silence the PIN request: %v", err)
	}
}

func TestDataThatIsNoLoginNeverOpensADialogForAnAgent(t *testing.T) {
	r := newRig(t)
	key := r.gpg.signer.PublicKey()
	for i, become := range []func(){func() {}, r.service} {
		become()
		if _, err := agent.NewClient(r.dial()).Sign(key, []byte("SSHSIG something")); err == nil {
			t.Fatal("signed")
		}
		if r.gpg.dialogs != 0 || r.phone.asked() != 0 || len(r.needs) != i+1 {
			t.Fatalf("dialogs %d asked %d needs %v", r.gpg.dialogs, r.phone.asked(), r.needs)
		}
	}
}

func TestAnAgentIsRefusedWithoutTheExtension(t *testing.T) {
	r := newRig(t)
	r.gpg.set(func() { r.gpg.noTag = true })
	if err := r.login(); err == nil || r.gpg.dialogs != 0 || r.gpg.signs != 0 {
		t.Fatalf("err %v dialogs %d signs %d", err, r.gpg.dialogs, r.gpg.signs)
	}
}

func TestOnlyListingAndSigningReachTheAgent(t *testing.T) {
	r := newRig(t)
	c := agent.NewClient(r.dial())
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := c.Add(agent.AddedKey{PrivateKey: priv}); err == nil {
		t.Error("add")
	}
	if err := c.RemoveAll(); err == nil {
		t.Error("remove all")
	}
	if err := c.Lock([]byte("x")); err == nil {
		t.Error("lock")
	}
	if _, err := c.Extension(extEnv, nil); err == nil {
		t.Error("env extension")
	}
	if len(r.gpg.others) != 0 {
		t.Fatalf("reached the agent: %v", r.gpg.others)
	}
}

func TestStopEndsAWaitingRequest(t *testing.T) {
	r := newRig(t)
	r.phone.gate = make(chan struct{})
	errs := make(chan error, 1)
	go func() { errs <- r.login() }()
	r.waitAsked(1)
	r.svc.Stop()
	if err := <-errs; err == nil {
		t.Fatal("signed")
	}
	if err := r.login(); err == nil {
		t.Fatal("signed after stop")
	}
}

func TestReadMessageBounds(t *testing.T) {
	for name, in := range map[string]string{"empty": "\x00\x00\x00\x00", "huge": "\x7f\xff\xff\xff", "short": "\x00\x00\x00\x05ab"} {
		if _, err := readMessage(strings.NewReader(in)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := readMessage(strings.NewReader("\x7f\xff\xff\xff")); !errors.Is(err, errMalformed) {
		t.Errorf("huge: %v", err)
	}
}

func TestYourOwnProgramsGetTheLaptopDialog(t *testing.T) {
	r := newRig(t)
	r.mu.Lock()
	r.caller = Caller{Name: "app-terminal.scope"}
	r.mu.Unlock()
	_ = r.login()
	if r.phone.asked() != 0 || r.gpg.dialogs != 1 || len(r.needs) != 0 {
		t.Fatalf("asked %d dialogs %d needs %v", r.phone.asked(), r.gpg.dialogs, r.needs)
	}
	r.gpg.set(func() { r.gpg.unlocked = true })
	if err := r.login(); err != nil {
		t.Fatal(err)
	}
}

func TestCallerKnowsAgentsWithoutASessionUnit(t *testing.T) {
	const own = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-terminal.scope\n"
	if got := callerFrom([]string{"CLAUDECODE=1"}, own); got != (Caller{Name: "app-terminal.scope", Agent: true}) {
		t.Errorf("marker: %+v", got)
	}
	if got := callerFrom([]string{"AOE_SESSION_ID=x"}, ""); got != (Caller{Name: unknownCaller, Agent: true}) {
		t.Errorf("no cgroup: %+v", got)
	}
}

func TestCallerFromCgroup(t *testing.T) {
	const base = "0::/user.slice/user-1000.slice/user@1000.service/"
	for in, want := range map[string]Caller{
		base + "background.slice/background-aoe.slice/background-aoe-main.slice/background-aoe-main-0123456789abcdef.slice/aoe-session-0123456789abcdef-x-1-y.scope\n": {Name: "aoe session 0123456789abcdef", Agent: true},
		base + "background.slice/background-aoe.slice/background-aoe-main.slice/background-aoe-main-0123456789abcdef.slice/agent-host-build.service\n":                 {Name: "aoe session 0123456789abcdef", Agent: true},
		base + "app.slice/aoe-session-0123456789abcdef-x.scope\n":   {Name: "aoe session 0123456789abcdef", Agent: true},
		base + "agent.slice/agent-0123456789abcdef-build.service\n": {Name: "aoe session 0123456789abcdef", Agent: true},
		base + "app.slice/tunnel.service\n":                         {Name: "tunnel.service", Service: true},
		base + "app.slice/tunnel.service/sub\n":                     {Name: "tunnel.service", Service: true},
		base + "app.slice/app-terminal.scope\n":                     {Name: "app-terminal.scope"},
		base:                                                        {Name: unknownCaller},
		"":                                                          {Name: unknownCaller},
	} {
		if got := callerFrom(nil, in); got != want {
			t.Errorf("%q: %+v, want %+v", in, got, want)
		}
	}
}
