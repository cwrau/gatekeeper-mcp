package browserrelay

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/agentid"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
)

type fakeProcs struct {
	mu       sync.Mutex
	owner    Owner
	ownerErr error
	ports    map[int]netip.AddrPort
	exited   chan struct{}
	watching int
}

func (p *fakeProcs) Owner(int) (Owner, error) { return p.owner, p.ownerErr }

func (p *fakeProcs) Listening(_ Owner, port int) (netip.AddrPort, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ap, ok := p.ports[port]; ok {
		return ap, nil
	}
	return netip.AddrPort{}, ErrPortNotHeld
}

func (p *fakeProcs) Watch(Owner) (<-chan struct{}, func(), error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.watching++
	return p.exited, func() {}, nil
}

func (p *fakeProcs) exit() {
	p.mu.Lock()
	defer p.mu.Unlock()
	close(p.exited)
	p.exited = make(chan struct{})
}

func (p *fakeProcs) release(port int) {
	p.mu.Lock()
	delete(p.ports, port)
	p.mu.Unlock()
}

type toolServer struct {
	addr netip.AddrPort
	port int
	hits chan string
}

func newToolServer(t *testing.T) *toolServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ts := &toolServer{addr: ln.Addr().(*net.TCPAddr).AddrPort(), hits: make(chan string, 8)}
	ts.port = int(ts.addr.Port())
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ts.hits <- r.URL.String()
		if r.URL.RawQuery == "" {
			http.Redirect(w, r, authURLFor(ts.port), http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ts
}

func authURLFor(port int) string {
	return issuer + "/auth?" + url.Values{
		"client_id": {"kubernetes"}, "response_type": {"code"}, "state": {"st4te"},
		"redirect_uri":   {"http://localhost:" + strconv.Itoa(port)},
		"code_challenge": {"c"}, "code_challenge_method": {"S256"},
	}.Encode()
}

type unit struct {
	relay  *Relay
	procs  *fakeProcs
	log    *fakeLog
	notes  chan approval.Notification
	audit  *fakeAudit
	opener *fakeOpener
	now    time.Time
	mu     sync.Mutex
	tool   *toolServer
}

func newUnit(t *testing.T) *unit {
	t.Helper()
	u := &unit{log: newFakeLog(), notes: make(chan approval.Notification, 16), audit: &fakeAudit{}, opener: &fakeOpener{}, now: time.Now()}
	u.tool = newToolServer(t)
	u.procs = &fakeProcs{owner: Owner{PID: 4242, Name: "kubectl-oidc_login"}, ports: map[int]netip.AddrPort{u.tool.port: u.tool.addr}, exited: make(chan struct{})}
	reg := actions.New(u.log, fakeNotifier{u.notes}, nil)
	t.Cleanup(func() { _ = reg.Stop() })
	u.relay = New(Options{
		Settings: func() Settings { return Settings{Origins: []string{issuer}, Opener: []string{"open-it"}} },
		Actions:  reg, Audit: u.audit, Procs: u.procs, Open: u.opener.open,
		Now: func() time.Time { u.mu.Lock(); defer u.mu.Unlock(); return u.now },
	})
	t.Cleanup(u.relay.Stop)
	return u
}

func (u *unit) advance(d time.Duration) {
	u.mu.Lock()
	u.now = u.now.Add(d)
	u.mu.Unlock()
}

func (u *unit) waitOpen(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c := u.opener.calls(); len(c) >= n {
			return c
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected %d local opens, got %v", n, u.opener.calls())
	return nil
}

func (u *unit) start() string { return "http://localhost:" + strconv.Itoa(u.tool.port) + "/" }

func TestCaptureRelayFromLoopbackStart(t *testing.T) {
	u := newUnit(t)
	if !u.relay.Capture(1, u.start()) {
		t.Fatal("not handled")
	}
	q := u.relay.Queue()
	if len(q) != 1 || !q[0].Relay || q[0].LoginURL != authURLFor(u.tool.port) || q[0].Tool != "kubectl-oidc_login" || q[0].CallbackPort != u.tool.port {
		t.Fatalf("queue: %+v", q)
	}
	if got := u.waitOpen(t, 1); got[0] != "open-it "+u.start() {
		t.Fatalf("opened %v", got)
	}
	if hit := <-u.tool.hits; hit != "/" {
		t.Fatalf("resolution GET was %q", hit)
	}
}

func TestCaptureRefusedOriginOpensLocallyOnly(t *testing.T) {
	u := newUnit(t)
	raw := strings.Replace(authURLFor(u.tool.port), "issuer.example.com", "evil.example.com", 1)
	if !u.relay.Capture(1, raw) {
		t.Fatal("refused URLs are still opened locally")
	}
	if len(u.relay.Queue()) != 0 {
		t.Fatal("refused URL queued")
	}
	if got := u.waitOpen(t, 1); got[0] != "open-it "+raw {
		t.Fatalf("opened %v", got)
	}
	select {
	case n := <-u.notes:
		t.Fatalf("notified for a refused URL: %+v", n)
	default:
	}
	if d := u.audit.decisions(); len(d) != 1 || !strings.HasPrefix(d[0], "refused:") {
		t.Fatalf("audit: %v", d)
	}
}

func TestCaptureNonHTTPNotHandled(t *testing.T) {
	u := newUnit(t)
	for _, raw := range []string{"file:///etc/passwd", "-x", "mailto:x@example.com"} {
		if u.relay.Capture(1, raw) {
			t.Fatalf("%q handled", raw)
		}
	}
	if len(u.opener.calls()) != 0 {
		t.Fatal("non-http URL opened")
	}
}

func TestCaptureLoopbackStartNeedsPortOwner(t *testing.T) {
	u := newUnit(t)
	u.procs.release(u.tool.port)
	u.relay.Capture(1, u.start())
	if len(u.relay.Queue()) != 0 {
		t.Fatal("queued without port owner")
	}
	select {
	case hit := <-u.tool.hits:
		t.Fatalf("GET sent to a port the tool does not hold: %q", hit)
	default:
	}
}

func TestCaptureLoopbackStartNeedsToolAncestor(t *testing.T) {
	u := newUnit(t)
	u.procs.ownerErr = ErrNoOwner
	u.relay.Capture(1, u.start())
	if len(u.relay.Queue()) != 0 {
		t.Fatal("queued without owner")
	}
}

func TestCaptureDirectURLWithoutOwnerIsOpenOnly(t *testing.T) {
	u := newUnit(t)
	u.procs.ownerErr = ErrNoOwner
	u.relay.Capture(1, authURLFor(u.tool.port))
	q := u.relay.Queue()
	if len(q) != 1 || q[0].Relay || q[0].Tool != unknownTool || q[0].State != "" {
		t.Fatalf("queue: %+v", q)
	}
	if _, err := u.relay.Deliver(context.Background(), q[0].ID, "http://localhost:"+strconv.Itoa(u.tool.port)+"/?code=x&state=st4te"); !errors.Is(err, ErrNotRelay) {
		t.Fatalf("deliver: %v", err)
	}
}

func TestCaptureRedirectPortMustBeOwned(t *testing.T) {
	u := newUnit(t)
	u.relay.Capture(1, authURLFor(u.tool.port+1))
	if len(u.relay.Queue()) != 0 {
		t.Fatal("queued with a foreign redirect port")
	}
}

func TestCaptureDeviceCode(t *testing.T) {
	u := newUnit(t)
	raw := issuer + "/device?user_code=WXYZ-1234"
	u.relay.Capture(1, raw)
	q := u.relay.Queue()
	if len(q) != 1 || q[0].Kind != "device_code" || q[0].Relay || q[0].LoginURL != raw {
		t.Fatalf("queue: %+v", q)
	}
	n := <-u.notes
	if n.Action != "device_code" || strings.Contains(n.Summary, "WXYZ") || n.Summary != "kubectl-oidc_login needs a device login at issuer.example.com" {
		t.Fatalf("notification: %+v", n)
	}
}

func TestCaptureReplacesOlder(t *testing.T) {
	u := newUnit(t)
	u.relay.Capture(1, authURLFor(u.tool.port))
	first := u.relay.Queue()[0].ID
	<-u.notes
	u.relay.Capture(1, authURLFor(u.tool.port))
	q := u.relay.Queue()
	if len(q) != 1 || q[0].ID == first {
		t.Fatalf("queue: %+v", q)
	}
	if d := <-u.log.done; d != [2]string{first, "replaced"} {
		t.Fatalf("done: %v", d)
	}
}

func TestOwnerExitWithoutRelayClosesAsExited(t *testing.T) {
	u := newUnit(t)
	u.relay.Capture(1, authURLFor(u.tool.port))
	id := u.relay.Queue()[0].ID
	u.procs.exit()
	if d := <-u.log.done; d != [2]string{id, "exited"} {
		t.Fatalf("done: %v", d)
	}
	if len(u.relay.Queue()) != 0 {
		t.Fatal("queue not empty")
	}
}

func TestOwnerExitAfterRelayClosesAsDone(t *testing.T) {
	u := newUnit(t)
	u.relay.Capture(1, authURLFor(u.tool.port))
	id := u.relay.Queue()[0].ID
	if _, err := u.relay.Deliver(context.Background(), id, "http://localhost:"+strconv.Itoa(u.tool.port)+"/?code=c&state=st4te"); err != nil {
		t.Fatal(err)
	}
	u.procs.exit()
	if d := <-u.log.done; d != [2]string{id, "done"} {
		t.Fatalf("done: %v", d)
	}
}

func TestOwnerExitAfterFailedRelayClosesAsExited(t *testing.T) {
	u := newUnit(t)
	u.relay.Capture(1, authURLFor(u.tool.port))
	id := u.relay.Queue()[0].ID
	u.procs.release(u.tool.port)
	if _, err := u.relay.Deliver(context.Background(), id, "http://localhost:"+strconv.Itoa(u.tool.port)+"/?code=c&state=st4te"); !errors.Is(err, ErrNotWaiting) {
		t.Fatalf("deliver: %v", err)
	}
	u.procs.exit()
	if d := <-u.log.done; d != [2]string{id, "exited"} {
		t.Fatalf("done: %v", d)
	}
}

func TestRestartedToolGetsAQuietActionThatFollowsTheNewCapture(t *testing.T) {
	u := newUnit(t)
	u.relay.Capture(1, authURLFor(u.tool.port))
	first := u.relay.Queue()[0].ID
	if n := <-u.notes; n.ID != first {
		t.Fatalf("notification %+v", n)
	}
	u.procs.exit()
	if d := <-u.log.done; d != [2]string{first, "exited"} {
		t.Fatalf("done: %v", d)
	}
	second := newToolServer(t)
	u.procs.mu.Lock()
	u.procs.ports[second.port] = second.addr
	u.procs.mu.Unlock()
	u.relay.Capture(1, authURLFor(second.port))
	q := u.relay.Queue()
	if len(q) != 1 || q[0].ID == first || q[0].CallbackPort != second.port || q[0].State != "st4te" {
		t.Fatalf("queue: %+v", q)
	}
	select {
	case n := <-u.notes:
		t.Fatalf("restarted tool notified again: %+v", n)
	case <-time.After(50 * time.Millisecond):
	}
	if st, err := u.relay.Deliver(context.Background(), q[0].ID, "http://localhost:"+strconv.Itoa(second.port)+"/?code=c&state=st4te"); err != nil || st != http.StatusOK {
		t.Fatalf("deliver to the new capture: %d %v", st, err)
	}
	if hit := <-second.hits; hit != "/?code=c&state=st4te" {
		t.Fatalf("new tool got %q", hit)
	}
}

func TestDeliverChecks(t *testing.T) {
	u := newUnit(t)
	u.relay.Capture(1, authURLFor(u.tool.port))
	id := u.relay.Queue()[0].ID
	p := strconv.Itoa(u.tool.port)
	good := "http://localhost:" + p + "/?code=c0de&state=st4te"
	for name, cb := range map[string]string{
		"wrong port":      "http://localhost:" + strconv.Itoa(u.tool.port+1) + "/?code=c&state=st4te",
		"wrong path":      "http://localhost:" + p + "/other?code=c&state=st4te",
		"wrong state":     "http://localhost:" + p + "/?code=c&state=nope",
		"two states":      "http://localhost:" + p + "/?code=c&state=st4te&state=st4te",
		"no state":        "http://localhost:" + p + "/?code=c",
		"no code":         "http://localhost:" + p + "/?state=st4te",
		"remote host":     "http://evil.example:" + p + "/?code=c&state=st4te",
		"https":           "https://localhost:" + p + "/?code=c&state=st4te",
		"too long":        good + "&x=" + strings.Repeat("a", maxURL),
		"userinfo":        "http://u@localhost:" + p + "/?code=c&state=st4te",
		"fragment":        good + "#frag",
		"control in path": "http://localhost:" + p + "/\x00?code=c&state=st4te",
	} {
		if _, err := u.relay.Deliver(context.Background(), id, cb); !errors.Is(err, ErrMismatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := u.relay.Deliver(context.Background(), "nope", good); !errors.Is(err, ErrUnknown) {
		t.Fatalf("unknown: %v", err)
	}
	st, err := u.relay.Deliver(context.Background(), id, good)
	if err != nil || st != http.StatusOK {
		t.Fatalf("deliver: %d %v", st, err)
	}
	if hit := <-u.tool.hits; hit != "/?code=c0de&state=st4te" {
		t.Fatalf("tool got %q", hit)
	}
	if _, err := u.relay.Deliver(context.Background(), id, good); !errors.Is(err, ErrUsed) {
		t.Fatalf("second: %v", err)
	}
	if len(u.relay.Queue()) != 0 {
		t.Fatal("used item still queued")
	}
}

func TestDeliverErrorCallbackPassesThrough(t *testing.T) {
	u := newUnit(t)
	u.relay.Capture(1, authURLFor(u.tool.port))
	id := u.relay.Queue()[0].ID
	if _, err := u.relay.Deliver(context.Background(), id, "http://127.0.0.1:"+strconv.Itoa(u.tool.port)+"/?error=access_denied&state=st4te"); err != nil {
		t.Fatal(err)
	}
}

func TestDeliverExpired(t *testing.T) {
	u := newUnit(t)
	u.relay.Capture(1, authURLFor(u.tool.port))
	id := u.relay.Queue()[0].ID
	u.advance(601 * time.Second)
	if _, err := u.relay.Deliver(context.Background(), id, "http://localhost:"+strconv.Itoa(u.tool.port)+"/?code=c&state=st4te"); !errors.Is(err, ErrExpired) {
		t.Fatalf("deliver: %v", err)
	}
	if len(u.relay.Queue()) != 0 {
		t.Fatal("expired item queued")
	}
}

func TestDeliverAfterToolLeftIsSingleUse(t *testing.T) {
	u := newUnit(t)
	u.relay.Capture(1, authURLFor(u.tool.port))
	id := u.relay.Queue()[0].ID
	u.procs.release(u.tool.port)
	cb := "http://localhost:" + strconv.Itoa(u.tool.port) + "/?code=c&state=st4te"
	if _, err := u.relay.Deliver(context.Background(), id, cb); !errors.Is(err, ErrNotWaiting) {
		t.Fatalf("deliver: %v", err)
	}
	if _, err := u.relay.Deliver(context.Background(), id, cb); !errors.Is(err, ErrUsed) {
		t.Fatalf("second: %v", err)
	}
}

func TestDeliverConcurrentOnlyOneWins(t *testing.T) {
	u := newUnit(t)
	u.relay.Capture(1, authURLFor(u.tool.port))
	id := u.relay.Queue()[0].ID
	cb := "http://localhost:" + strconv.Itoa(u.tool.port) + "/?code=c&state=st4te"
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 16 {
		wg.Go(func() {
			if _, err := u.relay.Deliver(context.Background(), id, cb); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d deliveries succeeded", ok)
	}
}

func TestHelperLoopGuardAndUsage(t *testing.T) {
	var buf bytes.Buffer
	if rc := RunHelper(HelperEnv{Args: []string{"https://x"}, Environ: []string{LocalEnv + "=1"}, Stderr: &buf}); rc != 1 {
		t.Fatalf("loop guard rc %d", rc)
	}
	if rc := RunHelper(HelperEnv{Args: []string{"a", "b"}, Stderr: &buf}); rc != 2 {
		t.Fatalf("usage rc %d", rc)
	}
	ran := false
	rc := RunHelper(HelperEnv{Args: []string{"https://x"}, Environ: []string{"XDG_RUNTIME_DIR=/nonexistent"}, Stderr: &buf,
		Run: func(string, []string, []string) int { ran = true; return 0 }})
	if rc != 1 || ran {
		t.Fatalf("no saved display must exit 1 without running anything: rc %d ran %v", rc, ran)
	}
}

func TestHelperPicksTheBrowser(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"mybrowser", "xdg-open", "self"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const u = "https://login.example.com/x"
	base := []string{"PATH=" + dir, "BROWSER=helper", SocketEnv + "=" + filepath.Join(dir, "missing.sock")}
	realSet, display := RealEnv+"=mybrowser", "DISPLAY=:0"
	own, agent, generic := agentid.Env+"=0", agentid.Env+"=1", envDesktop+"="+genericDesktop
	for name, c := range map[string]struct {
		args, env []string
		run       string
		rc        int
	}{
		"own url":                        {[]string{u}, []string{own, realSet, display}, "mybrowser", 0},
		"own url without a display":      {[]string{u}, []string{own, realSet}, "mybrowser", 0},
		"own arguments":                  {[]string{"--new-window", u}, []string{own, realSet, display}, "mybrowser", 0},
		"own nothing to open":            {nil, []string{own, realSet, display}, "mybrowser", 0},
		"own without a real browser":     {[]string{u}, []string{own, display}, "xdg-open", 0},
		"agent, gatekeeper down":         {[]string{u}, []string{agent, realSet, display}, "mybrowser", 0},
		"agent, no url":                  {[]string{"/tmp/x.html"}, []string{agent, realSet, display}, "mybrowser", 0},
		"agent, no display":              {[]string{u}, []string{agent, realSet}, "", 1},
		"mcp service, saved display":     {[]string{u}, []string{own, generic, realSet, SavedDisplay + "=:0"}, "mybrowser", 0},
		"mcp service, no display":        {[]string{u}, []string{own, generic, realSet}, "", 1},
		"second hop":                     {[]string{u}, []string{agent, realSet, display, LocalEnv + "=1"}, "mybrowser", 0},
		"second hop, no real browser":    {[]string{u}, []string{agent, display, LocalEnv + "=1"}, "", 1},
		"real browser is the helper":     {[]string{u}, []string{own, RealEnv + "=self", display}, "", 1},
		"real browser does not exist":    {[]string{u}, []string{own, RealEnv + "=missing", display}, "", 1},
		"real browser with a whole path": {[]string{u}, []string{own, RealEnv + "=" + dir + "/mybrowser", display}, "mybrowser", 0},
	} {
		t.Run(name, func(t *testing.T) {
			ran := ""
			var buf bytes.Buffer
			rc := RunHelper(HelperEnv{Args: c.args, Environ: append(slices.Clone(base), c.env...), Stderr: &buf, Self: filepath.Join(dir, "self"),
				Run: func(p string, args, env []string) int {
					ran = filepath.Base(p)
					if !slices.Equal(args, c.args) {
						t.Errorf("args %q", args)
					}
					if lookup(env, LocalEnv) != "1" || lookup(env, "BROWSER") == "helper" {
						t.Errorf("a browser calling back would loop: %q", env)
					}
					if slices.ContainsFunc(c.env, func(s string) bool { return s == display || strings.HasPrefix(s, SavedDisplay) }) && lookup(env, "DISPLAY") != ":0" {
						t.Errorf("display lost: %q", env)
					}
					return 0
				}})
			if rc != c.rc || ran != c.run {
				t.Fatalf("rc %d ran %q: %s", rc, ran, buf.String())
			}
		})
	}
}

func TestHelperAsksGatekeeperOnlyForAgents(t *testing.T) {
	dir, err := os.MkdirTemp("", "gk-br-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.WriteFile(filepath.Join(dir, "mybrowser"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "b.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	asked := make(chan struct{}, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			asked <- struct{}{}
			_, _ = bufio.NewReader(c).ReadSlice('\n')
			_, _ = c.Write([]byte(`{"handled":true}` + "\n"))
			_ = c.Close()
		}
	}()
	for name, c := range map[string]struct {
		mark, arg string
		phone     bool
	}{
		"agent url":  {agentid.Env + "=1", "https://login.example.com/x", true},
		"agent file": {agentid.Env + "=1", "file:///tmp/x", false},
		"own url":    {agentid.Env + "=0", "https://login.example.com/x", false},
	} {
		ran := false
		rc := RunHelper(HelperEnv{Args: []string{c.arg}, Stderr: io.Discard,
			Environ: []string{"PATH=" + dir, "DISPLAY=:0", RealEnv + "=mybrowser", SocketEnv + "=" + sock, c.mark},
			Run:     func(string, []string, []string) int { ran = true; return 0 }})
		if rc != 0 || ran == c.phone || (len(asked) == 1) != c.phone {
			t.Errorf("%s: rc %d ran %v asked %d", name, rc, ran, len(asked))
		}
		for len(asked) > 0 {
			<-asked
		}
	}
}

func TestDefaultSocket(t *testing.T) {
	if s := DefaultSocket([]string{"XDG_RUNTIME_DIR=/run/user/1"}); s != "/run/user/1/gatekeeper/browser.sock" {
		t.Fatal(s)
	}
	if s := DefaultSocket([]string{"XDG_RUNTIME_DIR=/run/user/1", SocketEnv + "=/x.sock"}); s != "/x.sock" {
		t.Fatal(s)
	}
	if s := DefaultSocket(nil); s != "" {
		t.Fatal(s)
	}
}

func TestStdioEnvAndReserved(t *testing.T) {
	env := StdioEnv("/usr/bin/gatekeeper-browser-open", "/run/gk/browser.sock")
	want := []string{"BROWSER=/usr/bin/gatekeeper-browser-open", "XDG_CURRENT_DESKTOP=X-Generic", "XDG_UTILS_OVERRIDE_DE=generic", "GATEKEEPER_BROWSER_SOCKET=/run/gk/browser.sock"}
	if strings.Join(env, "\n") != strings.Join(want, "\n") {
		t.Fatalf("env: %v", env)
	}
	for _, k := range []string{"BROWSER", "XDG_CURRENT_DESKTOP", "XDG_UTILS_OVERRIDE_DE", "GATEKEEPER_BROWSER_SOCKET", "GATEKEEPER_BROWSER_DISPLAY"} {
		if !ReservedEnv(k) {
			t.Errorf("%s not reserved", k)
		}
	}
	if ReservedEnv("HOME") || ReservedEnv("DISPLAY") {
		t.Fatal("over-reserved")
	}
}

func TestParseListeners(t *testing.T) {
	tcp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:4650 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111 1 0000000000000000 100 0 0 10 0
   1: 0100007F:4650 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 222 1 0000000000000000 100 0 0 10 0
   2: 00000000:4650 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 333 1 0000000000000000 100 0 0 10 0
   3: 0100007F:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 444 1 0000000000000000 100 0 0 10 0
`
	got, err := parseListeners(strings.NewReader(tcp), 18000)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[111].String() != "127.0.0.1:18000" || got[333].String() != "0.0.0.0:18000" {
		t.Fatalf("got %v", got)
	}
	tcp6 := `  sl  local_address                         remote_address                        st
   0: 00000000000000000000000001000000:4650 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 555 1
`
	got, err = parseListeners(strings.NewReader(tcp6), 18000)
	if err != nil || got[555].String() != "[::1]:18000" {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestDialAddr(t *testing.T) {
	for in, want := range map[string]string{
		"127.0.0.1:1":          "127.0.0.1:1",
		"0.0.0.0:1":            "127.0.0.1:1",
		"[::]:1":               "[::1]:1",
		"[::1]:1":              "[::1]:1",
		"[::ffff:127.0.0.1]:1": "127.0.0.1:1",
		"192.168.1.5:1":        "",
	} {
		got, ok := dialAddr(netip.MustParseAddrPort(in))
		if (want == "") == ok || (ok && got.String() != want) {
			t.Errorf("%s: got %v %v", in, got, ok)
		}
	}
}

func TestSanitizeName(t *testing.T) {
	for in, want := range map[string]string{
		"kubectl-oidc_login":    "kubectl-oidc_login",
		"a b/c":                 "a_b_c",
		"":                      "unknown-tool",
		strings.Repeat("x", 80): strings.Repeat("x", 64),
	} {
		if got := SanitizeName(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestDetail(t *testing.T) {
	u := newUnit(t)
	u.relay.Capture(1, issuer+"/device?user_code=WXYZ")
	u.relay.Capture(1, authURLFor(u.tool.port))
	u.waitOpen(t, 2)
	for _, it := range u.relay.Queue() {
		link, note := u.relay.Detail(it.ID)
		switch it.Kind {
		case "device_code":
			if link != it.LoginURL || note != noteDeviceCode {
				t.Fatalf("device code detail %q %q", link, note)
			}
		default:
			if link != "" || note != noteRelay {
				t.Fatalf("relay detail %q %q", link, note)
			}
		}
	}
	if l, n := u.relay.Detail("nope"); l != "" || n != "" {
		t.Fatal("unknown id has detail")
	}
}

type recCapturer struct{ got chan string }

func (c recCapturer) Capture(_ int, raw string) bool {
	c.got <- raw
	return true
}

func serveCapture(t *testing.T) (string, chan string) {
	t.Helper()
	dir := t.TempDir()
	sock := dir + "/b.sock"
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	c := recCapturer{got: make(chan string, 1)}
	srv := NewServer(c)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = ln.Close(); srv.Close() })
	return sock, c.got
}

func TestOversizeRequestGetsAnAnswer(t *testing.T) {
	sock, _ := serveCapture(t)
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(`{"v":1,"url":"` + strings.Repeat("a", maxRequest) + "\"}\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "{\"handled\":false}\n" {
		t.Fatalf("answer %q %v", buf[:n], err)
	}
}

func TestHelperSendsAmpersandHeavyURLUnescaped(t *testing.T) {
	sock, got := serveCapture(t)
	u := "https://x.example/?" + strings.Repeat("a=b&", (maxURL-40)/4)
	var stderr bytes.Buffer
	if rc := RunHelper(HelperEnv{Args: []string{u}, Environ: []string{agentid.Env + "=1", SocketEnv + "=" + sock}, Stderr: &stderr}); rc != 0 {
		t.Fatalf("rc %d: %s", rc, stderr.String())
	}
	if <-got != u {
		t.Fatal("URL changed on the way")
	}
}

func TestHelperFallsBackForOversizeURL(t *testing.T) {
	sock, got := serveCapture(t)
	ran := false
	rc := RunHelper(HelperEnv{Args: []string{"https://x.example/?" + strings.Repeat("a", maxURL)}, Environ: []string{agentid.Env + "=1", SocketEnv + "=" + sock, SavedDisplay + "=:1", "PATH=/usr/bin:/bin"}, Stderr: io.Discard,
		Run: func(string, []string, []string) int { ran = true; return 0 }})
	if rc != 0 || !ran {
		t.Fatalf("rc %d ran %v", rc, ran)
	}
	select {
	case <-got:
		t.Fatal("oversize URL sent to gatekeeper")
	default:
	}
}

type fakePhone struct {
	mu        sync.Mutex
	reachable bool
	accepts   bool
	pushes    int
	gate      chan struct{}
}

func (p *fakePhone) PushReachable() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reachable
}

func (p *fakePhone) Push(ctx context.Context) bool {
	p.mu.Lock()
	p.pushes++
	gate := p.gate
	p.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return false
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.accepts
}

func (p *fakePhone) set(reachable, accepts bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reachable, p.accepts = reachable, accepts
}

func (p *fakePhone) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pushes
}

func withPhone(u *unit, reachable, accepts bool) *fakePhone {
	p := &fakePhone{reachable: reachable, accepts: accepts}
	u.relay.o.Phone = p
	return p
}

func (u *unit) settle() { time.Sleep(50 * time.Millisecond) }

func TestALoginThePhoneGotIsNotOpenedOnTheLaptop(t *testing.T) {
	for name, raw := range map[string]func(*unit) string{
		"loopback start": func(u *unit) string { return u.start() },
		"direct":         func(u *unit) string { return authURLFor(u.tool.port) },
		"device code":    func(*unit) string { return issuer + "/device?user_code=WXYZ" },
	} {
		t.Run(name, func(t *testing.T) {
			u := newUnit(t)
			p := withPhone(u, true, true)
			u.relay.Capture(1, raw(u))
			u.settle()
			if got := u.opener.calls(); len(got) != 0 || p.count() != 1 {
				t.Fatalf("opened %v pushes %d", got, p.count())
			}
			it := u.relay.Queue()[0]
			if _, note := u.relay.Detail(it.ID); it.Relay && note != notePhone {
				t.Fatalf("note %q", note)
			}
		})
	}
}

func TestALoginNoPhoneGotIsOpenedOnTheLaptopOnce(t *testing.T) {
	u := newUnit(t)
	withPhone(u, true, false)
	u.relay.Capture(1, u.start())
	if got := u.waitOpen(t, 1); got[0] != "open-it "+u.start() {
		t.Fatalf("opened %v", got)
	}
	u.settle()
	if got := u.opener.calls(); len(got) != 1 {
		t.Fatalf("opened %v", got)
	}
	if _, note := u.relay.Detail(u.relay.Queue()[0].ID); note != noteRelay {
		t.Fatalf("note %q", note)
	}
	if d := u.audit.decisions(); len(d) != 2 || d[1] != "opened_locally:no phone was reached" {
		t.Fatalf("audit %v", d)
	}
}

func TestALoginThePhoneCannotFinishIsOpenedOnTheLaptopOnce(t *testing.T) {
	for name, accepts := range map[string]bool{"push accepted": true, "push failed": false} {
		t.Run(name, func(t *testing.T) {
			u := newUnit(t)
			p := withPhone(u, true, accepts)
			u.procs.ownerErr = ErrNoOwner
			u.relay.Capture(1, authURLFor(u.tool.port))
			u.waitOpen(t, 1)
			u.settle()
			if got := u.opener.calls(); len(got) != 1 || p.count() != 1 {
				t.Fatalf("opened %v pushes %d", got, p.count())
			}
		})
	}
}

func TestARepeatedLoginFollowsTheLastPush(t *testing.T) {
	for _, c := range []struct {
		name                string
		first, reachable    bool
		wantFirst, wantBoth int
	}{
		{"the phone got the first", true, true, 0, 0},
		{"the phone is gone meanwhile", true, false, 0, 1},
		{"the first push failed", false, true, 1, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := newUnit(t)
			p := withPhone(u, true, c.first)
			u.relay.Capture(1, authURLFor(u.tool.port))
			u.waitOpen(t, c.wantFirst)
			u.settle()
			if got := u.opener.calls(); len(got) != c.wantFirst {
				t.Fatalf("first: opened %v", got)
			}
			p.set(c.reachable, true)
			u.relay.Capture(1, authURLFor(u.tool.port))
			u.waitOpen(t, c.wantBoth)
			u.settle()
			if got := u.opener.calls(); len(got) != c.wantBoth || p.count() != 1 {
				t.Fatalf("second: opened %v pushes %d", got, p.count())
			}
		})
	}
}

func TestALoginNobodyOpensOnThePhoneOpensOnTheLaptop(t *testing.T) {
	for name, raw := range map[string]func(*unit) string{
		"login":       func(u *unit) string { return authURLFor(u.tool.port) },
		"device code": func(*unit) string { return issuer + "/device?user_code=WXYZ" },
	} {
		t.Run(name, func(t *testing.T) {
			u := newUnit(t)
			withPhone(u, true, true)
			u.relay.o.LaptopAfter = 150 * time.Millisecond
			u.relay.Capture(1, raw(u))
			u.settle()
			if got := u.opener.calls(); len(got) != 0 {
				t.Fatalf("opened too early: %v", got)
			}
			u.waitOpen(t, 1)
			u.settle()
			if got := u.opener.calls(); len(got) != 1 || len(u.relay.Queue()) != 1 {
				t.Fatalf("opened %v queue %v", got, u.relay.Queue())
			}
			if d := u.audit.decisions(); d[len(d)-1] != "opened_locally:nobody opened the login on the phone in time" {
				t.Fatalf("audit %v", d)
			}
		})
	}
}

func TestAReactionOnThePhoneKeepsTheLaptopClosed(t *testing.T) {
	for name, react := range map[string]func(*unit, string) error{
		"opened": func(u *unit, id string) error { return u.relay.Opened(id) },
		"delivered": func(u *unit, id string) error {
			_, err := u.relay.Deliver(context.Background(), id, "http://localhost:"+strconv.Itoa(u.tool.port)+"/?code=c&state=st4te")
			return err
		},
		"tool exited": func(u *unit, _ string) error { u.procs.exit(); <-u.log.done; return nil },
	} {
		t.Run(name, func(t *testing.T) {
			u := newUnit(t)
			withPhone(u, true, true)
			u.relay.o.LaptopAfter = 150 * time.Millisecond
			u.relay.Capture(1, authURLFor(u.tool.port))
			u.settle()
			if err := react(u, u.relay.Queue()[0].ID); err != nil {
				t.Fatal(err)
			}
			time.Sleep(250 * time.Millisecond)
			if got := u.opener.calls(); len(got) != 0 {
				t.Fatalf("opened %v", got)
			}
		})
	}
}

func TestARepeatedLoginKeepsTheClockOfTheFirst(t *testing.T) {
	u := newUnit(t)
	withPhone(u, true, true)
	u.relay.Capture(1, authURLFor(u.tool.port))
	u.settle()
	u.advance(laptopAfter + time.Second)
	u.relay.Capture(1, authURLFor(u.tool.port))
	u.waitOpen(t, 1)
}

func TestARepeatAfterAReactionStartsANewClock(t *testing.T) {
	u := newUnit(t)
	withPhone(u, true, true)
	u.relay.Capture(1, authURLFor(u.tool.port))
	u.settle()
	if err := u.relay.Opened(u.relay.Queue()[0].ID); err != nil {
		t.Fatal(err)
	}
	u.advance(laptopAfter + time.Second)
	u.relay.Capture(1, authURLFor(u.tool.port))
	u.settle()
	if got := u.opener.calls(); len(got) != 0 {
		t.Fatalf("opened %v", got)
	}
}

func TestOpenedChecksTheLogin(t *testing.T) {
	u := newUnit(t)
	withPhone(u, true, true)
	if err := u.relay.Opened("0123456789ab"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("unknown: %v", err)
	}
	u.relay.Capture(1, authURLFor(u.tool.port))
	id := u.relay.Queue()[0].ID
	u.advance(11 * time.Minute)
	if err := u.relay.Opened(id); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
}

func TestAFailedPushOpensTheNewestLoginOfItsKey(t *testing.T) {
	u := newUnit(t)
	p := withPhone(u, true, false)
	p.gate = make(chan struct{})
	u.relay.Capture(1, authURLFor(u.tool.port))
	u.relay.Capture(1, u.start())
	u.settle()
	close(p.gate)
	if got := u.waitOpen(t, 1); got[0] != "open-it "+u.start() {
		t.Fatalf("opened %v", got)
	}
	u.settle()
	if got := u.opener.calls(); len(got) != 1 {
		t.Fatalf("opened %v", got)
	}
}

func TestAFailedPushDoesNotOpenALoginThePhoneAlreadyOpened(t *testing.T) {
	u := newUnit(t)
	p := withPhone(u, true, false)
	p.gate = make(chan struct{})
	u.relay.Capture(1, authURLFor(u.tool.port))
	if err := u.relay.Opened(u.relay.Queue()[0].ID); err != nil {
		t.Fatal(err)
	}
	close(p.gate)
	u.settle()
	if got := u.opener.calls(); len(got) != 0 {
		t.Fatalf("opened %v", got)
	}
}

func TestAFailedPushDoesNotOpenAFinishedLogin(t *testing.T) {
	u := newUnit(t)
	p := withPhone(u, true, false)
	p.gate = make(chan struct{})
	u.relay.Capture(1, authURLFor(u.tool.port))
	u.procs.exit()
	<-u.log.done
	close(p.gate)
	u.settle()
	if got := u.opener.calls(); len(got) != 0 {
		t.Fatalf("opened %v", got)
	}
}

func TestStopEndsAWaitingPush(t *testing.T) {
	u := newUnit(t)
	p := withPhone(u, true, true)
	p.gate = make(chan struct{})
	u.relay.Capture(1, authURLFor(u.tool.port))
	done := make(chan struct{})
	go func() { u.relay.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stop waits for the push")
	}
	if got := u.opener.calls(); len(got) != 0 {
		t.Fatalf("opened %v", got)
	}
}

func TestWatchFailureIsNotRecordedAsRelay(t *testing.T) {
	u := newUnit(t)
	u.procs.exited = nil
	u.relay.o.Procs = watchFails{u.procs}
	u.relay.Capture(1, authURLFor(u.tool.port))
	if len(u.relay.Queue()) != 0 {
		t.Fatal("queued although the tool is gone")
	}
	d := u.audit.decisions()
	if len(d) != 1 || !strings.HasPrefix(d[0], "refused:the tool process exited") {
		t.Fatalf("audit %v", d)
	}
	u.log.mu.Lock()
	defer u.log.mu.Unlock()
	if len(u.log.put) != 0 {
		t.Fatalf("action raised for a tool that is gone: %+v", u.log.put)
	}
}

type watchFails struct{ *fakeProcs }

func (watchFails) Watch(Owner) (<-chan struct{}, func(), error) { return nil, nil, ErrNoOwner }

type peekingRaiser struct {
	Raiser
	relay *Relay
	seen  chan int
}

func (p peekingRaiser) Raise(req actions.Request) (actions.Action, bool, error) {
	a, created, err := p.Raiser.Raise(req)
	go func() { p.seen <- len(p.relay.Queue()) }()
	select {
	case n := <-p.seen:
		p.seen <- n
	case <-time.After(100 * time.Millisecond):
	}
	return a, created, err
}

func TestItemIsQueuedBeforeTheActionIsVisible(t *testing.T) {
	u := newUnit(t)
	p := peekingRaiser{Raiser: u.relay.o.Actions, relay: u.relay, seen: make(chan int, 1)}
	u.relay.o.Actions = p
	u.relay.Capture(1, authURLFor(u.tool.port))
	if n := <-p.seen; n != 1 {
		t.Fatalf("queue held %d items when the action was raised", n)
	}
}

func TestLocalOpensCarryTheRequestingTool(t *testing.T) {
	cases := map[string]struct {
		owner Owner
		err   error
		raw   func(*unit) string
		want  string
	}{
		"relayed login": {Owner{PID: 4242, Name: "kubectl-oidc_login"}, nil, (*unit).start, "kubectl-oidc_login"},
		"refused origin": {Owner{PID: 4242, Name: "kubelogin"}, nil, func(u *unit) string {
			return strings.Replace(authURLFor(u.tool.port), "issuer.example.com", "evil.example.com", 1)
		}, "kubelogin"},
		"no tool process": {Owner{}, ErrNoOwner, func(*unit) string { return "https://elsewhere.example.com/page" }, ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			u := newUnit(t)
			u.procs.owner, u.procs.ownerErr = c.owner, c.err
			u.relay.Capture(1, c.raw(u))
			u.waitOpen(t, 1)
			if got := u.opener.identities(); len(got) != 1 || got[0] != c.want {
				t.Fatalf("identity %q, want %q", got, c.want)
			}
		})
	}
}

func TestLaptopFallbackOfARelayedLoginCarriesTheRequestingTool(t *testing.T) {
	u := newUnit(t)
	withPhone(u, true, true)
	u.relay.o.LaptopAfter = 150 * time.Millisecond
	u.relay.Capture(1, u.start())
	u.waitOpen(t, 1)
	if got := u.opener.identities(); got[0] != "kubectl-oidc_login" {
		t.Fatalf("identity %q", got)
	}
}

func TestRunOpenerSetsIdentityAndDropsAStaleOne(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "env")
	script := filepath.Join(dir, "opener")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '%s|%s|%s' \"$BROWSER_IDENTITY\" \"$GATEKEEPER_BROWSER_LOCAL\" \"$BROWSER\" >"+out+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BROWSER_IDENTITY", "inherited")
	t.Setenv("BROWSER", "helper")
	for id, want := range map[string]string{"kubelogin": "kubelogin|1|", "": "|1|"} {
		if err := RunOpener(context.Background(), []string{script}, "https://x.example.com", id); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(out); string(b) != want {
			t.Fatalf("identity %q: env %q, want %q", id, b, want)
		}
	}
}
