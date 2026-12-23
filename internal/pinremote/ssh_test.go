package pinremote

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
)

const sshKey = "SHA256:uNiVztksCsDhcc0u9e8BrWXR5CjHGl7jd5vHAzgKwcE"

func sshLogin() SSHLogin {
	return SSHLogin{User: "git", Host: "git.example.com", HostKey: "SHA256:host", Key: sshKey, Caller: "aoe session 0123456789abcdef"}
}

func (h *harness) startSSH(ctx context.Context, serial string) (<-chan unlockResult, string) {
	h.t.Helper()
	out := make(chan unlockResult, 1)
	go func() {
		pin, id, err := h.s.UnlockSSH(ctx, SSHCall{Serial: serial, Login: sshLogin()})
		out <- unlockResult{pin, id, err}
	}()
	deadline := time.After(5 * time.Second)
	for {
		ch := h.s.Changed()
		for _, it := range h.s.Pending() {
			if it.State == StateWaiting && it.Kind == KindSSH {
				return out, it.ID
			}
		}
		select {
		case <-ch:
		case r := <-out:
			h.t.Fatalf("unlock ended early: %+v", r)
		case <-deadline:
			h.t.Fatal("no request")
		}
	}
}

func TestSSHUnlockDeliversThePINBoundToTheLogin(t *testing.T) {
	h := newHarness(t)
	out, id := h.startSSH(context.Background(), "1")
	v, err := h.s.Get(id, "phone")
	if err != nil {
		t.Fatal(err)
	}
	if v.Kind != KindSSH || v.SSH == nil || *v.SSH != sshLogin() || v.Fingerprint != sshKey || v.Serial != "1" || v.TriesLeft != 3 {
		t.Fatalf("view %+v", v)
	}
	if v.Entries == nil || len(v.Entries) != 0 || v.Payload == nil || len(v.Payload) != 0 {
		t.Fatalf("commit fields %+v", v)
	}
	it := h.s.Pending()[0]
	if it.Target != "git@git.example.com" || it.Repo != "" {
		t.Fatalf("item %+v", it)
	}
	if r := h.acts.raised[0]; r.Kind != actions.PINUnlock || r.Name != "git@git.example.com" {
		t.Fatalf("action %+v", r)
	}
	content, err := sshContentHash(sshLogin())
	if err != nil {
		t.Fatal(err)
	}
	enc, ct, err := Seal(h.key.PublicKey(), []byte("123456"), BindInfo(id, "1", sshKey, content[:], "phone", v.ExpiresAt))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.s.Submit(id, "phone", true, enc, ct, true); err != nil {
		t.Fatal(err)
	}
	if h.s.VerifyWanted(id) {
		t.Fatal("only terminal requests are verified again")
	}
	if r := <-out; r.err != nil || string(r.pin) != "123456" || r.id != id {
		t.Fatalf("result %+v", r)
	}
}

func TestSSHContentHashCoversEveryField(t *testing.T) {
	base, err := sshContentHash(sshLogin())
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*SSHLogin){
		"user":     func(l *SSHLogin) { l.User = "root" },
		"host":     func(l *SSHLogin) { l.Host = "other.example.com" },
		"host key": func(l *SSHLogin) { l.HostKey = "SHA256:other" },
		"key":      func(l *SSHLogin) { l.Key = "SHA256:other" },
		"caller":   func(l *SSHLogin) { l.Caller = "x.service" },
	} {
		l := sshLogin()
		change(&l)
		got, err := sshContentHash(l)
		if err != nil || got == base {
			t.Errorf("%s is not covered (err %v)", name, err)
		}
	}
}

func TestOneOpenRequestPerCardAcrossKinds(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out, _ := h.startSSH(ctx, "1")
	_, _, err := h.s.UnlockSSH(context.Background(), SSHCall{Serial: "1", Login: sshLogin()})
	if !errors.Is(err, ErrBusy) || !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("err %v", err)
	}
	cancel()
	if r := <-out; !errors.Is(r.err, context.Canceled) {
		t.Fatalf("result %+v", r)
	}
}

func TestSSHUnlockNotApplicable(t *testing.T) {
	h := newHarness(t)
	for name, c := range map[string]SSHCall{
		"no serial":  {Login: sshLogin()},
		"other card": {Serial: "2", Login: sshLogin()},
		"no key":     {Serial: "1", Login: SSHLogin{User: "git"}},
	} {
		if _, _, err := h.s.UnlockSSH(context.Background(), c); !errors.Is(err, ErrNotApplicable) || errors.Is(err, ErrBusy) {
			t.Errorf("%s: %v", name, err)
		}
	}
	h.tries = 1
	if _, _, err := h.s.UnlockSSH(context.Background(), SSHCall{Serial: "1", Login: sshLogin()}); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("one try left: %v", err)
	}
	if !h.has("refused") {
		t.Fatal("the refusal for too few tries is not audited")
	}
}

func TestSSHActionNameIsAValidActionName(t *testing.T) {
	for _, l := range []SSHLogin{
		sshLogin(), {}, {User: "a/b c", Host: "git.example.com:2222"}, {User: "git", Host: strings.Repeat("a", 250)},
	} {
		r := actions.New(noLog{}, nil, func(string) string { return "" })
		if _, _, err := r.Raise(actions.Request{Kind: actions.PINUnlock, Name: l.actionName(), DedupKey: "x"}); err != nil {
			t.Errorf("%q: %v", l.actionName(), err)
		}
		_ = r.Stop()
	}
}

type noLog struct{}

func (noLog) PutAction(approval.ActionView) {}

func (noLog) DoneAction(string, string) {}

func TestRequestsRaiseARealAction(t *testing.T) {
	h := newHarness(t)
	reg := actions.New(noLog{}, nil, func(string) string { return "" })
	defer func() { _ = reg.Stop() }()
	h.s.o.Actions = reg
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, sshID := h.startSSH(ctx, "1")
	h.s.mu.Lock()
	action := h.s.reqs[sshID].actionID
	h.s.mu.Unlock()
	if a, ok := reg.Lookup(action); !ok || a.Kind != actions.PINUnlock {
		t.Fatalf("no action for the request: %+v %v", a, ok)
	}
	out, id := h.start(ctx)
	h.s.mu.Lock()
	action = h.s.reqs[id].actionID
	h.s.mu.Unlock()
	if _, ok := reg.Lookup(action); !ok {
		t.Fatal("no action for the commit request")
	}
	cancel()
	<-out
}

func TestSSHTargetFallsBackWithoutAHostName(t *testing.T) {
	for want, l := range map[string]SSHLogin{
		"git@git.example.com": {User: "git", Host: "git.example.com, 192.0.2.1"},
		"git@unknown-server":  {User: "git"},
		"unknown-server":      {},
	} {
		if got := l.Target(); got != want {
			t.Errorf("%+v: %q, want %q", l, got, want)
		}
	}
}
