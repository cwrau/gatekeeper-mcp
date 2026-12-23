package signer

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/pinremote"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

type fakePIN struct {
	calls   []pinremote.Call
	pin     string
	err     error
	reports chan string
	during  func()
	tries   int
}

func (f *fakePIN) triesLeft() int {
	if f.tries == 0 {
		return 3
	}
	return f.tries
}

func TestUnlockRechecksTheTriesBeforeHandingThePINOn(t *testing.T) {
	p := &fakePIN{pin: "123456", reports: make(chan string, 4), tries: 1}
	g, h := unlockGuard(p)
	run := pinPrompted(t, g, h)
	defer run.End()
	if ans := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("payload")); ans.Retry != "" || ans.Error == "" {
		t.Fatalf("answer %+v", ans)
	}
	if r := p.report(t); r != "req1 failed 1" {
		t.Fatalf("report %q", r)
	}
}

func TestUnlockNotApplicableCanAskAgainLater(t *testing.T) {
	p := &fakePIN{err: pinremote.ErrNotApplicable, reports: make(chan string, 4)}
	g, h := unlockGuard(p)
	run := pinPrompted(t, g, h)
	defer run.End()
	g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("payload"))
	p.err = nil
	p.pin = "123456"
	if ans := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("payload")); ans.Retry == "" || len(p.calls) != 2 {
		t.Fatalf("second try: %+v calls %d", ans, len(p.calls))
	}
}

func (f *fakePIN) Unlock(_ context.Context, c pinremote.Call) ([]byte, string, error) {
	f.calls = append(f.calls, c)
	if f.during != nil {
		f.during()
	}
	if f.err != nil {
		return nil, "req1", f.err
	}
	return []byte(f.pin), "req1", nil
}

func (f *fakePIN) Report(id, state string, used bool, tries int) {
	if used {
		state += " used"
	}
	f.reports <- fmt.Sprintf("%s %s %d", id, state, tries)
}

func (f *fakePIN) report(t *testing.T) string {
	t.Helper()
	select {
	case r := <-f.reports:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("no report")
		return ""
	}
}

func unlockGuard(p *fakePIN) (*Guard, *pinunlock.Handles) {
	h := pinunlock.NewHandles()
	return &Guard{Handles: h, PIN: p, Tries: func(_ context.Context, serial string) (int, error) {
		if serial != "12345678" {
			return 0, errors.New("other card")
		}
		return p.triesLeft(), nil
	}}, h
}

func pinPrompted(t *testing.T, g *Guard, h *pinunlock.Handles) *Run {
	t.Helper()
	run, err := g.Begin()
	if err != nil {
		t.Fatal(err)
	}
	h.Answer(run.run.Handle(), pinunlock.EventConfirm, "")
	h.Answer(run.run.Handle(), pinunlock.EventGetPIN, "12345678")
	return run
}

func TestUnlockHandsThePINToTheRetryAndReportsSuccess(t *testing.T) {
	p := &fakePIN{pin: "123456", reports: make(chan string, 4)}
	g, h := unlockGuard(p)
	run := pinPrompted(t, g, h)
	defer run.End()
	ans := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("payload"))
	if !pinunlock.ValidHandle(ans.Retry) || ans.Fallback || ans.Error != "" || ans.Retry == run.run.Handle() {
		t.Fatalf("answer %+v", ans)
	}
	if c := p.calls[0]; c.Serial != "12345678" || c.KeyArg != "KEY" || string(c.Payload) != "payload" {
		t.Fatalf("call %+v", c)
	}
	if pin := h.Answer(ans.Retry, pinunlock.EventGetPIN, "87654321"); pin != nil {
		t.Fatal("PIN handed to another card")
	}
	if again := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("payload")); !again.Fallback || len(p.calls) != 1 {
		t.Fatalf("second unlock in one run: %+v", again)
	}
	if ans := g.Sign(context.Background(), ans.Retry, "KEY", []byte("payload")); !ans.Fallback {
		t.Fatalf("sign on the retry handle: %+v", ans)
	}
	g.Result(ans.Retry, pinunlock.Result{OK: true})
	if r := p.report(t); r != "req1 unlocked 3" {
		t.Fatalf("report %q", r)
	}
	if err := run.Failed(); err != nil {
		t.Fatalf("failed after unlock: %v", err)
	}
	g.Result(ans.Retry, pinunlock.Result{OK: true})
	run.End()
	select {
	case r := <-p.reports:
		t.Fatalf("second report %q", r)
	default:
	}
}

func TestUnlockPINGoesToTheMatchingCardOnly(t *testing.T) {
	p := &fakePIN{pin: "123456", reports: make(chan string, 4)}
	g, h := unlockGuard(p)
	run := pinPrompted(t, g, h)
	defer run.End()
	ans := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("payload"))
	if pin := h.Answer(ans.Retry, pinunlock.EventGetPIN, "12345678"); string(pin) != "123456" {
		t.Fatalf("pin %q", pin)
	}
	g.Result(ans.Retry, pinunlock.Result{OK: true})
	if r := p.report(t); r != "req1 unlocked used 3" {
		t.Fatalf("report %q", r)
	}
}

func TestUnlockWrongPINAndFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		res   pinunlock.Result
		state string
		want  string
	}{
		"bad pin": {pinunlock.Result{BadPIN: true}, pinremote.StateWrongPIN, "refused the PIN"},
		"other":   {pinunlock.Result{}, pinremote.StateFailed, "gpg failed"},
	} {
		p := &fakePIN{pin: "123456", reports: make(chan string, 4)}
		g, h := unlockGuard(p)
		run := pinPrompted(t, g, h)
		ans := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("payload"))
		g.Result(ans.Retry, tc.res)
		if r := p.report(t); r != "req1 "+tc.state+" 3" {
			t.Errorf("%s: report %q", name, r)
		}
		if err := run.Failed(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: failed %v", name, err)
		}
		run.End()
	}
}

func TestUnlockEndWithoutResultReportsFailure(t *testing.T) {
	p := &fakePIN{pin: "123456", reports: make(chan string, 4)}
	g, h := unlockGuard(p)
	run := pinPrompted(t, g, h)
	ans := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("payload"))
	run.End()
	if r := p.report(t); r != "req1 failed -1" {
		t.Fatalf("report %q", r)
	}
	if pin := h.Answer(ans.Retry, pinunlock.EventGetPIN, "12345678"); pin != nil {
		t.Fatal("the retry outlived its run")
	}
}

func TestUnlockAfterTheRunEndedDropsThePIN(t *testing.T) {
	p := &fakePIN{pin: "123456", reports: make(chan string, 4)}
	g, h := unlockGuard(p)
	run := pinPrompted(t, g, h)
	p.during = run.End
	if ans := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("payload")); ans.Retry != "" || ans.Error == "" {
		t.Fatalf("answer %+v", ans)
	}
	if r := p.report(t); r != "req1 failed -1" {
		t.Fatalf("report %q", r)
	}
	g.rmu.Lock()
	defer g.rmu.Unlock()
	if len(g.retries) != 0 {
		t.Fatalf("retries left %d", len(g.retries))
	}
}

func TestUnlockNotApplicableRaisesThePINAction(t *testing.T) {
	p := &fakePIN{err: fmt.Errorf("%w: no device", pinremote.ErrNotApplicable), reports: make(chan string, 4)}
	g, h := unlockGuard(p)
	run := pinPrompted(t, g, h)
	defer run.End()
	if ans := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("payload")); !ans.Fallback {
		t.Fatalf("answer %+v", ans)
	}
	var ne *actions.NeededError
	if err := run.Failed(); !errors.As(err, &ne) || ne.Kind != actions.PINNeeded {
		t.Fatalf("failed %v", err)
	}
}

func TestUnlockRefusedOnThePhoneFails(t *testing.T) {
	p := &fakePIN{err: pinremote.ErrRefused, reports: make(chan string, 4)}
	g, h := unlockGuard(p)
	run := pinPrompted(t, g, h)
	defer run.End()
	if ans := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("payload")); ans.Error == "" || ans.Fallback {
		t.Fatalf("answer %+v", ans)
	}
	if err := run.Failed(); !errors.Is(err, pinremote.ErrRefused) {
		t.Fatalf("failed %v", err)
	}
}

func TestNoUnlockerFallsBack(t *testing.T) {
	g, h := phoneGuard(nil)
	run := pinPrompted(t, g, h)
	defer run.End()
	if ans := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("payload")); !ans.Fallback {
		t.Fatalf("answer %+v", ans)
	}
}

func TestUnlockNotApplicableTellsTheHelperWhy(t *testing.T) {
	p := &fakePIN{err: fmt.Errorf("%w: the key is not one of signing.card_keys", pinremote.ErrNotApplicable), reports: make(chan string, 4)}
	g, h := unlockGuard(p)
	run := pinPrompted(t, g, h)
	defer run.End()
	ans := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("payload"))
	if !ans.Fallback || !strings.Contains(ans.Note, "signing.card_keys") {
		t.Fatalf("answer %+v", ans)
	}
}
