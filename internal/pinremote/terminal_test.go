package pinremote

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
)

func terminalPrompt() TerminalPrompt {
	return TerminalPrompt{Program: "git", Command: "git commit -m secretword", Directory: "/home/u/example", Caller: "app-terminal.scope"}
}

func (h *harness) startTerminal(ctx context.Context) (<-chan unlockResult, string) {
	h.t.Helper()
	out := make(chan unlockResult, 1)
	go func() {
		pin, id, err := h.s.UnlockTerminal(ctx, TerminalCall{Serial: "1", Tries: 3, Prompt: terminalPrompt()})
		out <- unlockResult{pin, id, err}
	}()
	deadline := time.After(5 * time.Second)
	for {
		ch := h.s.Changed()
		for _, it := range h.s.Pending() {
			if it.State == StateWaiting && it.Kind == KindTerminal {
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

func TestTerminalUnlockDeliversThePINBoundToTheCommand(t *testing.T) {
	h := newHarness(t)
	out, id := h.startTerminal(context.Background())
	v, err := h.s.Get(id, "phone")
	if err != nil {
		t.Fatal(err)
	}
	if v.Kind != KindTerminal || v.Terminal == nil || *v.Terminal != terminalPrompt() || v.Fingerprint != "" || v.SSH != nil || v.Repo != "/home/u/example" {
		t.Fatalf("view %+v", v)
	}
	if v.Entries == nil || len(v.Entries) != 0 || v.Payload == nil || len(v.Payload) != 0 {
		t.Fatalf("commit fields %+v", v)
	}
	if it := h.s.Pending()[0]; it.Target != "git" || it.Repo != "/home/u/example" {
		t.Fatalf("item %+v", it)
	}
	if r := h.acts.raised[0]; r.Kind != actions.PINUnlock || r.Name != actions.NameFor("/home/u/example", "pin_unlock") {
		t.Fatalf("action %+v", r)
	}
	for _, rec := range h.audit {
		for k, val := range rec.Facts {
			if val == terminalPrompt().Command {
				t.Fatalf("the command line is in the audit log as %s", k)
			}
		}
	}
	content, err := terminalContentHash(terminalPrompt())
	if err != nil {
		t.Fatal(err)
	}
	enc, ct, err := Seal(h.key.PublicKey(), []byte("123456"), BindInfo(id, "1", "", content[:], "phone", v.ExpiresAt))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.s.Submit(id, "phone", true, enc, ct); err != nil {
		t.Fatal(err)
	}
	if r := <-out; r.err != nil || string(r.pin) != "123456" || r.id != id {
		t.Fatalf("result %+v", r)
	}
}

func TestACancelledTerminalRequestLeavesTheApp(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	out, _ := h.startTerminal(ctx)
	cancel()
	if r := <-out; !errors.Is(r.err, context.Canceled) || r.pin != nil {
		t.Fatalf("result %+v", r)
	}
	for _, it := range h.s.Pending() {
		if it.State == StateWaiting {
			t.Fatalf("still waiting: %+v", it)
		}
	}
}

func TestATerminalPromptThatIsGoneIsNeverRaised(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := h.s.UnlockTerminal(ctx, TerminalCall{Serial: "1", Tries: 3, Prompt: terminalPrompt()}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	if len(h.acts.raised) != 0 || len(h.s.Pending()) != 0 {
		t.Fatalf("raised %+v", h.acts.raised)
	}
}

func TestATerminalPromptWithOneTryLeftStaysAtTheLaptop(t *testing.T) {
	h := newHarness(t)
	if _, _, err := h.s.UnlockTerminal(context.Background(), TerminalCall{Serial: "1", Tries: 1, Prompt: terminalPrompt()}); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("err %v", err)
	}
	if len(h.acts.raised) != 0 {
		t.Fatalf("raised %+v", h.acts.raised)
	}
}
