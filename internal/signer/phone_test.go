package signer

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/phonesign"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

type fakePhone struct {
	calls []phonesign.Call
	res   phonesign.Result
	err   error
	ctx   context.Context
}

func (f *fakePhone) Sign(ctx context.Context, c phonesign.Call) (phonesign.Result, error) {
	f.calls = append(f.calls, c)
	f.ctx = ctx
	return f.res, f.err
}

func phoneGuard(p Phone) (*Guard, *pinunlock.Handles) {
	h := pinunlock.NewHandles()
	return &Guard{Handles: h, Phone: p}, h
}

func TestPhoneOnlyAfterCardMissing(t *testing.T) {
	p := &fakePhone{res: phonesign.Result{Armor: "ARMOR", Status: "STATUS\n"}}
	g, h := phoneGuard(p)
	run, err := g.BeginWith(RunOptions{Ctx: phonesign.Context{Repo: "example/repo"}})
	if err != nil {
		t.Fatal(err)
	}
	defer run.End()
	handle := run.run.Handle()
	if ans := g.Sign(context.Background(), handle, "KEY", []byte("p")); !ans.Fallback || len(p.calls) != 0 {
		t.Fatalf("before any card prompt: %+v, calls %d", ans, len(p.calls))
	}
	h.Answer(handle, pinunlock.EventConfirm, "")
	ans := g.Sign(context.Background(), handle, "KEY", []byte("p"))
	if ans.Armor != "ARMOR" || ans.Status != "STATUS\n" || ans.Fallback || ans.Error != "" {
		t.Fatalf("answer %+v", ans)
	}
	if c := p.calls[0]; c.KeyArg != "KEY" || string(c.Payload) != "p" || c.Ctx.Repo != "example/repo" {
		t.Fatalf("call %+v", c)
	}
	if err := run.Failed(); err != nil {
		t.Fatalf("failed after a phone signature: %v", err)
	}
}

func TestPhoneNotForPINPrompts(t *testing.T) {
	p := &fakePhone{}
	g, h := phoneGuard(p)
	run, _ := g.Begin()
	defer run.End()
	h.Answer(run.run.Handle(), pinunlock.EventConfirm, "")
	h.Answer(run.run.Handle(), pinunlock.EventGetPIN, "")
	if ans := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("p")); !ans.Fallback || len(p.calls) != 0 {
		t.Fatalf("PIN prompt: %+v", ans)
	}
}

func TestPhoneUnknownHandleAndNoPhone(t *testing.T) {
	g, _ := phoneGuard(&fakePhone{})
	if ans := g.Sign(context.Background(), "00000000000000000000000000000000", "KEY", []byte("p")); !ans.Fallback {
		t.Fatalf("unknown handle: %+v", ans)
	}
	g2, h := phoneGuard(nil)
	run, _ := g2.Begin()
	defer run.End()
	h.Answer(run.run.Handle(), pinunlock.EventConfirm, "")
	if ans := g2.Sign(context.Background(), run.run.Handle(), "KEY", []byte("p")); !ans.Fallback {
		t.Fatalf("no phone: %+v", ans)
	}
}

func TestPhoneNotApplicableFallsBack(t *testing.T) {
	p := &fakePhone{err: phonesign.ErrNotApplicable}
	g, h := phoneGuard(p)
	run, _ := g.Begin()
	defer run.End()
	h.Answer(run.run.Handle(), pinunlock.EventConfirm, "")
	if ans := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("p")); !ans.Fallback {
		t.Fatalf("answer %+v", ans)
	}
	if err := run.Failed(); err == nil {
		t.Fatal("no card action after a fallback")
	} else if ne, ok := errors.AsType[*actions.NeededError](err); !ok || ne.Kind != actions.CardMissing {
		t.Fatalf("err = %v", err)
	}
}

func TestPhoneFailureIsReported(t *testing.T) {
	p := &fakePhone{err: phonesign.ErrTimeout}
	g, h := phoneGuard(p)
	run, _ := g.Begin()
	defer run.End()
	h.Answer(run.run.Handle(), pinunlock.EventConfirm, "")
	ans := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("p"))
	if ans.Fallback || ans.Error == "" {
		t.Fatalf("answer %+v", ans)
	}
	err := run.Failed()
	if !errors.Is(err, phonesign.ErrTimeout) {
		t.Fatalf("err = %v", err)
	}
}

func TestPhoneCallEndsWithTheRun(t *testing.T) {
	p := &fakePhone{}
	g, h := phoneGuard(p)
	run, _ := g.Begin()
	h.Answer(run.run.Handle(), pinunlock.EventConfirm, "")
	g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("p"))
	run.End()
	if p.ctx.Err() == nil {
		t.Fatal("phone call context outlives the run")
	}
	if ans := g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("p")); !ans.Fallback {
		t.Fatalf("ended run: %+v", ans)
	}
}

func TestPhoneBatchEntryIsPassed(t *testing.T) {
	p := &fakePhone{res: phonesign.Result{Armor: "A", Status: "S"}}
	g, h := phoneGuard(p)
	svc := phonesign.New(phonesign.Options{})
	b, err := svc.NewBatch(context.Background(), phonesign.Context{Repo: "r"}, []phonesign.Entry{{Tree: "4b825dc642cb6eb9a060e54bf8d69288fbee4904", Author: "a", Message: "m"}})
	if err != nil {
		t.Fatal(err)
	}
	run, _ := g.BeginWith(RunOptions{Batch: b, Index: 0})
	defer run.End()
	h.Answer(run.run.Handle(), pinunlock.EventConfirm, "")
	g.Sign(context.Background(), run.run.Handle(), "KEY", []byte("p"))
	if p.calls[0].Batch != b || p.calls[0].Index != 0 {
		t.Fatalf("call %+v", p.calls[0])
	}
}

func TestTheServiceLogNamesWhatWasSignedOnThePhone(t *testing.T) {
	for want, payload := range map[string]string{
		"commit signed on the phone": "tree x\n\nm",
		"tag signed on the phone":    "object 1111111111111111111111111111111111111111\ntype commit\ntag v1\ntagger T <t@example.com> 1 +0000\n\nm",
	} {
		t.Run(want, func(t *testing.T) {
			var log bytes.Buffer
			old := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
			defer slog.SetDefault(old)
			g, h := phoneGuard(&fakePhone{res: phonesign.Result{Armor: "ARMOR", Status: "STATUS\n"}})
			run, err := g.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer run.End()
			h.Answer(run.run.Handle(), pinunlock.EventConfirm, "")
			g.Sign(context.Background(), run.run.Handle(), "KEY", []byte(payload))
			if !strings.Contains(log.String(), want) {
				t.Fatalf("log %q", log.String())
			}
		})
	}
}
