package signer

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/pinremote"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

func TestOpenedRunAsksThePhoneForTheCallersRepoAndSession(t *testing.T) {
	p := &fakePIN{pin: "123456", reports: make(chan string, 4)}
	g, h := unlockGuard(p)
	g.Who = func(pid int) Who { return Who{Label: "aoe session abc"} }
	handle, end, err := g.Open(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	h.Answer(handle, pinunlock.EventGetPIN, "12345678")
	ans := g.Sign(context.Background(), handle, "KEY", []byte("payload"))
	if !pinunlock.ValidHandle(ans.Retry) {
		t.Fatalf("answer %+v", ans)
	}
	wd, _ := os.Getwd()
	if c := p.calls[0]; c.Ctx.Repo != wd || c.Ctx.Session != "aoe session abc" || c.Ctx.ChangesOf != nil {
		t.Fatalf("call context %+v want repo %q", c.Ctx, wd)
	}
	end()
	if ans := g.Sign(context.Background(), handle, "KEY", []byte("payload")); !ans.Fallback {
		t.Fatalf("sign after end: %+v", ans)
	}
}

func TestOpenedRunEndsWithTheConnection(t *testing.T) {
	g, _ := unlockGuard(&fakePIN{reports: make(chan string, 4)})
	handle, end, err := g.Open(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	end()
	g.rmu.Lock()
	_, there := g.runs[handle]
	g.rmu.Unlock()
	if there {
		t.Fatal("run still registered after end")
	}
}

func serviceGuard(p *fakePIN, now *time.Time) *Guard {
	g, _ := unlockGuard(p)
	g.Now = func() time.Time { return *now }
	g.Who = func(int) Who { return Who{Label: "unit", Group: "job@*.service"} }
	return g
}

func openAndPrompt(t *testing.T, g *Guard) (string, func()) {
	t.Helper()
	handle, end, err := g.Open(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	g.Handles.Answer(handle, pinunlock.EventGetPIN, "12345678")
	return handle, end
}

func TestAServiceIsAskedOnceThenQuietForAnHour(t *testing.T) {
	now := time.Unix(1000, 0)
	p := &fakePIN{err: pinremote.ErrTimeout, reports: make(chan string, 4)}
	g := serviceGuard(p, &now)
	h1, end1 := openAndPrompt(t, g)
	defer end1()
	if ans := g.Sign(context.Background(), h1, "KEY", []byte("payload")); ans.Error == "" {
		t.Fatalf("first answer %+v", ans)
	}
	h2, end2 := openAndPrompt(t, g)
	defer end2()
	if ans := g.Sign(context.Background(), h2, "KEY", []byte("payload")); ans.Error == "" || len(p.calls) != 1 {
		t.Fatalf("second answer %+v after %d calls", ans, len(p.calls))
	}
	now = now.Add(time.Hour + time.Second)
	p.err, p.pin = nil, "123456"
	h3, end3 := openAndPrompt(t, g)
	defer end3()
	if ans := g.Sign(context.Background(), h3, "KEY", []byte("payload")); ans.Retry == "" || len(p.calls) != 2 {
		t.Fatalf("after an hour %+v calls %d", ans, len(p.calls))
	}
}

func TestAnAgentThatIsNoServiceIsAskedAgainAtOnce(t *testing.T) {
	p := &fakePIN{err: pinremote.ErrTimeout, reports: make(chan string, 4)}
	g, _ := unlockGuard(p)
	for range 2 {
		handle, end, err := g.Open(os.Getpid())
		if err != nil {
			t.Fatal(err)
		}
		g.Handles.Answer(handle, pinunlock.EventGetPIN, "12345678")
		if ans := g.Sign(context.Background(), handle, "KEY", []byte("payload")); ans.Error == "" {
			t.Fatalf("answer %+v", ans)
		}
		end()
	}
	if len(p.calls) != 2 {
		t.Fatalf("asked %d times", len(p.calls))
	}
}

func TestAServiceIsAskedAgainAfterItsPINWasEntered(t *testing.T) {
	now := time.Unix(1000, 0)
	p := &fakePIN{err: pinremote.ErrTimeout, reports: make(chan string, 4)}
	g := serviceGuard(p, &now)
	h1, end1 := openAndPrompt(t, g)
	g.Sign(context.Background(), h1, "KEY", []byte("payload"))
	end1()
	p.err, p.pin = nil, "123456"
	now = now.Add(time.Hour + time.Second)
	h2, end2 := openAndPrompt(t, g)
	defer end2()
	ans := g.Sign(context.Background(), h2, "KEY", []byte("payload"))
	g.Result(ans.Retry, pinunlock.Result{OK: true})
	h3, end3 := openAndPrompt(t, g)
	defer end3()
	p.err = pinremote.ErrTimeout
	g.Sign(context.Background(), h3, "KEY", []byte("payload"))
	h4, end4 := openAndPrompt(t, g)
	defer end4()
	p.err, p.pin = nil, "123456"
	if ans := g.Sign(context.Background(), h4, "KEY", []byte("payload")); ans.Retry != "" || len(p.calls) != 3 {
		t.Fatalf("quiet after a failure expected: %+v calls %d", ans, len(p.calls))
	}
}
