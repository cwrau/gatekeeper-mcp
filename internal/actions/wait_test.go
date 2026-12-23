package actions

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWaitReturnsTheOutcomeToEveryWaiter(t *testing.T) {
	for _, want := range []Outcome{Done, Canceled, Expired} {
		e := newEnv(t, actURL)
		a, _, err := e.r.Raise(Request{Kind: OAuthLogin, Name: "docs", DedupKey: "k"})
		if err != nil {
			t.Fatal(err)
		}
		type res struct {
			o   Outcome
			err error
		}
		got := make(chan res, 2)
		for range 2 {
			go func() {
				o, err := e.r.Wait(context.Background(), a.ID)
				got <- res{o, err}
			}()
		}
		select {
		case r := <-got:
			t.Fatalf("returned while the action is open: %+v", r)
		case <-time.After(30 * time.Millisecond):
		}
		e.r.Close(a.ID, want)
		for range 2 {
			if r := <-got; r.o != want || r.err != nil {
				t.Fatalf("%+v, want %s", r, want)
			}
		}
		if o, err := e.r.Wait(context.Background(), a.ID); o != want || err != nil {
			t.Fatalf("closed before the wait: %s %v", o, err)
		}
	}
}

func TestWaitEndsWithTheCallerOrTheRegistry(t *testing.T) {
	e := newEnv(t, actURL)
	a, _, err := e.r.Raise(Request{Kind: OAuthLogin, Name: "docs", DedupKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.r.Wait(ctx, a.ID); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled caller: %v", err)
	}
	if _, open := e.r.Lookup(a.ID); !open {
		t.Fatal("a caller that gave up closed the action")
	}
	if o, err := e.r.Wait(context.Background(), "ffffffffffff"); o != Expired || err != nil {
		t.Fatalf("unknown action: %s %v", o, err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := e.r.Wait(context.Background(), a.ID)
		done <- err
	}()
	_ = e.r.Stop()
	select {
	case err := <-done:
		if !errors.Is(err, ErrStopped) {
			t.Fatalf("stopped registry: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting after the stop")
	}
}

func TestSilentActionNotifiesOnceACallNeedsIt(t *testing.T) {
	e := newEnv(t, actURL)
	a, _, err := e.r.Raise(Request{Kind: OAuthRelogin, Name: "docs", DedupKey: "k", Silent: true})
	if err != nil || a.Notified != "" || a.Summary != "log in again to upstream docs" {
		t.Fatalf("%+v %v", a, err)
	}
	for range 2 {
		b, isNew, err := e.r.Raise(Request{Kind: OAuthLogin, Name: "docs", DedupKey: "k"})
		if err != nil || isNew || b.ID != a.ID || b.Notified != NotifiedCommand {
			t.Fatalf("%+v %v %v", b, isNew, err)
		}
	}
	e.n.waitN(t, 1)
	if err := e.r.Stop(); err != nil {
		t.Fatal(err)
	}
	if n := len(e.n.all()); n != 1 {
		t.Fatalf("%d notifications", n)
	}
}

func TestOnlyLoginsCanBeWaitedFor(t *testing.T) {
	for kind := range kinds {
		want := ""
		if kind == OAuthLogin || kind == OAuthScope || kind == OAuthRelogin {
			want = "id"
		}
		if got := (&NeededError{ID: "id", Kind: kind}).LoginAction(); got != want {
			t.Errorf("%s: %q", kind, got)
		}
	}
}
