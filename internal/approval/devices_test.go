package approval

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestRoutedApprovalsWakeTheDevicesInsteadOfTheNotifier(t *testing.T) {
	notified := make(chan Notification, 4)
	m := NewManager(time.Minute, "https://gate.example.com", funcNotifier(func(_ context.Context, n Notification) error {
		notified <- n
		return nil
	}))
	t.Cleanup(func() { _ = m.Close() })
	var reachable atomic.Bool
	reachable.Store(true)
	woken := make(chan struct{}, 4)
	m.RouteToDevices(reachable.Load, func() { woken <- struct{}{} })
	m.Create("s1", 1, Desc{Tool: "git_push"})
	select {
	case <-woken:
	case <-time.After(5 * time.Second):
		t.Fatal("devices not woken")
	}
	reachable.Store(false)
	h := m.Create("s1", 1, Desc{Tool: "git_push"})
	select {
	case n := <-notified:
		if n.ID != h.ID {
			t.Fatalf("notified %+v", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("notifier not used without a reachable device")
	}
	select {
	case n := <-notified:
		t.Fatalf("routed approval reached the notifier: %+v", n)
	case <-woken:
		t.Fatal("devices woken for an approval that went to the notifier")
	default:
	}
}

func TestRoutedApprovalFallsBackToTheNotifierWhenNoDeviceFetchedIt(t *testing.T) {
	notified := make(chan Notification, 4)
	m := NewManager(time.Minute, "https://gate.example.com", funcNotifier(func(_ context.Context, n Notification) error {
		notified <- n
		return nil
	}))
	t.Cleanup(func() { _ = m.Close() })
	var timers []func()
	m.afterFunc = func(d time.Duration, f func()) {
		if d != deviceFallback {
			t.Errorf("fallback after %s", d)
		}
		timers = append(timers, f)
	}
	m.RouteToDevices(func() bool { return true }, func() {})
	unseen := m.Create("s1", 1, Desc{Tool: "git_push"})
	seen := m.Create("s1", 1, Desc{Tool: "git_fetch"})
	decided := m.Create("s1", 1, Desc{Tool: "pr_merge"})
	m.MarkSeen([]string{seen.ID, "000000000000"})
	if err := m.DecideID(decided.ID, false, "test"); err != nil {
		t.Fatal(err)
	}
	if len(timers) != 3 {
		t.Fatalf("%d fallback timers", len(timers))
	}
	for _, f := range timers {
		f()
	}
	select {
	case n := <-notified:
		if n.ID != unseen.ID || n.URL == "" {
			t.Fatalf("fallback %+v", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no fallback notification")
	}
	select {
	case n := <-notified:
		t.Fatalf("fallback for a seen or decided approval: %+v", n)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestChangedFiresOnEveryEvent(t *testing.T) {
	m := NewManager(time.Minute, "https://gate.example.com", nil)
	t.Cleanup(func() { _ = m.Close() })
	expectFire := func(what string, f func()) {
		t.Helper()
		ch := m.Changed()
		f()
		select {
		case <-ch:
		default:
			t.Fatalf("%s did not fire Changed", what)
		}
	}
	var h *Handle
	expectFire("create", func() { h = m.Create("s1", 1, Desc{Tool: "git_push"}) })
	expectFire("decide", func() {
		if err := m.DecideID(h.ID, true, "test"); err != nil {
			t.Fatal(err)
		}
	})
	expectFire("action", func() {
		m.PutAction(ActionView{ID: "aaaaaaaaaaaa", Kind: "oauth_login", ExpiresAt: time.Now().Add(time.Minute)})
	})
	expectFire("action done", func() { m.DoneAction("aaaaaaaaaaaa", "done") })
}
