package approval

import (
	"context"
	"strings"
	"testing"
	"time"
)

func recvEvent(t *testing.T, s *Stream) Event {
	t.Helper()
	select {
	case e, ok := <-s.C:
		if !ok {
			t.Fatal("stream closed")
		}
		return e
	case <-time.After(2 * time.Second):
		t.Fatal("no event within 2s")
		return Event{}
	}
}

func TestSubscribeFreshSnapshotThenLive(t *testing.T) {
	clk := newFakeClock()
	m := NewManager(time.Minute, "https://g", nil)
	m.now = clk.Now
	h0 := m.ReserveMeta("s0", 2, desc(), Meta{Rule: "r0", SessionLabel: "aoe:0"})

	s, err := m.Subscribe(0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Reset || len(s.Pending) != 1 || s.Pending[0].ID != h0.ID || s.Pending[0].Rule != "r0" ||
		s.Pending[0].SessionLabel != "aoe:0" || s.Pending[0].Tier != 2 || !s.Pending[0].RequestedAt.Equal(clk.Now()) {
		t.Fatalf("snapshot = %+v", s)
	}
	if len(s.Replay) != 0 {
		t.Fatalf("a fresh subscription replays %d events", len(s.Replay))
	}

	h1 := m.ReserveMeta("s1", 2, desc(), Meta{Rule: "r1", SessionLabel: "aoe:1"})
	e := recvEvent(t, s)
	if e.Kind != "pending" || e.View.ID != h1.ID || e.ID != s.LastID+1 || !e.At.Equal(clk.Now()) {
		t.Fatalf("pending event = %+v (snapshot last id %d)", e, s.LastID)
	}
	if err := m.DecideIDWith(h1.ID, false, "ext:x", "too risky"); err != nil {
		t.Fatal(err)
	}
	d := recvEvent(t, s)
	if d.Kind != "decided" || d.ID != e.ID+1 || d.Decided.ID != h1.ID || d.Decided.SessionID != "s1" ||
		d.Decided.Outcome != "denied" || d.Decided.Channel != "ext:x" || d.Decided.Reason != "too risky" {
		t.Fatalf("decided event = %+v", d)
	}
}

func TestDecidedOutcomes(t *testing.T) {
	clk := newFakeClock()
	m := NewManager(time.Minute, "https://g", nil)
	m.now = clk.Now
	s, err := m.Subscribe(0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	approved := m.Reserve("a", 2, desc())
	canceled := m.Reserve("b", 2, desc())
	timedOut := m.Reserve("c", 2, desc())
	revoked := m.Reserve("d", 2, desc())
	for i := 0; i < 4; i++ {
		recvEvent(t, s)
	}
	if err := m.DecideID(approved.ID, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	canceled.Cancel()
	m.CancelSession("d")
	clk.Advance(2 * time.Minute)
	if r := timedOut.Wait(context.Background()); r.Outcome != TimedOut {
		t.Fatalf("%+v", r)
	}
	_ = revoked
	want := map[string][2]string{
		approved.ID: {"approved", "admin-cli"},
		canceled.ID: {"canceled", ""},
		timedOut.ID: {"timeout", ""},
		revoked.ID:  {"canceled", "session-revoked"},
	}
	for range want {
		e := recvEvent(t, s)
		w, ok := want[e.Decided.ID]
		if e.Kind != "decided" || !ok || e.Decided.Outcome != w[0] || e.Decided.Channel != w[1] {
			t.Fatalf("event %+v, want one of %v", e, want)
		}
		delete(want, e.Decided.ID)
	}
}

func TestRevokedReserveEmitsNothing(t *testing.T) {
	m := NewManager(time.Minute, "https://g", nil)
	m.CancelSession("gone")
	s, err := m.Subscribe(0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m.Reserve("gone", 2, desc())
	select {
	case e := <-s.C:
		t.Fatalf("event for an approval that never was pending: %+v", e)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestResumeReplaysMissedEvents(t *testing.T) {
	m := NewManager(time.Minute, "https://g", nil)
	first, _ := m.Subscribe(0, false)
	m.Reserve("a", 2, desc())
	m.Reserve("b", 2, desc())
	seen := recvEvent(t, first)
	first.Close()

	s, err := m.Subscribe(seen.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Reset || len(s.Replay) != 1 || s.Replay[0].View.SessionID != "b" || s.Replay[0].ID != seen.ID+1 {
		t.Fatalf("resume = %+v", s)
	}
	m.Reserve("c", 2, desc())
	if e := recvEvent(t, s); e.View.SessionID != "c" || e.ID != seen.ID+2 {
		t.Fatalf("live event after replay = %+v", e)
	}
}

func TestResumeOutsideBufferResets(t *testing.T) {
	m := NewManager(time.Minute, "https://g", nil)
	probe, _ := m.Subscribe(0, false)
	start := probe.LastID
	probe.Close()
	for i := 0; i < maxEvents+1; i++ {
		m.Reserve("a", 2, desc())
	}
	for name, since := range map[string]uint64{
		"older than the buffer": start,
		"from another process":  start - 1,
		"from the future":       start + maxEvents + 100,
	} {
		s, err := m.Subscribe(since, true)
		if err != nil {
			t.Fatal(err)
		}
		if !s.Reset || len(s.Pending) != maxEvents+1 || len(s.Replay) != 0 || s.LastID != start+maxEvents+1 {
			t.Errorf("%s: %+v", name, s)
		}
		s.Close()
	}
	// The oldest id still buffered minus one is the last resumable point.
	s, _ := m.Subscribe(start+1, true)
	defer s.Close()
	if s.Reset || len(s.Replay) != maxEvents {
		t.Fatalf("edge of the buffer: reset=%v replay=%d", s.Reset, len(s.Replay))
	}
}

func TestSlowSubscriberIsDroppedNotBlocking(t *testing.T) {
	m := NewManager(time.Minute, "https://g", nil)
	slow, _ := m.Subscribe(0, false)
	defer slow.Close()
	done := make(chan struct{})
	go func() {
		for i := 0; i < subQueue+5; i++ {
			m.Reserve("a", 2, desc())
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a stalled subscriber blocked Reserve")
	}
	n := 0
	for range slow.C {
		n++
	}
	if n > subQueue {
		t.Fatalf("slow subscriber received %d queued events, queue is %d", n, subQueue)
	}
	if subs := m.subCount(); subs != 0 {
		t.Fatalf("dropped subscriber still registered: %d", subs)
	}
}

func TestSubscribeLimit(t *testing.T) {
	m := NewManager(time.Minute, "https://g", nil)
	var open []*Stream
	for i := 0; i < MaxStreams; i++ {
		s, err := m.Subscribe(0, false)
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, s)
	}
	if _, err := m.Subscribe(0, false); err != ErrTooManyStreams {
		t.Fatalf("err = %v, want ErrTooManyStreams", err)
	}
	open[0].Close()
	s, err := m.Subscribe(0, false)
	if err != nil {
		t.Fatalf("slot not freed: %v", err)
	}
	s.Close()
}

func TestNoSubscribersNoLeak(t *testing.T) {
	m := NewManager(time.Minute, "https://g", nil)
	for i := 0; i < maxEvents*2; i++ {
		m.Create("a", 2, desc()).Cancel()
	}
	if n := m.bufLen(); n != maxEvents {
		t.Fatalf("event buffer holds %d, want %d", n, maxEvents)
	}
}

func (m *Manager) subCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.subs)
}

func (m *Manager) bufLen() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.events)
}

func TestSanitizeReason(t *testing.T) {
	long := strings.Repeat("ä", 200)
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"", "", true},
		{"  plain  ", "plain", true},
		{"a\nb\x00c‮d", "a b c d", true},
		{"zero​width", "zero width", true},
		{long, long, true},
		{long + "x", "", false},
		{"bad \xff utf8", "", false},
		{"‮\n ", "", true},
	} {
		got, err := SanitizeReason(tc.in)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("SanitizeReason(%q) = %q, %v; want %q ok=%v", tc.in, got, err, tc.want, tc.ok)
		}
	}
}
