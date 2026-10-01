package gate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

// fakeClock is a manually advanced clock for the limiters.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// decidingNotifier reacts to every approval notification with act (run
// synchronously inside Notify) and counts the notifications.
type decidingNotifier struct {
	mu  sync.Mutex
	n   int
	act func(approval.Notification)
}

func (d *decidingNotifier) Notify(_ context.Context, x approval.Notification) error {
	d.mu.Lock()
	d.n++
	act := d.act
	d.mu.Unlock()
	if x.Kind == "approval" && act != nil {
		act(x)
	}
	return nil
}

func (d *decidingNotifier) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.n
}

func (d *decidingNotifier) set(act func(approval.Notification)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.act = act
}

// limitEnv is a tier 2 gate with a fake clock and a notifier that acts on each approval.
func limitEnv(t *testing.T, tier policy.Tier) (*env, *fakeClock, *decidingNotifier) {
	t.Helper()
	e := newEnv(t, tier, time.Hour)
	dn := &decidingNotifier{}
	e.mgr = approval.NewManager(time.Hour, "https://g", dn)
	t.Cleanup(func() {
		if err := e.mgr.Close(); err != nil {
			t.Error(err)
		}
	})
	e.g.Approval, e.g.Notifier = e.mgr, nil
	clk := newClock()
	e.g.Now = clk.Now
	return e, clk, dn
}

func rateRecords(t *testing.T, e *env) []audit.Record {
	t.Helper()
	var out []audit.Record
	for _, r := range e.records(t) {
		if r.Decision == "rate-limited" {
			out = append(out, r)
		}
	}
	return out
}

// attemptCanceled runs one tier 2 request whose client cancels as soon as the
// human was notified, as a hostile cancel-and-retry loop would.
func attemptCanceled(e *env, dn *decidingNotifier, sessID string) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dn.set(func(approval.Notification) { cancel() })
	_, err := e.g.Do(ctx, reqFor(sessID, ok))
	return err
}

func TestCancelAndRetryLoopIsRateLimited(t *testing.T) {
	e, clk, dn := limitEnv(t, policy.Tier2)
	for i := range 40 {
		err := attemptCanceled(e, dn, "s1")
		if i < DefaultTier2Burst {
			if !errors.Is(err, ErrApprovalCancel) {
				t.Fatalf("attempt %d: err = %v", i, err)
			}
			continue
		}
		if !errors.Is(err, ErrRateLimited) || err.Error() != ErrRateLimited.Error() {
			t.Fatalf("attempt %d: err = %v", i, err)
		}
	}
	if n := dn.count(); n != DefaultTier2Burst {
		t.Fatalf("%d notifications for 40 attempts, want %d", n, DefaultTier2Burst)
	}
	if v := e.mgr.PendingViews(); len(v) != 0 {
		t.Fatalf("pending = %+v", v)
	}
	recs := rateRecords(t, e)
	if len(recs) != 1 {
		t.Fatalf("%d rate-limited records in one window, want 1", len(recs))
	}
	if r := recs[0]; r.Phase != "decision" || r.Tier != "2" || r.SessionID != "s1" || r.Tool != "t" ||
		r.Error != ErrRateLimited.Error() || r.ApprovalID != "" || r.Facts["k"] != "v" || r.Facts["suppressed"] != "" {
		t.Fatalf("record = %+v", r)
	}

	// A minute later the bucket is full and the closed approvals no longer count.
	clk.Advance(61 * time.Second)
	for i := range DefaultTier2Burst {
		if err := attemptCanceled(e, dn, "s1"); !errors.Is(err, ErrApprovalCancel) {
			t.Fatalf("after refill, attempt %d: %v", i, err)
		}
	}
	if err := attemptCanceled(e, dn, "s1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("after the second burst: %v", err)
	}
	if n := dn.count(); n != 2*DefaultTier2Burst {
		t.Fatalf("%d notifications, want %d", n, 2*DefaultTier2Burst)
	}
	recs = rateRecords(t, e)
	if len(recs) != 2 || recs[1].Facts["suppressed"] != fmt.Sprint(40-DefaultTier2Burst-1) {
		t.Fatalf("rate-limited records = %+v", recs)
	}
}

func TestTier2LimitRefills(t *testing.T) {
	e, clk, dn := limitEnv(t, policy.Tier2)
	dn.set(func(n approval.Notification) {
		if err := e.mgr.DecideID(n.ID, true, "admin-cli"); err != nil {
			t.Error(err)
		}
	})
	for i := range DefaultTier2Burst {
		if _, err := e.g.Do(context.Background(), req(ok)); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	// Approved requests do not count against the cap: only the bucket refuses.
	if _, err := e.g.Do(context.Background(), req(ok)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("over the burst: %v", err)
	}
	clk.Advance(9 * time.Second) // 0.9 of a token at 6 per minute
	if _, err := e.g.Do(context.Background(), req(ok)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("before the refill: %v", err)
	}
	clk.Advance(2 * time.Second)
	if _, err := e.g.Do(context.Background(), req(ok)); err != nil {
		t.Fatalf("after the refill: %v", err)
	}
	if _, err := e.g.Do(context.Background(), req(ok)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("one token refilled, two used: %v", err)
	}
}

func TestClosedApprovalsCountAgainstThePendingCap(t *testing.T) {
	for _, outcome := range []string{"denied", "canceled", "timed out"} {
		t.Run(outcome, func(t *testing.T) {
			e, clk, dn := limitEnv(t, policy.Tier2)
			e.g.Tier2Burst = 100 // only the cap is under test
			attempt := func(sessID string) error {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				dn.set(func(n approval.Notification) {
					switch outcome {
					case "denied":
						if err := e.mgr.DecideID(n.ID, false, "admin-cli"); err != nil {
							t.Error(err)
						}
					case "canceled":
						cancel()
					}
				})
				_, err := e.g.Do(ctx, reqFor(sessID, ok))
				return err
			}
			if outcome == "timed out" {
				// A short approval timeout; the gate's clock decides the closed window.
				e.mgr = approval.NewManager(20*time.Millisecond, "https://g", dn)
				e.g.Approval = e.mgr
				t.Cleanup(func() {
					if err := e.g.Approval.Close(); err != nil {
						t.Error(err)
					}
				})
			}
			want := map[string]error{"denied": ErrApprovalDenied, "canceled": ErrApprovalCancel, "timed out": ErrApprovalTimeout}[outcome]
			for i := range DefaultMaxPendingPerSession {
				if err := attempt("s1"); !errors.Is(err, want) {
					t.Fatalf("attempt %d: %v", i, err)
				}
			}
			before := dn.count()
			if err := attempt("s1"); !errors.Is(err, ErrTooManyPending) || !strings.Contains(err.Error(), "this session") {
				t.Fatalf("within the window: %v", err)
			}
			if err := e.g.PendingRoom(session.Session{ID: "s1"}); !errors.Is(err, ErrTooManyPending) {
				t.Fatalf("PendingRoom within the window: %v", err)
			}
			if dn.count() != before {
				t.Fatal("a refused request notified the human")
			}
			if err := attempt("s2"); !errors.Is(err, want) {
				t.Fatalf("other session: %v", err)
			}
			clk.Advance(59 * time.Second)
			if err := attempt("s1"); !errors.Is(err, ErrTooManyPending) {
				t.Fatalf("after 59 s: %v", err)
			}
			clk.Advance(2 * time.Second)
			if err := attempt("s1"); !errors.Is(err, want) {
				t.Fatalf("after the window: %v", err)
			}
		})
	}
}

func TestPendingRoomConsultsTheTier2LimitWithoutCharging(t *testing.T) {
	e, _, dn := limitEnv(t, policy.Tier2)
	s1 := session.Session{ID: "s1"}
	for range 10 {
		if err := e.g.PendingRoom(s1); err != nil {
			t.Fatal(err)
		}
	}
	e.g.MaxPendingPerSession = 100
	for i := range DefaultTier2Burst {
		if err := attemptCanceled(e, dn, "s1"); !errors.Is(err, ErrApprovalCancel) {
			t.Fatalf("attempt %d after PendingRoom calls: %v", i, err)
		}
	}
	if err := e.g.PendingRoom(s1); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("empty bucket: %v", err)
	}
	if err := e.g.PendingRoom(session.Session{ID: "s2"}); err != nil {
		t.Fatalf("other session: %v", err)
	}
	if n := len(rateRecords(t, e)); n != 0 {
		t.Fatalf("PendingRoom audited %d records", n)
	}
	if err := e.g.RejectRateLimited(s1, "git_push", map[string]string{"branch": "b"}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("RejectRateLimited: %v", err)
	}
	recs := rateRecords(t, e)
	if len(recs) != 1 || recs[0].Tier != "2" || recs[0].Tool != "git_push" || recs[0].Facts["branch"] != "b" {
		t.Fatalf("records = %+v", recs)
	}
}

func TestAdmitLimitsToolCallsPerSession(t *testing.T) {
	e, clk, _ := limitEnv(t, policy.Tier0)
	s1, s2 := session.Session{ID: "s1", Label: "a"}, session.Session{ID: "s2", Label: "b"}
	for i := range DefaultToolCallBurst {
		if err := e.g.Admit(s1, "git_commit", nil); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	err := e.g.Admit(s1, "git_commit", map[string]string{"repo_path": "/workspace"})
	if !errors.Is(err, ErrRateLimited) || strings.ContainsAny(err.Error(), "0123456789/") {
		t.Fatalf("over the burst: %v", err)
	}
	for i := range DefaultToolCallBurst {
		if err := e.g.Admit(s2, "git_commit", nil); err != nil {
			t.Fatalf("other session, call %d: %v", i, err)
		}
	}
	// 120 per minute: 1.1 s refill 2.2 tokens.
	clk.Advance(1100 * time.Millisecond)
	for i := range 2 {
		if err := e.g.Admit(s1, "git_commit", nil); err != nil {
			t.Fatalf("after refill, call %d: %v", i, err)
		}
	}
	if err := e.g.Admit(s1, "git_commit", nil); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("refill exhausted: %v", err)
	}
	recs := rateRecords(t, e)
	if len(recs) != 1 {
		t.Fatalf("%d rate-limited records in one window, want 1", len(recs))
	}
	if r := recs[0]; r.Phase != "decision" || r.Tier != "" || r.SessionID != "s1" || r.SessionLabel != "a" ||
		r.Tool != "git_commit" || r.Facts["repo_path"] != "/workspace" || r.Error != ErrRateLimited.Error() {
		t.Fatalf("record = %+v", r)
	}
}

func TestNegativeLimitsRefuse(t *testing.T) {
	for _, set := range []func(g *Gate){
		func(g *Gate) { g.ToolCallsPerMinute = -1 },
		func(g *Gate) { g.ToolCallBurst = -1 },
		func(g *Gate) { g.Tier2PerMinute = -1 },
		func(g *Gate) { g.Tier2Burst = -1 },
	} {
		e, _, dn := limitEnv(t, policy.Tier2)
		set(e.g)
		if err := e.g.Admit(session.Session{ID: "s1"}, "t", nil); !errors.Is(err, ErrBadConfig) {
			t.Errorf("Admit: %v", err)
		}
		if err := e.g.PendingRoom(session.Session{ID: "s1"}); !errors.Is(err, ErrBadConfig) {
			t.Errorf("PendingRoom: %v", err)
		}
		if _, err := e.g.Do(context.Background(), req(ok)); !errors.Is(err, ErrBadConfig) || dn.count() != 0 {
			t.Errorf("Do: %v (notifications %d)", err, dn.count())
		}
	}
}

func TestLimiterStateIsBounded(t *testing.T) {
	e, clk, _ := limitEnv(t, policy.Tier0)
	dead := map[string]bool{}
	var mu sync.Mutex
	e.g.Active = func(id string) bool { mu.Lock(); defer mu.Unlock(); return !dead[id] }
	e.g.ToolCallsPerMinute, e.g.ToolCallBurst = 1, 30 // a drained bucket refills in 30 minutes
	for i := range 50 {
		if err := e.g.Admit(session.Session{ID: fmt.Sprint("idle", i)}, "t", nil); err != nil {
			t.Fatal(err)
		}
	}
	drained := session.Session{ID: "drained"}
	for range 30 {
		if err := e.g.Admit(drained, "t", nil); err != nil {
			t.Fatal(err)
		}
	}
	gone := session.Session{ID: "revoked"}
	if err := e.g.Admit(gone, "t", nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	dead["revoked"] = true
	mu.Unlock()
	clk.Advance(61 * time.Second)
	if err := e.g.Admit(session.Session{ID: "other"}, "t", nil); err != nil {
		t.Fatal(err)
	}
	e.g.mu.Lock()
	_, hasRevoked := e.g.sessions["revoked"]
	n := len(e.g.sessions)
	e.g.mu.Unlock()
	if hasRevoked || n != 52 {
		t.Fatalf("after a minute: revoked kept=%v, %d entries, want 52", hasRevoked, n)
	}
	// 11 minutes idle: idle-and-full entries go, the drained one (11 of 30 tokens) stays.
	clk.Advance(10 * time.Minute)
	if err := e.g.Admit(session.Session{ID: "other"}, "t", nil); err != nil {
		t.Fatal(err)
	}
	e.g.mu.Lock()
	n = len(e.g.sessions)
	e.g.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d limiter entries left, want 2 (other, drained)", n)
	}
	allowed := 0
	for e.g.Admit(drained, "t", nil) == nil {
		allowed++
		if allowed > 30 {
			break
		}
	}
	if allowed != 11 {
		t.Fatalf("drained session got %d calls after 11 minutes, want 11", allowed)
	}
}
