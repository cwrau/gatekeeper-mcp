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
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
)

func hostReq(sessID, host string) Request {
	r := reqFor(sessID, ok)
	r.Session.Host = host
	return r
}

func hostGate(t *testing.T, tier2PerMin, maxPending int) (*env, *fakeClock, *decidingNotifier) {
	t.Helper()
	e, clk, dn := limitEnv(t, policy.Tier2)
	e.g.MaxPendingPerSession = 50
	e.g.MaxPendingGlobal = 500
	e.g.Tier2PerMinute, e.g.Tier2Burst = 600, 600
	e.g.HostTier2PerMinute = func(string) int { return tier2PerMin }
	e.g.HostMaxPending = func(string) int { return maxPending }
	return e, clk, dn
}

func cancelOnNotify(e *env, dn *decidingNotifier, sessID, host string) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dn.set(func(approval.Notification) { cancel() })
	_, err := e.g.Do(ctx, hostReq(sessID, host))
	return err
}

func TestHostTier2BucketSurvivesSessionChurn(t *testing.T) {
	e, clk, dn := hostGate(t, 3, 50)
	for i := range 3 {
		if err := cancelOnNotify(e, dn, fmt.Sprintf("s%d", i), "example-host"); !errors.Is(err, ErrApprovalCancel) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if err := cancelOnNotify(e, dn, "fresh-session", "example-host"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("a fresh session reset the host bucket: %v", err)
	}
	if err := cancelOnNotify(e, dn, "other", "other-host"); !errors.Is(err, ErrApprovalCancel) {
		t.Fatalf("another host shares the bucket: %v", err)
	}
	clk.Advance(61 * time.Second)
	if err := cancelOnNotify(e, dn, "later", "example-host"); !errors.Is(err, ErrApprovalCancel) {
		t.Fatalf("no refill: %v", err)
	}
}

func TestHostPendingCapCountsAcrossSessions(t *testing.T) {
	e, _, dn := hostGate(t, 600, 2)
	dn.set(nil)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = e.g.Do(ctx, hostReq(fmt.Sprintf("s%d", i), "example-host"))
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(e.mgr.PendingViews()) < 2 {
		if time.Now().After(deadline) {
			t.Fatal("approvals did not become pending")
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, err := e.g.Do(context.Background(), hostReq("s3", "example-host"))
	if !errors.Is(err, ErrTooManyPending) {
		t.Fatalf("err = %v", err)
	}
	if err := e.g.PendingRoom(hostReq("s4", "example-host").Session); !errors.Is(err, ErrTooManyPending) {
		t.Fatalf("PendingRoom = %v", err)
	}
	if err := e.g.PendingRoom(hostReq("s5", "").Session); err != nil {
		t.Fatalf("a session without host is limited by the host cap: %v", err)
	}
	cancel()
	wg.Wait()
}

func TestHostPendingCapCountsRecentlyClosedApprovals(t *testing.T) {
	e, clk, dn := hostGate(t, 600, 2)
	for i := range 2 {
		if err := cancelOnNotify(e, dn, fmt.Sprintf("s%d", i), "example-host"); !errors.Is(err, ErrApprovalCancel) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if err := cancelOnNotify(e, dn, "s9", "example-host"); !errors.Is(err, ErrTooManyPending) {
		t.Fatalf("session churn escaped the host cap: %v", err)
	}
	clk.Advance(61 * time.Second)
	if err := cancelOnNotify(e, dn, "s10", "example-host"); !errors.Is(err, ErrApprovalCancel) {
		t.Fatalf("closed approvals did not age out: %v", err)
	}
}

func TestHostLimitsApplyOnlyToSessionsWithAHost(t *testing.T) {
	e, _, dn := hostGate(t, 1, 1)
	for i := range 4 {
		if err := cancelOnNotify(e, dn, fmt.Sprintf("s%d", i), ""); !errors.Is(err, ErrApprovalCancel) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
}

func TestHostLimitDefaults(t *testing.T) {
	if DefaultHostTier2PerMinute != 12 || DefaultHostMaxPending != 6 {
		t.Fatal("documented defaults changed")
	}
}

type detailedErr struct{ public, detail string }

func (e detailedErr) Error() string       { return e.public }
func (e detailedErr) AuditDetail() string { return e.detail }

func TestRunFailureAuditsTheDetailAndReturnsThePublicText(t *testing.T) {
	e := newEnv(t, policy.Tier0, time.Hour)
	_, err := e.g.Do(context.Background(), req(func(context.Context) (Output, error) {
		return Output{}, detailedErr{public: "could not create the commit", detail: "git commit: fatal: /home/user/x"}
	}))
	if err == nil || err.Error() != "could not create the commit" {
		t.Fatalf("err = %v", err)
	}
	recs := e.records(t)
	last := recs[len(recs)-1]
	if last.Phase != "result" || last.Decision != "failed" || last.Error != "git commit: fatal: /home/user/x" {
		t.Fatalf("record = %+v", last)
	}
}

func TestOneHostNeverHoldsMoreThanHalfOfTheGlobalPendingCap(t *testing.T) {
	e, _, dn := hostGate(t, 600, 50)
	e.g.MaxPendingGlobal = 4
	dn.set(nil)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = e.g.Do(ctx, hostReq(fmt.Sprintf("s%d", i), "example-host"))
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(e.mgr.PendingViews()) < 2 {
		if time.Now().After(deadline) {
			t.Fatal("approvals did not become pending")
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, err := e.g.Do(context.Background(), hostReq("s3", "example-host"))
	if !errors.Is(err, ErrTooManyPending) || !strings.Contains(err.Error(), "host") {
		t.Fatalf("err = %v", err)
	}
	if err := e.g.PendingRoom(hostReq("local", "").Session); err != nil {
		t.Fatalf("a local session was blocked by one host: %v", err)
	}
	cancel()
	wg.Wait()
}
