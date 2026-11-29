package gate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

type memNotifier struct {
	mu   sync.Mutex
	list []approval.Notification
}

func (n *memNotifier) Notify(_ context.Context, x approval.Notification) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.list = append(n.list, x)
	return nil
}

func (n *memNotifier) byKind(kind string) []approval.Notification {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []approval.Notification
	for _, x := range n.list {
		if x.Kind == kind {
			out = append(out, x)
		}
	}
	return out
}

// waitN waits until at least want notifications of kind arrived and returns them.
func (n *memNotifier) waitN(t *testing.T, kind string, want int) []approval.Notification {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := n.byKind(kind)
		if len(got) >= want {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d %q notifications, want %d", len(got), kind, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (n *memNotifier) waitFor(t *testing.T, kind string) approval.Notification {
	t.Helper()
	return n.waitN(t, kind, 1)[0]
}

type env struct {
	g     *Gate
	notif *memNotifier
	mgr   *approval.Manager
	audit string
}

func rules(tier policy.Tier) *policy.Config {
	return &policy.Config{Rules: []policy.Rule{policy.ToolRule("t", tier)}}
}

func newEnv(t *testing.T, tier policy.Tier, timeout time.Duration) *env {
	t.Helper()
	n := &memNotifier{}
	mgr := approval.NewManager(timeout, "https://g", n)
	ap := filepath.Join(t.TempDir(), "audit", "a.jsonl")
	al, err := audit.Open(ap)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := al.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			t.Error(err)
		}
	})
	cfg := rules(tier)
	return &env{g: &Gate{Policy: func() *policy.Config { return cfg }, Approval: mgr, Notifier: n, Audit: al}, notif: n, mgr: mgr, audit: ap}
}

func (e *env) records(t *testing.T) []audit.Record {
	t.Helper()
	f, err := os.Open(e.audit)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []audit.Record
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r audit.Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func decisions(recs []audit.Record) string {
	var seen []string
	for _, r := range recs {
		seen = append(seen, r.Phase+":"+r.Decision)
	}
	return strings.Join(seen, ",")
}

func reqFor(sessID string, run func(context.Context) (Output, error)) Request {
	return Request{
		Session: session.Session{ID: sessID, Label: "lab"}, Tool: "t", Action: policy.Action{Tool: "t"},
		Desc: approval.Desc{Tool: "t", Facts: map[string]string{"k": "v"}}, Run: run,
	}
}

func req(run func(context.Context) (Output, error)) Request { return reqFor("s1", run) }

func ok(context.Context) (Output, error) { return Output{Stdout: "done"}, nil }

// runCounter returns a Run func that records how often it ran.
func runCounter() (*atomic.Int32, func(context.Context) (Output, error)) {
	var n atomic.Int32
	return &n, func(context.Context) (Output, error) { n.Add(1); return Output{Stdout: "done"}, nil }
}

func TestTier0RunsAndLogs(t *testing.T) {
	e := newEnv(t, policy.Tier0, time.Second)
	out, err := e.g.Do(context.Background(), req(ok))
	if err != nil || out.Stdout != "done" {
		t.Fatalf("%v %+v", err, out)
	}
	recs := e.records(t)
	if decisions(recs) != "decision:allowed,result:executed" {
		t.Fatalf("records = %+v", recs)
	}
	r := recs[1]
	if r.ExitCode == nil || *r.ExitCode != 0 || r.DurationMS == nil || r.Tier != "0" || r.SessionID != "s1" ||
		r.SessionLabel != "lab" || r.Tool != "t" || r.Facts["k"] != "v" || r.RequestID == "" || r.RequestID != recs[0].RequestID {
		t.Fatalf("result record = %+v", r)
	}
	if len(e.notif.byKind("info")) != 0 {
		t.Fatal("tier 0 notified")
	}
}

func TestDenyDoesNotRun(t *testing.T) {
	e := newEnv(t, policy.Deny, time.Second)
	n, run := runCounter()
	_, err := e.g.Do(context.Background(), req(run))
	if !errors.Is(err, ErrDenied) || n.Load() != 0 {
		t.Fatalf("err=%v ran=%d", err, n.Load())
	}
	if recs := e.records(t); len(recs) != 1 || recs[0].Decision != "denied" || recs[0].Tier != "deny" || recs[0].Error == "" {
		t.Fatalf("records = %+v", recs)
	}
}

func TestUnmatchedToolIsDenied(t *testing.T) {
	e := newEnv(t, policy.Tier0, time.Second)
	n, run := runCounter()
	r := req(run)
	r.Action.Tool, r.Tool = "other", "other"
	if _, err := e.g.Do(context.Background(), r); !errors.Is(err, ErrDenied) || n.Load() != 0 {
		t.Fatalf("err=%v ran=%d", err, n.Load())
	}
}

func TestMissingPolicyOrBadTierDenies(t *testing.T) {
	for name, mod := range map[string]func(*Gate){
		"nil policy func": func(g *Gate) { g.Policy = nil },
		"nil config":      func(g *Gate) { g.Policy = func() *policy.Config { return nil } },
		"tier 3":          func(g *Gate) { c := rules(policy.Tier(3)); g.Policy = func() *policy.Config { return c } },
		"tier -2":         func(g *Gate) { c := rules(policy.Tier(-2)); g.Policy = func() *policy.Config { return c } },
		"rule without tier": func(g *Gate) {
			r := policy.ToolRule("t", policy.Tier0)
			r.Tier = nil
			c := &policy.Config{Rules: []policy.Rule{r}}
			g.Policy = func() *policy.Config { return c }
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, policy.Tier0, time.Second)
			mod(e.g)
			n, run := runCounter()
			if _, err := e.g.Do(context.Background(), req(run)); !errors.Is(err, ErrDenied) || n.Load() != 0 {
				t.Fatalf("err=%v ran=%d", err, n.Load())
			}
			if recs := e.records(t); len(recs) != 1 || recs[0].Decision != "denied" {
				t.Fatalf("records = %+v", recs)
			}
		})
	}
}

func TestTier1NotifiesAfterRun(t *testing.T) {
	e := newEnv(t, policy.Tier1, time.Second)
	var ranBeforeNotify atomic.Bool
	_, err := e.g.Do(context.Background(), req(func(context.Context) (Output, error) {
		ranBeforeNotify.Store(len(e.notif.byKind("info")) == 0)
		return Output{}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	n := e.notif.waitFor(t, "info")
	if !ranBeforeNotify.Load() || n.Tier != 1 || n.URL != "" || n.Summary != `t k="v" -> executed` {
		t.Fatalf("notification = %+v (ran before notify: %v)", n, ranBeforeNotify.Load())
	}
	if recs := e.records(t); decisions(recs) != "decision:allowed,result:executed" || recs[0].Tier != "1" {
		t.Fatalf("records = %+v", recs)
	}
}

// InfoSummary replaces the Desc text of the tier 1 notification; without it
// the notification is unchanged.
func TestTier1InfoSummaryReplacesDescFacts(t *testing.T) {
	for _, tc := range []struct {
		name, info, want string
		leaksFact        bool
	}{
		{"set", "mcp:x/y args=\"a\"", `mcp:x/y args="a" -> executed`, false},
		{"unset", "", `t k="v" -> executed`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, policy.Tier1, time.Second)
			r := req(ok)
			r.InfoSummary = tc.info
			if _, err := e.g.Do(context.Background(), r); err != nil {
				t.Fatal(err)
			}
			n := e.notif.waitFor(t, "info")
			if n.Summary != tc.want || strings.Contains(n.Summary, `"v"`) != tc.leaksFact {
				t.Fatalf("summary = %q, want %q", n.Summary, tc.want)
			}
		})
	}
}

func TestTier2BlocksUntilApproved(t *testing.T) {
	e := newEnv(t, policy.Tier2, 2*time.Second)
	ran := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := e.g.Do(context.Background(), req(func(context.Context) (Output, error) { close(ran); return Output{}, nil }))
		done <- err
	}()
	n := e.notif.waitFor(t, "approval")
	select {
	case <-ran:
		t.Fatal("ran before approval")
	case <-time.After(50 * time.Millisecond):
	}
	if err := e.mgr.DecideID(n.ID, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	select {
	case <-ran:
	default:
		t.Fatal("did not run after approval")
	}
	recs := e.records(t)
	if decisions(recs) != "decision:pending-approval,decision:approved,result:executed" {
		t.Fatalf("decisions = %s", decisions(recs))
	}
	if recs[0].ApprovalID != n.ID || recs[1].ApprovalID != n.ID || recs[1].Channel != "admin-cli" || recs[0].Tier != "2" {
		t.Fatalf("records = %+v", recs)
	}
}

func TestTier2DenyTimeoutAndCancel(t *testing.T) {
	t.Run("denied", func(t *testing.T) {
		e := newEnv(t, policy.Tier2, 2*time.Second)
		cnt, run := runCounter()
		done := make(chan error, 1)
		go func() { _, err := e.g.Do(context.Background(), req(run)); done <- err }()
		n := e.notif.waitFor(t, "approval")
		if err := e.mgr.DecideID(n.ID, false, "admin-cli"); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrApprovalDenied) || cnt.Load() != 0 {
			t.Fatalf("err=%v ran=%d", err, cnt.Load())
		}
		if d := decisions(e.records(t)); d != "decision:pending-approval,decision:approval-denied" {
			t.Fatalf("decisions = %s", d)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		e := newEnv(t, policy.Tier2, 40*time.Millisecond)
		cnt, run := runCounter()
		if _, err := e.g.Do(context.Background(), req(run)); !errors.Is(err, ErrApprovalTimeout) || cnt.Load() != 0 {
			t.Fatalf("err=%v ran=%d", err, cnt.Load())
		}
		if d := decisions(e.records(t)); d != "decision:pending-approval,decision:approval-timeout" {
			t.Fatalf("decisions = %s", d)
		}
	})
	t.Run("context canceled", func(t *testing.T) {
		e := newEnv(t, policy.Tier2, 2*time.Second)
		cnt, run := runCounter()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { _, err := e.g.Do(ctx, req(run)); done <- err }()
		e.notif.waitFor(t, "approval")
		cancel()
		err := <-done
		if !errors.Is(err, ErrApprovalCancel) || !errors.Is(err, context.Canceled) || cnt.Load() != 0 {
			t.Fatalf("err=%v ran=%d", err, cnt.Load())
		}
		if d := decisions(e.records(t)); d != "decision:pending-approval,decision:approval-canceled" {
			t.Fatalf("decisions = %s", d)
		}
		if v := e.mgr.PendingViews(); len(v) != 0 {
			t.Fatalf("approval still pending after cancel: %+v", v)
		}
	})
}

func TestStateChangedAfterApprovalIsRefused(t *testing.T) {
	e := newEnv(t, policy.Tier2, 2*time.Second)
	cnt, run := runCounter()
	r := req(run)
	r.Verify = func(context.Context) (approval.Desc, error) {
		return approval.Desc{Tool: "t", Facts: map[string]string{"k": "CHANGED"}}, nil
	}
	done := make(chan error, 1)
	go func() { _, err := e.g.Do(context.Background(), r); done <- err }()
	n := e.notif.waitFor(t, "approval")
	if err := e.mgr.DecideID(n.ID, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrStateChanged) || cnt.Load() != 0 {
		t.Fatalf("err=%v ran=%d", err, cnt.Load())
	}
	recs := e.records(t)
	if d := decisions(recs); d != "decision:pending-approval,decision:state-changed" || recs[1].Error == "" {
		t.Fatalf("records = %+v", recs)
	}
}

func TestVerifySameStateRuns(t *testing.T) {
	e := newEnv(t, policy.Tier2, 2*time.Second)
	cnt, run := runCounter()
	r := req(run)
	var verified atomic.Int32
	r.Verify = func(context.Context) (approval.Desc, error) {
		verified.Add(1)
		return approval.Desc{Tool: "t", Facts: map[string]string{"k": "v"}}, nil
	}
	done := make(chan error, 1)
	go func() { _, err := e.g.Do(context.Background(), r); done <- err }()
	n := e.notif.waitFor(t, "approval")
	if verified.Load() != 0 {
		t.Fatal("Verify ran before the approval")
	}
	if err := e.mgr.DecideID(n.ID, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || cnt.Load() != 1 || verified.Load() != 1 {
		t.Fatalf("err=%v ran=%d verified=%d", err, cnt.Load(), verified.Load())
	}
}

func TestVerifyErrorIsRefused(t *testing.T) {
	e := newEnv(t, policy.Tier2, 2*time.Second)
	cnt, run := runCounter()
	r := req(run)
	r.Verify = func(context.Context) (approval.Desc, error) { return approval.Desc{}, errors.New("forge down") }
	done := make(chan error, 1)
	go func() { _, err := e.g.Do(context.Background(), r); done <- err }()
	n := e.notif.waitFor(t, "approval")
	if err := e.mgr.DecideID(n.ID, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrStateChanged) || !strings.Contains(err.Error(), "forge down") || cnt.Load() != 0 {
		t.Fatalf("err=%v ran=%d", err, cnt.Load())
	}
}

// The approval is bound to the facts it was created with: if the request's
// Desc differs from what the human approved, it must not run (checked in-package
// because a concurrent mutation through Do would be a data race by itself).
func TestApprovedHashMustMatchRequestDesc(t *testing.T) {
	e := newEnv(t, policy.Tier2, 2*time.Second)
	r := req(ok)
	h := e.mgr.Create("s1", 2, approval.Desc{Tool: "t", Facts: map[string]string{"k": "other"}})
	if err := e.mgr.DecideID(h.ID, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := e.g.awaitApproval(context.Background(), r, "id", "2", h, limits{}); !errors.Is(err, ErrStateChanged) {
		t.Fatalf("err = %v", err)
	}
	h2 := e.mgr.Create("s1", 2, r.Desc)
	if err := e.mgr.DecideID(h2.ID, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := e.g.awaitApproval(context.Background(), r, "id2", "2", h2, limits{}); err != nil {
		t.Fatalf("matching desc refused: %v", err)
	}
}

func TestNonZeroExitIsError(t *testing.T) {
	e := newEnv(t, policy.Tier0, time.Second)
	out, err := e.g.Do(context.Background(), req(func(context.Context) (Output, error) {
		return Output{ExitCode: 3, Stderr: "  boom\n"}, nil
	}))
	if !errors.Is(err, ErrExitCode) || err.Error() != "command failed: exit 3: boom" || out.ExitCode != 3 {
		t.Fatalf("%v %+v", err, out)
	}
	recs := e.records(t)
	last := recs[len(recs)-1]
	if last.Decision != "failed" || last.ExitCode == nil || *last.ExitCode != 3 || !strings.Contains(last.Error, "boom") {
		t.Fatalf("records = %+v", recs)
	}
}

func TestAuditFailureRefusesAction(t *testing.T) {
	for _, tier := range []policy.Tier{policy.Tier0, policy.Tier1, policy.Tier2} {
		t.Run(tier.String(), func(t *testing.T) {
			e := newEnv(t, tier, time.Second)
			if err := e.g.Audit.Close(); err != nil {
				t.Fatal(err)
			}
			cnt, run := runCounter()
			_, err := e.g.Do(context.Background(), req(run))
			if !errors.Is(err, ErrAudit) || cnt.Load() != 0 {
				t.Fatalf("err=%v ran=%d", err, cnt.Load())
			}
			if v := e.mgr.PendingViews(); len(v) != 0 {
				t.Fatalf("approval left pending: %+v", v)
			}
		})
	}
}

func TestDenyWithBrokenAuditReportsBoth(t *testing.T) {
	e := newEnv(t, policy.Deny, time.Second)
	if err := e.g.Audit.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := e.g.Do(context.Background(), req(ok))
	if !errors.Is(err, ErrDenied) || !errors.Is(err, ErrAudit) {
		t.Fatalf("err = %v", err)
	}
	if err := e.g.Reject(session.Session{ID: "s1"}, "t", nil, "bad"); !errors.Is(err, ErrRejected) || !errors.Is(err, ErrAudit) {
		t.Fatalf("Reject err = %v", err)
	}
}

func TestAuditFailureAfterApprovalRefusesAction(t *testing.T) {
	e := newEnv(t, policy.Tier2, 2*time.Second)
	cnt, run := runCounter()
	done := make(chan error, 1)
	go func() { _, err := e.g.Do(context.Background(), req(run)); done <- err }()
	n := e.notif.waitFor(t, "approval")
	if err := e.g.Audit.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.mgr.DecideID(n.ID, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrAudit) || cnt.Load() != 0 {
		t.Fatalf("err=%v ran=%d", err, cnt.Load())
	}
}

func TestResultAuditFailureIsReported(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	e := newEnv(t, policy.Tier0, time.Second)
	out, err := e.g.Do(context.Background(), req(func(context.Context) (Output, error) {
		if err := e.g.Audit.Close(); err != nil {
			return Output{}, err
		}
		return Output{Stdout: "done"}, nil
	}))
	if !errors.Is(err, ErrAudit) || !strings.Contains(err.Error(), "action ran") || out.Stdout != "done" {
		t.Fatalf("%v %+v", err, out)
	}
	if !strings.Contains(logs.String(), "audit result write failed") {
		t.Fatalf("logs = %q", logs.String())
	}
}

func TestRunErrorIsReported(t *testing.T) {
	e := newEnv(t, policy.Tier0, time.Second)
	_, err := e.g.Do(context.Background(), req(func(context.Context) (Output, error) {
		return Output{}, fmt.Errorf("exec failed: %w", context.Canceled)
	}))
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "exec failed") {
		t.Fatalf("err = %v", err)
	}
	recs := e.records(t)
	if last := recs[len(recs)-1]; last.Decision != "failed" || last.Error != "exec failed: context canceled" {
		t.Fatalf("records = %+v", recs)
	}
}

func TestRejectIsAudited(t *testing.T) {
	e := newEnv(t, policy.Tier0, time.Second)
	err := e.g.Reject(session.Session{ID: "s9", Label: "x"}, "git_push", map[string]string{"branch": "b"}, "invalid ref")
	if !errors.Is(err, ErrRejected) || err.Error() != "rejected: invalid ref" {
		t.Fatalf("err = %v", err)
	}
	recs := e.records(t)
	if len(recs) != 1 {
		t.Fatalf("records = %+v", recs)
	}
	r := recs[0]
	if r.Phase != "decision" || r.Decision != "denied" || r.Tier != "deny" || r.Error != "invalid ref" ||
		r.SessionID != "s9" || r.Tool != "git_push" || r.Facts["branch"] != "b" || r.RequestID == "" {
		t.Fatalf("record = %+v", r)
	}
}

// startTier2 fires n tier 2 requests at once and returns their result channel.
func startTier2(e *env, sessions []string, n int, ran *atomic.Int32) chan error {
	res := make(chan error, n)
	start := make(chan struct{})
	for i := range n {
		r := reqFor(sessions[i%len(sessions)], func(context.Context) (Output, error) { ran.Add(1); return Output{}, nil })
		go func() {
			<-start
			_, err := e.g.Do(context.Background(), r)
			res <- err
		}()
	}
	close(start)
	return res
}

func TestPendingCaps(t *testing.T) {
	for _, tc := range []struct {
		name      string
		sessions  int
		requests  int
		perSess   int
		global    int
		wantAlive int
	}{
		{"per session default", 1, 40, 0, 0, DefaultMaxPendingPerSession},
		{"global default", 15, 60, 0, 0, DefaultMaxPendingGlobal},
		{"custom", 4, 40, 2, 5, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, policy.Tier2, 5*time.Second)
			e.g.MaxPendingPerSession, e.g.MaxPendingGlobal = tc.perSess, tc.global
			e.g.Tier2Burst = tc.requests // only the caps are under test here
			perSess := tc.perSess
			if perSess == 0 {
				perSess = DefaultMaxPendingPerSession
			}
			var sessions []string
			for i := range tc.sessions {
				sessions = append(sessions, fmt.Sprintf("s%d", i))
			}
			var ran atomic.Int32
			res := startTier2(e, sessions, tc.requests, &ran)
			refused := 0
			for refused < tc.requests-tc.wantAlive {
				select {
				case err := <-res:
					if !errors.Is(err, ErrTooManyPending) {
						t.Fatalf("unexpected result %v", err)
					}
					refused++
				case <-time.After(5 * time.Second):
					t.Fatalf("only %d refused", refused)
				}
			}
			views := e.mgr.PendingViews()
			per := map[string]int{}
			for _, v := range views {
				per[v.SessionID]++
			}
			if len(views) != tc.wantAlive {
				t.Fatalf("pending = %d, want %d", len(views), tc.wantAlive)
			}
			for s, c := range per {
				if c > perSess {
					t.Fatalf("session %s has %d pending, cap %d", s, c, perSess)
				}
			}
			notes := e.notif.waitN(t, "approval", tc.wantAlive)
			time.Sleep(20 * time.Millisecond)
			if notes = e.notif.byKind("approval"); len(notes) != tc.wantAlive {
				t.Fatalf("%d approval notifications, want %d", len(notes), tc.wantAlive)
			}
			for _, n := range notes {
				if err := e.mgr.DecideID(n.ID, false, "admin-cli"); err != nil {
					t.Fatal(err)
				}
			}
			for range tc.wantAlive {
				if err := <-res; !errors.Is(err, ErrApprovalDenied) {
					t.Fatalf("err = %v", err)
				}
			}
			if ran.Load() != 0 {
				t.Fatalf("ran %d", ran.Load())
			}
			capDenied := 0
			for _, r := range e.records(t) {
				if r.Decision == "denied" && strings.Contains(r.Error, "approvals") && r.ApprovalID == "" && r.Tier == "2" {
					capDenied++
				}
			}
			if capDenied != tc.requests-tc.wantAlive {
				t.Fatalf("%d cap denials audited, want %d", capDenied, tc.requests-tc.wantAlive)
			}
		})
	}
}

func TestPendingCapFreesAfterDecision(t *testing.T) {
	e := newEnv(t, policy.Tier2, 5*time.Second)
	e.g.MaxPendingPerSession = 1
	cnt, run := runCounter()
	done := make(chan error, 1)
	go func() { _, err := e.g.Do(context.Background(), req(run)); done <- err }()
	n := e.notif.waitFor(t, "approval")
	if _, err := e.g.Do(context.Background(), req(run)); !errors.Is(err, ErrTooManyPending) {
		t.Fatalf("second request: %v", err)
	}
	other := reqFor("s2", run)
	done2 := make(chan error, 1)
	go func() { _, err := e.g.Do(context.Background(), other); done2 <- err }()
	n2 := e.notif.waitN(t, "approval", 2)
	if err := e.mgr.DecideID(n.ID, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, x := range n2 {
		if x.ID != n.ID {
			if err := e.mgr.DecideID(x.ID, true, "admin-cli"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := <-done2; err != nil {
		t.Fatal(err)
	}
	done3 := make(chan error, 1)
	go func() { _, err := e.g.Do(context.Background(), req(run)); done3 <- err }()
	n3 := e.notif.waitN(t, "approval", 3)
	if err := e.mgr.DecideID(n3[2].ID, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done3; err != nil || cnt.Load() != 3 {
		t.Fatalf("err=%v ran=%d", err, cnt.Load())
	}
}

func TestNegativeCapRefusesTier2(t *testing.T) {
	e := newEnv(t, policy.Tier2, time.Second)
	e.g.MaxPendingGlobal = -1
	cnt, run := runCounter()
	if _, err := e.g.Do(context.Background(), req(run)); !errors.Is(err, ErrBadConfig) || cnt.Load() != 0 {
		t.Fatalf("err=%v ran=%d", err, cnt.Load())
	}
	if len(e.mgr.PendingViews()) != 0 {
		t.Fatal("approval created despite invalid cap")
	}
}

func TestBrokenAuditSendsNoApprovalNotification(t *testing.T) {
	e := newEnv(t, policy.Tier2, time.Second)
	if err := e.g.Audit.Close(); err != nil {
		t.Fatal(err)
	}
	cnt, run := runCounter()
	if _, err := e.g.Do(context.Background(), req(run)); !errors.Is(err, ErrAudit) || cnt.Load() != 0 {
		t.Fatalf("err=%v ran=%d", err, cnt.Load())
	}
	time.Sleep(50 * time.Millisecond)
	e.notif.mu.Lock()
	n := len(e.notif.list)
	e.notif.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d notifications sent although the pending record could not be audited", n)
	}
	if len(e.mgr.PendingViews()) != 0 {
		t.Fatal("reservation left pending")
	}
}

// auditPeekNotifier records, at notification time, which decisions the audit log already holds.
type auditPeekNotifier struct {
	e    *env
	t    *testing.T
	seen chan string
}

func (a *auditPeekNotifier) Notify(_ context.Context, n approval.Notification) error {
	f, err := os.ReadFile(a.e.audit)
	if err != nil {
		a.seen <- "read error: " + err.Error()
		return nil
	}
	a.seen <- string(f)
	return nil
}

func TestPendingRecordIsWrittenBeforeTheNotification(t *testing.T) {
	e := newEnv(t, policy.Tier2, 2*time.Second)
	peek := &auditPeekNotifier{e: e, t: t, seen: make(chan string, 1)}
	e.mgr = approval.NewManager(2*time.Second, "https://g", peek)
	e.g.Approval = e.mgr
	cnt, run := runCounter()
	done := make(chan error, 1)
	go func() { _, err := e.g.Do(context.Background(), req(run)); done <- err }()
	var logged string
	select {
	case logged = <-peek.seen:
	case <-time.After(5 * time.Second):
		t.Fatal("no notification")
	}
	if !strings.Contains(logged, `"decision":"pending-approval"`) {
		t.Fatalf("audit at notification time = %q", logged)
	}
	v := e.mgr.PendingViews()
	if len(v) != 1 {
		t.Fatalf("pending = %+v", v)
	}
	if err := e.mgr.DecideID(v[0].ID, false, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrApprovalDenied) || cnt.Load() != 0 {
		t.Fatalf("err=%v ran=%d", err, cnt.Load())
	}
}

func TestCapRefusalHasNoCounts(t *testing.T) {
	e := newEnv(t, policy.Tier2, 5*time.Second)
	e.g.MaxPendingPerSession, e.g.MaxPendingGlobal = 1, 2
	_, run := runCounter()
	done := make(chan error, 2)
	go func() { _, err := e.g.Do(context.Background(), reqFor("a", run)); done <- err }()
	go func() { _, err := e.g.Do(context.Background(), reqFor("b", run)); done <- err }()
	notes := e.notif.waitN(t, "approval", 2)
	for _, sess := range []string{"a", "c"} {
		_, err := e.g.Do(context.Background(), reqFor(sess, run))
		if !errors.Is(err, ErrTooManyPending) || strings.ContainsAny(err.Error(), "0123456789") {
			t.Fatalf("%s: err = %v", sess, err)
		}
	}
	for _, n := range notes {
		if err := e.mgr.DecideID(n.ID, false, "admin-cli"); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := <-done; !errors.Is(err, ErrApprovalDenied) {
			t.Fatal(err)
		}
	}
}

func TestRequestPolicySnapshotIsUsed(t *testing.T) {
	e := newEnv(t, policy.Deny, time.Second)
	cnt, run := runCounter()
	r := req(run)
	r.Policy = rules(policy.Tier0)
	if _, err := e.g.Do(context.Background(), r); err != nil || cnt.Load() != 1 {
		t.Fatalf("snapshot ignored: err=%v ran=%d", err, cnt.Load())
	}
	e2 := newEnv(t, policy.Tier0, time.Second)
	r2 := req(run)
	r2.Policy = rules(policy.Deny)
	if _, err := e2.g.Do(context.Background(), r2); !errors.Is(err, ErrDenied) || cnt.Load() != 1 {
		t.Fatalf("snapshot ignored: err=%v ran=%d", err, cnt.Load())
	}
}

// blockingNotifier holds every notification until its context ends.
type blockingNotifier struct {
	inFlight, maxInFlight, started, finished atomic.Int32
}

func (b *blockingNotifier) Notify(ctx context.Context, _ approval.Notification) error {
	b.started.Add(1)
	n := b.inFlight.Add(1)
	for {
		m := b.maxInFlight.Load()
		if n <= m || b.maxInFlight.CompareAndSwap(m, n) {
			break
		}
	}
	<-ctx.Done()
	b.inFlight.Add(-1)
	b.finished.Add(1)
	return ctx.Err()
}

func TestTier1NotificationsAreBoundedAndStopOnClose(t *testing.T) {
	logs := &lockedWriter{w: &bytes.Buffer{}}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	e := newEnv(t, policy.Tier1, time.Second)
	bn := &blockingNotifier{}
	e.g.Notifier = bn
	for range 20 {
		if _, err := e.g.Do(context.Background(), req(ok)); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for bn.started.Load() < maxInfoInFlight && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	if s, m := bn.started.Load(), bn.maxInFlight.Load(); s != maxInfoInFlight || m != maxInfoInFlight {
		t.Fatalf("started %d, max in flight %d, want %d", s, m, maxInfoInFlight)
	}
	e.g.Close()
	for bn.finished.Load() < maxInfoInFlight && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if f := bn.finished.Load(); f != maxInfoInFlight {
		t.Fatalf("finished %d after Close", f)
	}
	if _, err := e.g.Do(context.Background(), req(ok)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if s := bn.started.Load(); s != maxInfoInFlight {
		t.Fatalf("notification started after Close (%d)", s)
	}
	out := logs.String()
	if c := strings.Count(out, "too many in flight"); c != 20-maxInfoInFlight {
		t.Fatalf("%d drops logged, want %d:\n%s", c, 20-maxInfoInFlight, out)
	}
	if !strings.Contains(out, "gate closed") {
		t.Fatalf("drop after Close not logged:\n%s", out)
	}
}

type lockedWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func (l *lockedWriter) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.String()
}

// ---------------------------------------------------------------- fix round 2

func TestRejectReasonIsBounded(t *testing.T) {
	e := newEnv(t, policy.Tier0, time.Second)
	sess := session.Session{ID: "s1", Label: "lab"}
	for _, tc := range []struct {
		name, reason, want string
	}{
		{"at the bound", strings.Repeat("é", maxReasonRunes), strings.Repeat("é", maxReasonRunes)},
		{"one over", strings.Repeat("é", maxReasonRunes+1), strings.Repeat("é", maxReasonRunes-14) + "...[truncated]"},
		{"huge", strings.Repeat("x", 1<<16), strings.Repeat("x", maxReasonRunes-14) + "...[truncated]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := e.g.Reject(sess, "t", nil, tc.reason)
			if !errors.Is(err, ErrRejected) || err.Error() != "rejected: "+tc.want {
				t.Fatalf("err = %.80q...", err)
			}
			recs := e.records(t)
			r := recs[len(recs)-1]
			if r.Error != tc.want || utf8.RuneCountInString(r.Error) > maxReasonRunes {
				t.Fatalf("audited reason has %d runes", utf8.RuneCountInString(r.Error))
			}
		})
	}
}

func TestTamperIsAuditedAndAlerted(t *testing.T) {
	e := newEnv(t, policy.Tier0, time.Second)
	sess := session.Session{ID: "s1", Label: "lab"}
	long := strings.Repeat("r", 2000)
	if err := e.g.Tamper(sess, "git_commit", map[string]string{"repo": "/h/p"}, long); err != nil {
		t.Fatal(err)
	}
	recs := e.records(t)
	if len(recs) != 1 {
		t.Fatalf("records = %+v", recs)
	}
	r := recs[0]
	want := BoundReason(long)
	if r.Phase != "alert" || r.Decision != "tamper-detected" || r.SessionID != "s1" || r.SessionLabel != "lab" ||
		r.Tool != "git_commit" || r.Facts["repo"] != "/h/p" || r.Error != want || r.RequestID == "" || len([]rune(want)) != maxReasonRunes {
		t.Fatalf("record = %+v", r)
	}
	a := e.notif.waitFor(t, "alert")
	if a.ID != r.RequestID || a.URL != "" || !strings.Contains(a.Summary, want) || !strings.Contains(a.Summary, `"lab"`) {
		t.Fatalf("alert = %+v", a)
	}
	time.Sleep(20 * time.Millisecond)
	if n := len(e.notif.byKind("alert")); n != 1 {
		t.Fatalf("%d alerts", n)
	}
}

func TestTamperWithBrokenAuditReportsIt(t *testing.T) {
	e := newEnv(t, policy.Tier0, time.Second)
	e.g.Audit = nil
	if err := e.g.Tamper(session.Session{ID: "s1"}, "t", nil, "x"); !errors.Is(err, ErrAudit) {
		t.Fatalf("err = %v", err)
	}
	e.notif.waitFor(t, "alert") // the human is still alerted
}

func TestPendingRoomIsNonBinding(t *testing.T) {
	e := newEnv(t, policy.Tier2, time.Minute)
	e.g.MaxPendingGlobal = 4
	s1, s2 := session.Session{ID: "s1"}, session.Session{ID: "s2"}
	if err := e.g.PendingRoom(s1); err != nil {
		t.Fatal(err)
	}
	if n := len(e.mgr.PendingViews()); n != 0 {
		t.Fatalf("PendingRoom reserved %d approvals", n)
	}
	for range DefaultMaxPendingPerSession {
		e.mgr.Reserve("s1", int(policy.Tier2), approval.Desc{Tool: "t"})
	}
	if err := e.g.PendingRoom(s1); !errors.Is(err, ErrTooManyPending) || !strings.Contains(err.Error(), "this session") {
		t.Fatalf("per-session cap: %v", err)
	}
	if err := e.g.PendingRoom(s2); err != nil {
		t.Fatalf("other session: %v", err)
	}
	e.mgr.Reserve("s3", int(policy.Tier2), approval.Desc{Tool: "t"})
	if err := e.g.PendingRoom(s2); !errors.Is(err, ErrTooManyPending) || strings.Contains(err.Error(), "this session") {
		t.Fatalf("global cap: %v", err)
	}
	e.g.MaxPendingGlobal = -1
	if err := e.g.PendingRoom(s2); !errors.Is(err, ErrBadConfig) {
		t.Fatalf("negative cap: %v", err)
	}
	if len(e.notif.byKind("approval")) != 0 || len(e.records(t)) != 0 {
		t.Fatal("PendingRoom notified or audited")
	}
}

// infoOrAlertNotifier blocks info notifications until their context ends and records alerts.
type infoOrAlertNotifier struct {
	blockingNotifier
	mem memNotifier
}

func (n *infoOrAlertNotifier) Notify(ctx context.Context, x approval.Notification) error {
	if x.Kind == "info" {
		return n.blockingNotifier.Notify(ctx, x)
	}
	return n.mem.Notify(ctx, x)
}

// Tier 1 notification spam cannot starve alerts: they have their own slots.
func TestAlertsGetThroughWhileInfoSlotsAreFull(t *testing.T) {
	e := newEnv(t, policy.Tier1, time.Second)
	n := &infoOrAlertNotifier{}
	e.g.Notifier = n
	t.Cleanup(e.g.Close)
	for range maxInfoInFlight {
		if _, err := e.g.Do(context.Background(), req(ok)); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for n.started.Load() < maxInfoInFlight && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s := n.started.Load(); s != maxInfoInFlight {
		t.Fatalf("info notifications in flight = %d, want %d", s, maxInfoInFlight)
	}
	if err := e.g.Tamper(session.Session{ID: "s1", Label: "lab"}, "t", nil, "swap"); err != nil {
		t.Fatal(err)
	}
	if a := n.mem.waitFor(t, "alert"); !strings.Contains(a.Summary, "swap") {
		t.Fatalf("alert = %+v", a)
	}
}

func TestApprovedActionSurvivesCallerCancel(t *testing.T) {
	e := newEnv(t, policy.Tier2, 5*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, release := make(chan context.Context, 1), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := e.g.Do(ctx, req(func(rc context.Context) (Output, error) {
			started <- rc
			<-release
			return Output{Stdout: "done"}, rc.Err()
		}))
		done <- err
	}()
	n := e.notif.waitFor(t, "approval")
	if err := e.mgr.DecideID(n.ID, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	var rc context.Context
	select {
	case rc = <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("action did not start")
	}
	cancel() // the client disconnects while the approved action runs
	time.Sleep(50 * time.Millisecond)
	if err := rc.Err(); err != nil {
		t.Fatalf("started action was cancelled with the caller: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("Do = %v", err)
	}
	if got := decisions(e.records(t)); got != "decision:pending-approval,decision:approved,result:executed" {
		t.Fatalf("decisions = %s", got)
	}
	if v := e.mgr.PendingViews(); len(v) != 0 {
		t.Fatalf("pending = %+v", v)
	}
}

func TestCloseCancelsRunningAction(t *testing.T) {
	e := newEnv(t, policy.Tier0, time.Second)
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := e.g.Do(context.Background(), req(func(rc context.Context) (Output, error) {
			close(started)
			<-rc.Done()
			return Output{}, rc.Err()
		}))
		done <- err
	}()
	<-started
	e.g.Close()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Do = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not cancel the running action")
	}
	if got := decisions(e.records(t)); got != "decision:allowed,result:failed" {
		t.Fatalf("decisions = %s", got)
	}
}

func TestRunTimeoutBoundsHungAction(t *testing.T) {
	e := newEnv(t, policy.Tier0, time.Second)
	e.g.RunTimeout = 50 * time.Millisecond
	done := make(chan error, 1)
	go func() {
		_, err := e.g.Do(context.Background(), req(func(rc context.Context) (Output, error) {
			<-rc.Done()
			return Output{}, rc.Err()
		}))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Do = %v, want DeadlineExceeded", err)
		}
	case <-time.After(5 * time.Second):
		e.g.Close() // release the hung action
		t.Fatal("RunTimeout did not bound the action")
	}
	if got := decisions(e.records(t)); got != "decision:allowed,result:failed" {
		t.Fatalf("decisions = %s", got)
	}
}

func TestInactiveSessionIsRefusedBeforeAnything(t *testing.T) {
	for _, tier := range []policy.Tier{policy.Tier0, policy.Tier1, policy.Tier2} {
		e := newEnv(t, tier, time.Minute)
		e.g.Active = func(id string) bool { return id != "s1" }
		n, run := runCounter()
		_, err := e.g.Do(context.Background(), req(run))
		if !errors.Is(err, ErrInactive) || n.Load() != 0 {
			t.Fatalf("tier %v: err = %v, ran %d", tier, err, n.Load())
		}
		recs := e.records(t)
		if decisions(recs) != "decision:denied" || recs[0].Error != ErrInactive.Error() {
			t.Fatalf("tier %v: records = %+v", tier, recs)
		}
		if v := e.mgr.PendingViews(); len(v) != 0 {
			t.Fatalf("tier %v: pending = %+v", tier, v)
		}
		// Another session is unaffected.
		if tier != policy.Tier2 {
			if _, err := e.g.Do(context.Background(), reqFor("s2", ok)); err != nil {
				t.Fatalf("tier %v: other session: %v", tier, err)
			}
		}
	}
}

// The session is revoked after the first check but before the reservation.
func TestRevokeBeforeReserveLeavesNoApproval(t *testing.T) {
	e := newEnv(t, policy.Tier2, 5*time.Second)
	var calls atomic.Int32
	e.g.Active = func(string) bool { return calls.Add(1) == 1 }
	n, run := runCounter()
	_, err := e.g.Do(context.Background(), req(run))
	if !errors.Is(err, ErrInactive) || n.Load() != 0 || calls.Load() != 2 {
		t.Fatalf("err = %v, ran %d, Active calls %d", err, n.Load(), calls.Load())
	}
	if v := e.mgr.PendingViews(); len(v) != 0 {
		t.Fatalf("pending = %+v", v)
	}
	if recs := e.records(t); decisions(recs) != "decision:denied" || recs[0].Error != ErrInactive.Error() {
		t.Fatalf("records = %+v", recs)
	}
	time.Sleep(20 * time.Millisecond)
	if a := e.notif.byKind("approval"); len(a) != 0 {
		t.Fatalf("notified: %+v", a)
	}
}

func TestRevokeDuringApprovalWaitRefusesTheApprovedAction(t *testing.T) {
	e := newEnv(t, policy.Tier2, 5*time.Second)
	var active atomic.Bool
	active.Store(true)
	e.g.Active = func(string) bool { return active.Load() }
	n, run := runCounter()
	done := make(chan error, 1)
	go func() {
		_, err := e.g.Do(context.Background(), req(run))
		done <- err
	}()
	note := e.notif.waitFor(t, "approval")
	active.Store(false)
	if err := e.mgr.DecideID(note.ID, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrInactive) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Do did not return")
	}
	if n.Load() != 0 {
		t.Fatal("approved action of a revoked session ran")
	}
	if recs := e.records(t); decisions(recs) != "decision:pending-approval,decision:session-revoked" {
		t.Fatalf("decisions = %s", decisions(recs))
	}
}

func TestRecordTamperDoesNotAlert(t *testing.T) {
	e := newEnv(t, policy.Tier0, time.Second)
	if err := e.g.RecordTamper(session.Session{ID: "s1", Label: "lab"}, "git_commit", nil, "why"); err != nil {
		t.Fatal(err)
	}
	if recs := e.records(t); len(recs) != 1 || recs[0].Decision != "tamper-detected" || recs[0].Error != "why" {
		t.Fatalf("records = %+v", recs)
	}
	time.Sleep(50 * time.Millisecond)
	if a := e.notif.byKind("alert"); len(a) != 0 {
		t.Fatalf("alerts = %+v", a)
	}
}

func TestDecisionRecordNamesTheRuleAndFacts(t *testing.T) {
	r := policy.ToolRule("t", policy.Tier0)
	r.Name = "the rule"
	e := newEnv(t, policy.Tier0, time.Second)
	e.g.Policy = func() *policy.Config { return &policy.Config{Rules: []policy.Rule{r}} }
	if _, err := e.g.Do(context.Background(), req(ok)); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, rec := range e.records(t) {
		if rec.Phase == "decision" && rec.Decision == "allowed" {
			found = true
			if rec.Rule != "the rule" {
				t.Errorf("rule = %q", rec.Rule)
			}
		}
	}
	if !found {
		t.Fatal("no decision record")
	}
}

func TestDeniedDecisionRecordNamesTheDefault(t *testing.T) {
	e := newEnv(t, policy.Deny, time.Second)
	_, _ = e.g.Do(context.Background(), req(ok))
	var found bool
	for _, rec := range e.records(t) {
		if rec.Decision == "denied" {
			found = true
			if rec.Rule == "" {
				t.Errorf("denied record without a rule: %+v", rec)
			}
		}
	}
	if !found {
		t.Fatal("no denied record")
	}
}

// loadPolicy loads a v2 policy (rules YAML) through policy.Load.
func loadPolicy(t *testing.T, rules string) *policy.Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	y := "listen:\n  mcp: 0.0.0.0:1\n  approval: 127.0.0.1:2\n  admin_socket: /x\napproval:\n  base_url: https://g\naudit_path: /a\nsessions_path: /s\nversion: 2\nrules:\n" + rules
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The facts the deciding rule used reach the audit record, bounded like the
// other facts, and so do the facts that could not be gathered.
func TestDecisionRecordCarriesBoundedPolicyFactsAndUnknown(t *testing.T) {
	cfg := loadPolicy(t, "  - tier: 0\n    match:\n      tools:\n        t:\n          facts: {repo: x}\n"+
		"  - name: by profile\n    tier: 0\n    match:\n      tools:\n        t:\n          facts: {profile: '.*'}\n")
	e := newEnv(t, policy.Tier0, time.Second)
	e.g.Policy = func() *policy.Config { return cfg }
	long := strings.Repeat("p", 2000)
	r := req(ok)
	r.Action.Profile = long
	if _, err := e.g.Do(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, rec := range e.records(t) {
		if rec.Phase != "decision" || rec.Decision != "allowed" {
			continue
		}
		found = true
		got := rec.PolicyFacts["profile"]
		if rec.Rule != "by profile" || len(got) >= len(long) || !strings.HasPrefix(got, strings.Repeat("p", 256)) || !strings.Contains(got, "[2000 bytes, sha256:") {
			t.Errorf("policy facts not bounded: rule %q profile %q", rec.Rule, got)
		}
		if len(rec.PolicyUnknown) != 1 || rec.PolicyUnknown[0] != "repo" {
			t.Errorf("policy_unknown = %q, want [repo]", rec.PolicyUnknown)
		}
	}
	if !found {
		t.Fatal("no decision record")
	}
}

func TestPendingViewCarriesRuleAndLabel(t *testing.T) {
	e := newEnv(t, policy.Tier2, time.Minute)
	done := make(chan error, 1)
	go func() {
		_, err := e.g.Do(context.Background(), reqFor("s1", func(context.Context) (Output, error) { return Output{}, nil }))
		done <- err
	}()
	var v approval.View
	deadline := time.Now().Add(5 * time.Second)
	for {
		if p := e.mgr.PendingViews(); len(p) == 1 {
			v = p[0]
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("approval never became pending")
		}
		time.Sleep(time.Millisecond)
	}
	var rule string
	for _, r := range e.records(t) {
		if r.Decision == "pending-approval" {
			rule = r.Rule
		}
	}
	if rule == "" || v.Rule != rule || v.SessionLabel != "lab" || v.Tier != int(policy.Tier2) {
		t.Fatalf("view = %+v, audited rule %q", v, rule)
	}
	if err := e.mgr.DecideID(v.ID, false, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrApprovalDenied) {
		t.Fatal(err)
	}
}

func TestDenyReasonReachesAgentAndAudit(t *testing.T) {
	for _, tc := range []struct{ reason, wantErr string }{
		{"", "approval denied"},
		{"not on a friday", "approval denied: not on a friday"},
	} {
		e := newEnv(t, policy.Tier2, time.Minute)
		done := make(chan error, 1)
		go func() {
			_, err := e.g.Do(context.Background(), reqFor("s1", func(context.Context) (Output, error) { return Output{}, nil }))
			done <- err
		}()
		deadline := time.Now().Add(5 * time.Second)
		for {
			if v := e.mgr.PendingViews(); len(v) == 1 {
				if err := e.mgr.DecideIDWith(v[0].ID, false, "ext:ui", tc.reason); err != nil {
					t.Fatal(err)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("never pending")
			}
			time.Sleep(time.Millisecond)
		}
		err := <-done
		if !errors.Is(err, ErrApprovalDenied) || err.Error() != tc.wantErr {
			t.Fatalf("err = %q, want %q", err, tc.wantErr)
		}
		var last audit.Record
		for _, r := range e.records(t) {
			if r.Decision == "approval-denied" {
				last = r
			}
		}
		if last.Channel != "ext:ui" || last.Error != tc.reason {
			t.Fatalf("audit record %+v", last)
		}
	}
}

func TestAuditWriteErrorsNeverCarryTheOSDetail(t *testing.T) {
	e := newEnv(t, policy.Tier0, time.Second)
	if err := e.g.Audit.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	_, err := e.g.Do(context.Background(), req(ok))
	if !errors.Is(err, ErrAudit) {
		t.Fatalf("err = %v", err)
	}
	if err.Error() != ErrAudit.Error() {
		t.Fatalf("audit error text = %q, want only %q", err.Error(), ErrAudit.Error())
	}
	rej := e.g.Reject(session.Session{ID: "s1"}, "t", nil, "bad")
	if strings.Contains(rej.Error(), "/") || strings.Contains(rej.Error(), dir) {
		t.Fatalf("Reject text leaks detail: %q", rej.Error())
	}
	if !strings.Contains(buf.String(), "audit") {
		t.Fatalf("detail not logged: %q", buf.String())
	}
}
