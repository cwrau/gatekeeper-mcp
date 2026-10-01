package tools

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
)

func frozenClock(f *fixture) {
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	f.deps.Gate.Now = func() time.Time { return now }
}

// Rejected calls are charged too, so a loop of invalid calls is bounded as well.
func TestRejectedCallsConsumeTheToolCallLimit(t *testing.T) {
	f := newFixture(t)
	frozenClock(f)
	for i := range gate.DefaultToolCallBurst {
		_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "-bad"})
		if !errors.Is(err, gate.ErrRejected) {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	f.stageFile(t, "a")
	before := f.runner.n.Load()
	_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: x"})
	if !errors.Is(err, gate.ErrRateLimited) || err.Error() != gate.ErrRateLimited.Error() {
		t.Fatalf("over the limit: %v", err)
	}
	if n := f.runner.n.Load(); n != before {
		t.Fatalf("git ran %d times for a rate-limited call", n-before)
	}
	r := f.lastRecord(t, "git_commit")
	if r.Phase != "decision" || r.Decision != "rate-limited" || r.SessionID != f.sess.ID || r.Tier != "" ||
		r.Facts["repo_path"] != "/workspace" || r.Facts["message_bytes"] != "7" || r.Error != gate.ErrRateLimited.Error() {
		t.Fatalf("audit = %+v", r)
	}
}

// The non-binding pre-gate check consults the tier 2 limit: an exhausted one
// refuses before any git (ls-remote included) runs, without charging it.
func TestTier2PushOverTheRateLimitRunsNoGit(t *testing.T) {
	f := newFixture(t)
	frozenClock(f)
	f.deps.Gate.Tier2Burst = 1
	f.commitOnBranch(t, "feat/x")
	in := PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x", Force: true}
	ctx, cancel := context.WithCancel(bg())
	done := make(chan error, 1)
	go func() { _, err := f.deps.GitPush(ctx, f.sess, in); done <- err }()
	f.approvalIDs(t, 1)
	if !slices.Contains(f.runner.subcommands(), "ls-remote") {
		t.Fatalf("first force push did not look up the remote tip: %v", f.runner.subcommands())
	}
	cancel()
	if err := <-done; !errors.Is(err, gate.ErrApprovalCancel) {
		t.Fatalf("first push: %v", err)
	}
	before := f.runner.n.Load()
	for _, force := range []bool{true, false} {
		branch := "feat/x"
		if !force {
			branch = "main" // protected: tier 2 without force
		}
		_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: branch, Force: force})
		if !errors.Is(err, gate.ErrRateLimited) {
			t.Fatalf("force=%v: %v", force, err)
		}
		f.assertErrPathFree(t, err)
		r := f.lastRecord(t, "git_push")
		if r.Decision != "rate-limited" || r.Tier != "2" || r.Facts["branch"] != "feat/x" || r.ApprovalID != "" {
			// Only the first refusal of the window is audited.
			t.Fatalf("audit = %+v", r)
		}
	}
	if n := f.runner.n.Load(); n != before {
		t.Fatalf("git ran %d times after the limit was hit", n-before)
	}
	if a := f.notif.byKind("approval"); len(a) != 1 {
		t.Fatalf("%d approval notifications, want 1", len(a))
	}
	if v := f.mgr.PendingViews(); len(v) != 0 {
		t.Fatalf("pending = %+v", v)
	}
}

// A tier 2 merge that the rate limit or the pending cap would refuse makes no
// (credentialed) forge lookup.
func TestTier2MergeOverTheLimitMakesNoForgeCall(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fill     func(t *testing.T, f *fixture)
		want     error
		decision string
	}{
		{"rate limit", func(t *testing.T, f *fixture) {
			f.deps.Gate.Tier2Burst = 1
			ctx, cancel := context.WithCancel(bg())
			done := make(chan error, 1)
			go func() {
				_, err := f.deps.PRMerge(ctx, f.sess, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Method: "merge"})
				done <- err
			}()
			f.approvalIDs(t, 1)
			cancel()
			if err := <-done; !errors.Is(err, gate.ErrApprovalCancel) {
				t.Fatalf("first merge: %v", err)
			}
		}, gate.ErrRateLimited, "rate-limited"},
		{"pending cap", func(t *testing.T, f *fixture) {
			for range gate.DefaultMaxPendingPerSession {
				f.mgr.Reserve(f.sess.ID, int(policy.Tier2), approval.Desc{Tool: "x"})
			}
		}, gate.ErrTooManyPending, "denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			frozenClock(f)
			tc.fill(t, f)
			_, _, _, before := f.forge.state()
			_, err := f.deps.PRMerge(bg(), f.sess, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Method: "merge"})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v", err)
			}
			f.assertErrPathFree(t, err)
			if _, _, _, after := f.forge.state(); after != before {
				t.Fatalf("%d forge lookups for a refused merge", after-before)
			}
			if r := f.lastRecord(t, "pr_merge"); r.Phase != "decision" || r.Decision != tc.decision || r.Facts["number"] != "7" {
				t.Fatalf("audit = %+v", r)
			}
		})
	}
}
