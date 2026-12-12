package tools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
)

// otherRepo makes a repo outside every mapped root with a commit on branch and a staged file.
func otherRepo(t *testing.T, branch string) (dir, head string) {
	t.Helper()
	dir = resolvedTemp(t)
	sh(t, dir, "init", "-q", "-b", branch)
	mustWrite(t, filepath.Join(dir, "secret"), "s", 0o644)
	sh(t, dir, "add", "secret")
	sh(t, dir, "-c", "user.name=O", "-c", "user.email=o@example.com", "commit", "-q", "-m", "other")
	mustWrite(t, filepath.Join(dir, "staged2"), "x", 0o644)
	sh(t, dir, "add", "staged2")
	return dir, sh(t, dir, "rev-parse", "HEAD")
}

// swapGit replaces proj/.git by a symlink to other's .git. It does not use t.
func swapGit(f *fixture, other string) error {
	dotgit := filepath.Join(f.hostDir, ".git")
	if err := os.Rename(dotgit, dotgit+".orig"); err != nil {
		return err
	}
	return os.Symlink(filepath.Join(other, ".git"), dotgit)
}

func TestTamperDuringCommitAndFetchIsHandled(t *testing.T) {
	for _, op := range []string{"commit", "fetch"} {
		for _, point := range []string{"before-exec", "after-exit"} {
			t.Run(op+"/"+point, func(t *testing.T) {
				f := newFixture(t)
				f.commitOnBranch(t, "main")
				sh(t, f.hostDir, "push", "-q", f.bare, "main")
				f.stageFile(t, "staged")
				other, otherHead := otherRepo(t, "main")
				fired := 0
				var hookErr error
				t.Cleanup(gitexec.SetCheckHookForTesting(func(p string) {
					if p == point && fired == 0 {
						fired++
						hookErr = swapGit(f, other)
					}
				}))
				var err error
				switch op {
				case "commit":
					_, err = f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: x"})
				case "fetch":
					_, err = f.deps.GitFetch(bg(), f.sess, FetchInput{RepoPath: "/workspace", Remote: "fork"})
				}
				if hookErr != nil || fired != 1 {
					t.Fatalf("hook fired %d times: %v", fired, hookErr)
				}
				if !errors.Is(err, gitexec.ErrTampered) {
					t.Fatalf("err = %v", err)
				}
				f.assertErrPathFree(t, err)
				if got := strings.Contains(err.Error(), "may already have taken effect"); got != (point == "after-exit") {
					t.Fatalf("err = %v", err)
				}
				recs := f.toolRecords(t, "git_"+op)
				if len(recs) < 2 || recs[len(recs)-2].Phase != "result" || recs[len(recs)-2].Decision != "failed" {
					t.Fatalf("audit = %+v", recs)
				}
				f.assertTamperHandled(t, "git_"+op, 0)
				if got := sh(t, other, "rev-parse", "HEAD"); got != otherHead {
					t.Fatal("other repo got a commit")
				}
				if execGit(other, "for-each-ref", "refs/remotes") != "" {
					t.Fatal("other repo fetched into")
				}
			})
		}
	}
}

// Layout violations are refused as unusable repos, not treated as tampering.
func TestLayoutViolationIsNotTampering(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, f *fixture)
		run   func(f *fixture) error
	}{
		{"alternates on commit", func(t *testing.T, f *fixture) {
			mustWrite(t, filepath.Join(f.hostDir, ".git", "objects", "info", "alternates"), "/elsewhere\n", 0o644)
		}, func(f *fixture) error {
			_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: x"})
			return err
		}},
		{"symlinked ref on fetch", func(t *testing.T, f *fixture) {
			outside := filepath.Join(resolvedTemp(t), "ref")
			mustWrite(t, outside, headA+"\n", 0o644)
			if err := os.Symlink(outside, filepath.Join(f.hostDir, ".git", "refs", "heads", "evil")); err != nil {
				t.Fatal(err)
			}
		}, func(f *fixture) error {
			_, err := f.deps.GitFetch(bg(), f.sess, FetchInput{RepoPath: "/workspace", Remote: "fork"})
			return err
		}},
		{"symlinked ref on push", func(t *testing.T, f *fixture) {
			ref := filepath.Join(f.hostDir, ".git", "refs", "heads", "feat", "x")
			if err := os.Remove(ref); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(f.hostDir, ".git", "refs", "heads", "main"), ref); err != nil {
				t.Fatal(err)
			}
		}, func(f *fixture) error {
			_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.commitOnBranch(t, "main")
			sh(t, f.hostDir, "branch", "feat/x")
			f.stageFile(t, "staged")
			tc.setup(t, f)
			err := tc.run(f)
			if !errors.Is(err, gitexec.ErrInvalidRepo) || errors.Is(err, gitexec.ErrTampered) {
				t.Fatalf("err = %v", err)
			}
			f.assertErrPathFree(t, err)
			if n := f.countTampers(); n != 0 {
				t.Fatalf("OnTamper called %d times", n)
			}
			if a := f.notif.byKind("alert"); len(a) != 0 {
				t.Fatalf("alerts = %+v", a)
			}
			for _, r := range f.records(t) {
				if r.Decision == "tamper-detected" {
					t.Fatalf("tamper record %+v", r)
				}
			}
			if execGit(f.bare, "for-each-ref") != "" {
				t.Fatal("pushed")
			}
		})
	}
}

// moveLocal moves the checked-out branch to a new commit. It does not use t.
func moveLocal(f *fixture) error {
	cmd := exec.Command("git", "-C", f.hostDir, "-c", "user.name=M", "-c", "user.email=m@example.com",
		"commit", "-q", "--allow-empty", "-m", "moved")
	cmd.Env = gitEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("move local branch: %w: %s", err, out)
	}
	return nil
}

// I1: the push sends the commit that was resolved (and, for tier 2, approved),
// even if the local branch moves after the last resolution (tier 2: Verify)
// and before Run.
func TestPushSendsTheApprovedCommitWhenTheBranchMoves(t *testing.T) {
	for _, tc := range []struct {
		branch      string
		tier        string
		resolutions int // rev-parse runs before Run: state() (+ Verify for tier 2)
	}{{"main", "2", 2}, {"feat/x", "1", 1}} {
		t.Run("tier "+tc.tier, func(t *testing.T) {
			f := newFixture(t)
			head := f.commitOnBranch(t, tc.branch)
			hookErr := make(chan error, 1)
			revParses := 0
			f.runner.mu.Lock()
			f.runner.after = func(sub string) {
				if sub == "rev-parse" {
					if revParses++; revParses == tc.resolutions {
						hookErr <- moveLocal(f)
					}
				}
			}
			f.runner.mu.Unlock()
			done := make(chan error, 1)
			go func() {
				_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: tc.branch})
				done <- err
			}()
			if tc.tier == "2" {
				id := f.approvalID(t)
				if v := f.mgr.PendingViews(); len(v) != 1 || v[0].Desc.Facts["commit"] != head {
					t.Fatalf("pending = %+v", v)
				}
				if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
					t.Fatal(err)
				}
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if err := <-hookErr; err != nil {
				t.Fatal(err)
			}
			if moved := sh(t, f.hostDir, "rev-parse", "refs/heads/"+tc.branch); moved == head {
				t.Fatal("branch did not move")
			}
			if revParses != tc.resolutions {
				t.Fatalf("tip resolved %d times, want %d", revParses, tc.resolutions)
			}
			pushes := f.runner.argsOf("push")
			if len(pushes) != 1 || pushes[0][len(pushes[0])-1] != head+":refs/heads/"+tc.branch {
				t.Fatalf("push argv = %q, want refspec %s:refs/heads/%s", pushes, head, tc.branch)
			}
			if got := execGit(f.bare, "rev-parse", "refs/heads/"+tc.branch); got != head {
				t.Fatalf("remote = %s, want approved %s", got, head)
			}
			if r := f.lastRecord(t, "git_push"); r.Decision != "executed" || r.Tier != tc.tier || r.Facts["commit"] != head {
				t.Fatalf("audit = %+v", r)
			}
		})
	}
}

// R8e: a tier 2 push that the pending cap would refuse runs no git at all.
func TestTier2PushAtPendingCapRunsNoGit(t *testing.T) {
	for _, tc := range []struct {
		name string
		fill func(f *fixture)
	}{
		{"per session", func(f *fixture) {
			for range gate.DefaultMaxPendingPerSession {
				f.mgr.Reserve(f.sess.ID, int(policy.Tier2), approval.Desc{Tool: "x"})
			}
		}},
		{"global", func(f *fixture) {
			f.deps.Gate.MaxPendingGlobal = 1
			f.mgr.Reserve("other-session", int(policy.Tier2), approval.Desc{Tool: "x"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.commitOnBranch(t, "feat/x")
			tc.fill(f)
			for _, force := range []bool{true, false} {
				branch := "feat/x"
				if !force {
					branch = "main" // protected: tier 2 without force
					sh(t, f.hostDir, "branch", "-f", "main")
				}
				_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: branch, Force: force})
				if !errors.Is(err, gate.ErrTooManyPending) || !errors.Is(err, gate.ErrRejected) {
					t.Fatalf("force=%v: err = %v", force, err)
				}
				f.assertErrPathFree(t, err)
				f.assertDeniedAudit(t, "git_push", "too many approvals pending")
			}
			if n := f.runner.n.Load(); n != 0 {
				t.Fatalf("git ran %d times: %v", n, f.runner.subcommands())
			}
			if a := f.notif.byKind("approval"); len(a) != 0 {
				t.Fatalf("notified: %+v", a)
			}
		})
	}
}

// lsRemoteStub fails every ls-remote with stderr and delegates everything else.
type lsRemoteStub struct {
	inner  gitexec.Runner
	stderr string
}

func (s lsRemoteStub) Run(ctx context.Context, dir string, env []string, name string, args ...string) (gitexec.Result, error) {
	if subcommand(args) == "ls-remote" {
		return gitexec.Result{ExitCode: 128, Stderr: s.stderr}, nil
	}
	return s.inner.Run(ctx, dir, env, name, args...)
}

func TestRejectReasonIsBoundedForAgentAndAudit(t *testing.T) {
	f := newFixture(t)
	f.commitOnBranch(t, "feat/x")
	f.deps.Git = lsRemoteStub{inner: f.runner, stderr: "fatal: " + strings.Repeat("é", 40000)}
	_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x", Force: true})
	if !errors.Is(err, gitexec.ErrRemote) || !errors.Is(err, gate.ErrRejected) {
		t.Fatalf("err = %.200v", err)
	}
	f.assertErrPathFree(t, err)
	if n := utf8.RuneCountInString(err.Error()); n > 500+len("rejected: ") {
		t.Fatalf("agent error has %d runes", n)
	}
	r := f.assertDeniedAudit(t, "git_push", "ls-remote exit 128")
	if n := utf8.RuneCountInString(r.Error); n > 500 || !strings.HasSuffix(r.Error, "...[truncated]") {
		t.Fatalf("audited reason has %d runes: %.80q", n, r.Error)
	}
	if !slices.Contains(f.runner.subcommands(), "rev-parse") {
		t.Fatal("tip was not resolved")
	}
}

// The reason given to OnTamper is bounded like the audit copy and identical to it.
func TestOnTamperReasonIsBounded(t *testing.T) {
	f := newFixture(t)
	c, err := f.deps.begin(f.sess, "git_fetch")
	if err != nil {
		t.Fatal(err)
	}
	huge := fmt.Errorf("%w: %s", gitexec.ErrTampered, strings.Repeat("é", 5000))
	agent := errors.New("agent error")
	if err := c.checkTamper(map[string]string{"k": "v"}, huge, agent); !errors.Is(err, agent) {
		t.Fatalf("err = %v", err)
	}
	reasons := f.tamperReasons()
	if len(reasons) != 1 {
		t.Fatalf("OnTamper calls = %d", len(reasons))
	}
	if n := utf8.RuneCountInString(reasons[0]); n > 500 || !strings.HasPrefix(reasons[0], "git_fetch: ") {
		t.Fatalf("reason has %d runes: %.60q", n, reasons[0])
	}
	if r := f.lastRecord(t, "git_fetch"); r.Decision != "tamper-detected" || r.Error != reasons[0] {
		t.Fatalf("audit = %+v", r)
	}
}

// Without OnTamper the gate's own alert is the only one the human gets.
func TestTamperWithoutOnTamperAlertsViaTheGate(t *testing.T) {
	f := newFixture(t)
	f.deps.OnTamper = nil
	f.commitOnBranch(t, "main")
	f.stageFile(t, "staged")
	other, _ := otherRepo(t, "main")
	fired := 0
	var hookErr error
	t.Cleanup(gitexec.SetCheckHookForTesting(func(p string) {
		if p == "before-exec" && fired == 0 {
			fired++
			hookErr = swapGit(f, other)
		}
	}))
	_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: x"})
	if hookErr != nil || fired != 1 || !errors.Is(err, gitexec.ErrTampered) {
		t.Fatalf("hook %d %v, err = %v", fired, hookErr, err)
	}
	r := f.lastRecord(t, "git_commit")
	if r.Decision != "tamper-detected" {
		t.Fatalf("audit = %+v", r)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(f.notif.byKind("alert")) < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	alerts := f.notif.byKind("alert")
	if len(alerts) != 1 || alerts[0].ID != r.RequestID || !strings.Contains(alerts[0].Summary, r.Error) || alerts[0].URL != "" {
		t.Fatalf("alerts = %+v", alerts)
	}
	f.assertPathFree(t, alerts[0].Summary)
}
