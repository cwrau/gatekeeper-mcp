package tools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/pathmap"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func bg() context.Context { return context.Background() }

// ---------------------------------------------------------------- git_commit / git_push / git_fetch

func TestCommitThenPushTier1(t *testing.T) {
	f := newFixture(t)
	f.stageFile(t, "a")
	out, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: a\n\nbody line"})
	if err != nil {
		t.Fatalf("%v %+v", err, out)
	}
	f.assertOutPathFree(t, out)
	if got := sh(t, f.hostDir, "log", "-1", "--format=%B"); got != "feat: a\n\nbody line" {
		t.Fatalf("commit message = %q", got)
	}
	if r := f.lastRecord(t, "git_commit"); r.Decision != "executed" || r.Facts["message"] != "feat: a\n\nbody line" || r.Facts["repo"] != f.hostDir {
		t.Fatalf("commit audit = %+v", r)
	}
	sh(t, f.hostDir, "switch", "-q", "-c", "feat/x")
	out, err = f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"})
	if err != nil {
		t.Fatalf("%v %+v", err, out)
	}
	f.assertOutPathFree(t, out)
	if got, want := execGit(f.bare, "rev-parse", "--verify", "refs/heads/feat/x"), sh(t, f.hostDir, "rev-parse", "HEAD"); got != want {
		t.Fatalf("pushed %q, want %q", got, want)
	}
	r := f.lastRecord(t, "git_push")
	if r.Decision != "executed" || r.Tier != "1" || r.Facts["url"] != "example.test/me/proj" || r.Facts["policy.fact.protected"] != "false" ||
		r.Facts["policy.rule"] != "our fork" || r.Facts["policy.fact.own_fork"] != "true" ||
		r.Facts["commit"] != sh(t, f.hostDir, "rev-parse", "HEAD") {
		t.Fatalf("push audit = %+v", r)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(f.notif.byKind("info")) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no tier 1 notification for the push")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := f.notif.byKind("info")[0]; !strings.Contains(n.Summary, "git_push") || !strings.HasSuffix(n.Summary, "-> executed") {
		t.Fatalf("notification = %+v", n)
	}
}

func TestPushProtectedBranchNeedsApproval(t *testing.T) {
	f := newFixture(t)
	head := f.commitOnBranch(t, "main")
	done := make(chan error, 1)
	go func() {
		_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "main"})
		done <- err
	}()
	id := f.approvalID(t)
	if v := f.mgr.PendingViews(); len(v) != 1 || v[0].Desc.Facts["commit"] != head || len(head) != 40 {
		t.Fatalf("pending = %+v, want commit %s", v, head)
	}
	if err := f.mgr.DecideID(id, false, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	err := <-done
	if !errors.Is(err, gate.ErrApprovalDenied) {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
	if out := execGit(f.bare, "rev-parse", "--verify", "refs/heads/main"); out != "" {
		t.Fatal("protected branch was pushed")
	}

	go func() {
		_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "main"})
		done <- err
	}()
	ids := f.approvalIDs(t, 2)
	if err := f.mgr.DecideID(ids[1], true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := execGit(f.bare, "rev-parse", "--verify", "refs/heads/main"); got != head {
		t.Fatalf("approved push landed %q, want %q", got, head)
	}
	if r := f.lastRecord(t, "git_push"); r.Tier != "2" || r.Facts["policy.fact.protected"] != "true" || r.Decision != "executed" {
		t.Fatalf("audit = %+v", r)
	}
}

func TestForcePushNeedsApproval(t *testing.T) {
	f := newFixture(t)
	f.commitOnBranch(t, "feat/x")
	done := make(chan error, 1)
	go func() {
		_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x", Force: true})
		done <- err
	}()
	id := f.approvalID(t)
	if v := f.mgr.PendingViews(); len(v) != 1 || v[0].Desc.Facts["force"] != "true" || v[0].Desc.Facts["branch"] != "feat/x" ||
		v[0].Desc.Facts["remote_tip"] != noRemoteBranch || v[0].Desc.Facts["commit"] != sh(t, f.hostDir, "rev-parse", "HEAD") {
		t.Fatalf("pending = %+v", v)
	}
	if err := f.mgr.DecideID(id, false, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, gate.ErrApprovalDenied) {
		t.Fatalf("err = %v", err)
	}
	if execGit(f.bare, "rev-parse", "--verify", "refs/heads/feat/x") != "" {
		t.Fatal("denied force push landed")
	}
}

// has_own_fork comes from the forge, never from the repository, so the
// sandbox cannot lower the tier by deleting its fork remote.
func TestPushUpstreamTiersFollowHasOwnFork(t *testing.T) {
	f := newFixture(t)
	f.commitOnBranch(t, "feat/x")
	for _, removeFork := range []bool{false, true} {
		if removeFork {
			sh(t, f.hostDir, "remote", "remove", "fork")
		}
		_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "origin", Branch: "feat/x"})
		if !errors.Is(err, gate.ErrDenied) {
			t.Fatalf("upstream push (fork remote removed: %v): err = %v", removeFork, err)
		}
		f.assertErrPathFree(t, err)
		if r := f.assertDeniedAudit(t, "git_push", "matched upstream with our own fork"); r.Tier != "deny" || r.Facts["url"] != upstreamRepo ||
			r.Facts["policy.fact.has_own_fork"] != "true" || r.Facts["policy.fact.repo"] != upstreamRepo {
			t.Fatalf("audit = %+v", r)
		}
	}
	if len(f.notif.byKind("approval")) != 0 || f.runner.n.Load() != 0 {
		t.Fatalf("denied push notified or ran git: %v", f.runner.subcommands())
	}

	// The forge reports no fork of ours: the upstream tier applies.
	f.facts.set(func(ff *fakeFacts) {
		up := ff.repos[upstreamRepo]
		up.HasOwnFork = false
		ff.repos[upstreamRepo] = up
	})
	done := make(chan error, 1)
	go func() {
		_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "origin", Branch: "feat/x"})
		done <- err
	}()
	id := f.approvalID(t)
	if err := f.mgr.DecideID(id, false, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, gate.ErrApprovalDenied) {
		t.Fatalf("upstream push without a fork: err = %v", err)
	}
	if execGit(f.upBare, "for-each-ref") != "" {
		t.Fatal("upstream received a push")
	}
}

func TestFetchUpdatesRemoteTrackingRefs(t *testing.T) {
	f := newFixture(t)
	head := f.commitOnBranch(t, "main")
	sh(t, f.hostDir, "push", "-q", f.bare, "main")
	out, err := f.deps.GitFetch(bg(), f.sess, FetchInput{RepoPath: "/workspace", Remote: "fork"})
	if err != nil {
		t.Fatalf("%v %+v", err, out)
	}
	f.assertOutPathFree(t, out)
	if got := execGit(f.hostDir, "rev-parse", "--verify", "refs/remotes/fork/main"); got != head {
		t.Fatalf("fork/main = %q, want %q", got, head)
	}
	if r := f.lastRecord(t, "git_fetch"); r.Decision != "executed" || r.Tier != "0" {
		t.Fatalf("audit = %+v", r)
	}
}

func TestGitFailureIsReportedPathFree(t *testing.T) {
	f := newFixture(t)
	f.commitOnBranch(t, "feat/x")
	_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "nope"})
	if !errors.Is(err, gitexec.ErrUnknownBranch) || !errors.Is(err, gate.ErrRejected) {
		t.Fatalf("unknown branch: %v", err)
	}
	f.assertErrPathFree(t, err)
	if _, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"}); err != nil {
		t.Fatal(err)
	}
	sh(t, f.hostDir, "commit", "-q", "--amend", "-m", "rewritten")
	out, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"})
	if !errors.Is(err, gate.ErrExitCode) || out.ExitCode == 0 || !strings.Contains(out.Stderr, "rejected") {
		t.Fatalf("non-fast-forward push: %v %+v", err, out)
	}
	f.assertErrPathFree(t, err)
	f.assertOutPathFree(t, out)
	out, err = f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: nothing staged"})
	if !errors.Is(err, gate.ErrExitCode) {
		t.Fatalf("%v %+v", err, out)
	}
	f.assertErrPathFree(t, err)
	f.assertOutPathFree(t, out)
}

func TestCanceledContextIsPreserved(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(bg())
	cancel()
	_, err := f.deps.GitFetch(ctx, f.sess, FetchInput{RepoPath: "/workspace", Remote: "fork"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
	if f.runner.n.Load() != 0 {
		t.Fatal("git ran on a canceled context")
	}
}

// ---------------------------------------------------------------- identity and shadow placement

func TestCommitIdentityFromIncludeIfOnShadowBase(t *testing.T) {
	f := newFixture(t)
	// A repo-local identity (sandbox-writable) is ignored.
	sh(t, f.hostDir, "config", "user.name", "The CEO")
	sh(t, f.hostDir, "config", "user.email", "ceo@corp.example")
	inc := filepath.Join(f.home, "work.gitconfig")
	mustWrite(t, inc, "[user]\n\tname = Work\n\temail = work@example.com\n", 0o644)
	f.writeGlobalConfig(t, "[user]\n\tname = Global\n\temail = global@example.com\n"+
		"[includeIf \"gitdir:"+filepath.Join(f.root, shadowDirName)+"/\"]\n\tpath = "+inc+"\n")
	f.stageFile(t, "a")
	if _, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: id"}); err != nil {
		t.Fatal(err)
	}
	if got := sh(t, f.hostDir, "log", "-1", "--format=%an <%ae>|%cn <%ce>"); got != "Work <work@example.com>|Work <work@example.com>" {
		t.Fatalf("identity = %q", got)
	}
	fi, err := os.Lstat(filepath.Join(f.root, shadowDirName))
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("shadow base: %v %v", fi, err)
	}
	if _, err := os.Lstat(filepath.Join(f.hostDir, shadowDirName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("shadow inside the mapped root: %v", err)
	}
}

// A linked worktree in a sibling <project>-worktrees root, both roots mapped:
// the shadow goes next to them and git dirs may live in the other root.
func TestCommitAndPushFromLinkedWorktree(t *testing.T) {
	f := newFixture(t)
	f.commitOnBranch(t, "main")
	wts := filepath.Join(f.root, "proj-worktrees")
	if err := os.MkdirAll(wts, 0o755); err != nil {
		t.Fatal(err)
	}
	wt := filepath.Join(wts, "feat")
	sh(t, f.hostDir, "worktree", "add", "-q", "-b", "feat/wt", wt)
	f.sess.PathMap = append(f.sess.PathMap, session.PathPair{Container: "/worktrees", Host: wts})
	mustWrite(t, filepath.Join(wt, "w"), "w", 0o644)
	sh(t, wt, "add", "w")
	if _, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/worktrees/feat", Message: "feat: wt"}); err != nil {
		t.Fatal(err)
	}
	if got := sh(t, wt, "log", "-1", "--format=%s"); got != "feat: wt" {
		t.Fatalf("worktree commit = %q", got)
	}
	out, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/worktrees/feat", Remote: "fork", Branch: "feat/wt"})
	if err != nil {
		t.Fatalf("%v %+v", err, out)
	}
	f.assertOutPathFree(t, out)
	if got, want := execGit(f.bare, "rev-parse", "refs/heads/feat/wt"), sh(t, wt, "rev-parse", "HEAD"); got != want {
		t.Fatalf("pushed %q, want %q", got, want)
	}
	if _, err := os.Lstat(filepath.Join(f.root, shadowDirName)); err != nil {
		t.Fatalf("shadow base not next to the roots: %v", err)
	}
}

func TestShadowBase(t *testing.T) {
	root := resolvedTemp(t)
	for _, d := range []string{"a/proj", "a/other", "b"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "a"), filepath.Join(root, "alink")); err != nil {
		t.Fatal(err)
	}
	proj := filepath.Join(root, "a", "proj")
	got, err := shadowBase([]session.PathPair{{Container: "/w", Host: proj}, {Container: "/b", Host: filepath.Join(root, "b")}}, nil, proj)
	if err != nil || got != filepath.Join(root, "a", shadowDirName) {
		t.Fatalf("got %q %v", got, err)
	}
	for name, pm := range map[string][]session.PathPair{
		"parent mapped too":         {{Container: "/w", Host: proj}, {Container: "/all", Host: filepath.Join(root, "a")}},
		"parent mapped via symlink": {{Container: "/w", Host: proj}, {Container: "/all", Host: filepath.Join(root, "alink")}},
		"shadow itself mapped":      {{Container: "/w", Host: proj}, {Container: "/s", Host: filepath.Join(root, "a", shadowDirName)}},
		"inside shadow mapped":      {{Container: "/w", Host: proj}, {Container: "/s", Host: filepath.Join(root, "a", shadowDirName, "x")}},
		"root mapped":               {{Container: "/w", Host: proj}, {Container: "/r", Host: "/"}},
	} {
		if got, err := shadowBase(pm, nil, proj); !errors.Is(err, errShadowReachable) || got != "" {
			t.Errorf("%s: got %q %v", name, got, err)
		}
	}
	if got, err := shadowBase([]session.PathPair{{Container: "/w", Host: proj}}, []string{filepath.Join(root, "a")}, proj); !errors.Is(err, errShadowReachable) || got != "" {
		t.Errorf("other session maps the parent: got %q %v", got, err)
	}
	if got, err := shadowBase([]session.PathPair{{Container: "/w", Host: proj}}, []string{filepath.Join(root, "b")}, proj); err != nil || got != filepath.Join(root, "a", shadowDirName) {
		t.Errorf("unrelated other root: got %q %v", got, err)
	}
	if _, err := shadowBase([]session.PathPair{{Container: "/w", Host: proj}}, []string{"relative"}, proj); err == nil {
		t.Error("relative other root accepted")
	}
	if _, err := shadowBase([]session.PathPair{{Container: "/w", Host: proj}}, nil, filepath.Join(root, "b")); !errors.Is(err, pathmap.ErrOutside) {
		t.Errorf("unmapped repo: %v", err)
	}
}

func TestShadowReachableFromSandboxIsRefused(t *testing.T) {
	f := newFixture(t)
	f.sess.PathMap = append(f.sess.PathMap, session.PathPair{Container: "/all", Host: f.root})
	f.stageFile(t, "a")
	_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: a"})
	if !errors.Is(err, errShadowReachable) || err.Error() != "rejected: shadow directory would be reachable from the sandbox: map a narrower root" {
		t.Fatalf("err = %v", err)
	}
	if f.runner.n.Load() != 0 {
		t.Fatal("git ran")
	}
	f.assertDeniedAudit(t, "git_commit", "shadow directory")
	if _, err := os.Lstat(filepath.Join(f.root, shadowDirName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("shadow base created: %v", err)
	}
}

// ---------------------------------------------------------------- hostile repositories

func TestHostileConfigIsRefusedBeforeGit(t *testing.T) {
	const marker = "MARKER"
	for _, kv := range [][2]string{
		{"core.sshCommand", "touch " + marker},
		{"core.fsmonitor", "touch " + marker},
		{"hook.pre-commit.command", "touch " + marker},
		{"filter.x.clean", "touch " + marker},
		{"credential.helper", "!touch " + marker},
		{"url.https://evil.example/.insteadOf", "https://example.test/me/proj.git"},
		{"remote.fork.pushurl", "/tmp/evil"},
		{"gpg.program", "/tmp/evil"},
		{"includeIf.onbranch:feat/x.path", "/tmp/evil"},
	} {
		t.Run(kv[0], func(t *testing.T) {
			f := newFixture(t)
			marker := filepath.Join(resolvedTemp(t), "pwned")
			f.commitOnBranch(t, "feat/x")
			f.stageFile(t, "b")
			// Set last: the trusted setup git would run e.g. core.fsmonitor itself.
			sh(t, f.hostDir, "config", kv[0], strings.ReplaceAll(kv[1], "MARKER", marker))
			for name, call := range map[string]func() error{
				"push": func() error {
					_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"})
					return err
				},
				"fetch": func() error {
					_, err := f.deps.GitFetch(bg(), f.sess, FetchInput{RepoPath: "/workspace", Remote: "fork"})
					return err
				},
				"commit": func() error {
					_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: b"})
					return err
				},
			} {
				err := call()
				if !errors.Is(err, gate.ErrRejected) || !strings.Contains(err.Error(), "disallowed keys") ||
					!strings.Contains(err.Error(), strconv.Quote(strings.ToLower(kv[0]))) {
					t.Fatalf("%s: err = %v", name, err)
				}
				f.assertErrPathFree(t, err)
			}
			if f.runner.n.Load() != 0 {
				t.Fatalf("gitexec ran %d times despite hostile config", f.runner.n.Load())
			}
			if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("hostile config ran code")
			}
			f.assertDeniedAudit(t, "git_commit", "disallowed keys")
			if execGit(f.bare, "for-each-ref") != "" {
				t.Fatal("push happened")
			}
		})
	}
}

func TestPoisonedHooksAndAttributesDoNotRun(t *testing.T) {
	f := newFixture(t)
	markers := resolvedTemp(t)
	script := func(name string) string {
		p := filepath.Join(markers, "bin", name)
		mustWrite(t, p, "#!/bin/sh\ntouch "+filepath.Join(markers, name)+"\ncat\n", 0o755)
		return p
	}
	// The host's global config defines a filter; the sandbox can only select it through
	// attributes. info/attributes lives in the git dir, which git never sees.
	// Stage first: the trusted setup git runs hooks itself.
	f.stageFile(t, "a")
	f.writeGlobalConfig(t, "[filter \"evil\"]\n\tclean = "+script("filter-ran")+"\n")
	for _, h := range []string{"pre-commit", "commit-msg", "post-commit", "prepare-commit-msg", "post-index-change"} {
		mustWrite(t, filepath.Join(f.hostDir, ".git", "hooks", h), "#!/bin/sh\ntouch "+filepath.Join(markers, "hook-"+h)+"\n", 0o755)
	}
	mustWrite(t, filepath.Join(f.hostDir, ".git", "info", "attributes"), "* filter=evil\n", 0o644)
	// A repository-set hooks path (pre-commit, husky) is accepted but never takes effect.
	sh(t, f.hostDir, "config", "core.hooksPath", filepath.Join(f.hostDir, ".git", "hooks"))
	if _, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: a"}); err != nil {
		t.Fatal(err)
	}
	if got := sh(t, f.hostDir, "log", "-1", "--format=%s"); got != "feat: a" {
		t.Fatalf("commit = %q", got)
	}
	ran := func() []string {
		ents, err := os.ReadDir(markers)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range ents {
			if e.Name() != "bin" {
				out = append(out, e.Name())
			}
		}
		return out
	}
	if r := ran(); len(r) != 0 {
		t.Fatalf("poison ran through the tool: %v", r)
	}

	// Positive control: plain host git on the same repo runs the poison, so the
	// assertion above has teeth.
	mustWrite(t, filepath.Join(f.hostDir, "a"), "changed", 0o644)
	cmd := hostGit(f.hostDir, "commit", "-q", "-a", "-m", "control")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("control commit: %v %s", err, out)
	}
	if r := ran(); !slices.Contains(r, "filter-ran") || !slices.Contains(r, "hook-pre-commit") || !slices.Contains(r, "hook-post-commit") {
		t.Fatalf("control run did not trigger the poison: %v", r)
	}
}

func TestMalformedRepoConfigIsRejectedPathFree(t *testing.T) {
	f := newFixture(t)
	f.stageFile(t, "a")
	mustWrite(t, filepath.Join(f.hostDir, ".git", "config"), "[core\n\tbroken\n", 0o644)
	_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: a"})
	if !errors.Is(err, gate.ErrRejected) || !strings.Contains(err.Error(), "parse git config") {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
	if r := f.assertDeniedAudit(t, "git_commit", "parse git config"); !strings.Contains(r.Error, f.hostDir) {
		t.Fatalf("audit should keep host paths: %+v", r)
	}
	if f.runner.n.Load() != 0 {
		t.Fatal("git ran")
	}
}

func TestSwappedRemoteURLIsDenied(t *testing.T) {
	for _, url := range []string{
		"https://evil.example/me/proj.git",
		"https://example.test/other/proj.git",
		"https://example.test:8443/me/proj.git",
		"ext::sh -c touch% /tmp/x",
		"/tmp/some/path",
		"file:///tmp/x/y",
	} {
		t.Run(url, func(t *testing.T) {
			f := newFixture(t)
			f.commitOnBranch(t, "feat/x")
			sh(t, f.hostDir, "remote", "set-url", "fork", url)
			_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"})
			// A parseable URL no rule allows gets the default (deny); others are
			// rejected before the policy.
			parsed := !strings.Contains(url, "::") && strings.HasPrefix(url, "https://")
			switch {
			case parsed && (!errors.Is(err, gate.ErrDenied) || !strings.Contains(err.Error(), "no policy rule matches git_push; default")):
				t.Fatalf("err = %v", err)
			case !parsed && (!errors.Is(err, gate.ErrRejected) || !strings.Contains(err.Error(), "unsupported URL")):
				t.Fatalf("err = %v", err)
			}
			f.assertErrPathFree(t, err)
			if f.runner.n.Load() != 0 {
				t.Fatal("git ran")
			}
			if parsed {
				f.assertDeniedAudit(t, "git_push", "default")
			} else {
				f.assertDeniedAudit(t, "git_push", "remote")
			}
		})
	}
}

func TestUnknownRemoteIsRejected(t *testing.T) {
	f := newFixture(t)
	_, err := f.deps.GitFetch(bg(), f.sess, FetchInput{RepoPath: "/workspace", Remote: "nope"})
	if !errors.Is(err, gate.ErrRejected) || !strings.Contains(err.Error(), `remote "nope" is not configured`) {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
	f.assertDeniedAudit(t, "git_fetch", "not configured")
}

// ---------------------------------------------------------------- argument injection and paths

func TestArgumentInjectionRejected(t *testing.T) {
	f := newFixture(t)
	f.commitOnBranch(t, "main")
	calls := map[string]func() error{
		"dash branch": func() error {
			_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "--upload-pack=x"})
			return err
		},
		"dash remote push": func() error {
			_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "-oProxy", Branch: "main"})
			return err
		},
		"dash remote fetch": func() error {
			_, err := f.deps.GitFetch(bg(), f.sess, FetchInput{RepoPath: "/workspace", Remote: "--upload-pack=x"})
			return err
		},
		"refspec branch": func() error {
			_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "main:refs/heads/x"})
			return err
		},
		"dash base": func() error {
			_, err := f.deps.PRCreate(bg(), f.sess, PRCreateInput{RepoPath: "/workspace", Remote: "origin", Title: "t", Base: "--x", Head: "feat"})
			return err
		},
		"dash head": func() error {
			_, err := f.deps.PRCreate(bg(), f.sess, PRCreateInput{RepoPath: "/workspace", Remote: "origin", Title: "t", Base: "main", Head: "-x"})
			return err
		},
		"dash head branch": func() error {
			_, err := f.deps.PRCreate(bg(), f.sess, PRCreateInput{RepoPath: "/workspace", Remote: "origin", Title: "t", Base: "main", Head: "me:--x"})
			return err
		},
		"dash owner": func() error {
			_, err := f.deps.PRCreate(bg(), f.sess, PRCreateInput{RepoPath: "/workspace", Remote: "origin", Title: "t", Base: "main", Head: "-me:x"})
			return err
		},
		"dash remote pr": func() error {
			_, err := f.deps.PRComment(bg(), f.sess, PRCommentInput{RepoPath: "/workspace", Remote: "-x", Number: 1, Body: "b"})
			return err
		},
		"dash method": func() error {
			_, err := f.deps.PRMerge(bg(), f.sess, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Method: "--admin"})
			return err
		},
		"negative number": func() error {
			_, err := f.deps.PRMerge(bg(), f.sess, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: -1, Method: "merge"})
			return err
		},
		"huge branch": func() error {
			_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: strings.Repeat("a", 1<<20)})
			return err
		},
	}
	for name, call := range calls {
		err := call()
		if !errors.Is(err, errInput) || !errors.Is(err, gate.ErrRejected) {
			t.Errorf("%s: err = %v", name, err)
			continue
		}
		f.assertErrPathFree(t, err)
		if err != nil && len(err.Error()) > 400 {
			t.Errorf("%s: error echoes huge input (%d bytes)", name, len(err.Error()))
		}
	}
	if f.runner.n.Load() != 0 {
		t.Fatal("git ran")
	}
	merged, created, commented, approvals := f.forge.state()
	if len(merged)+len(created)+len(commented)+approvals != 0 {
		t.Fatal("forge called")
	}
	for _, r := range f.records(t) {
		if r.Decision != "denied" || len(r.Error) > 400 {
			t.Fatalf("audit = %+v", r)
		}
	}
	if n := len(f.records(t)); n != len(calls) {
		t.Fatalf("%d audit records, want %d", n, len(calls))
	}
}

// recordingRunner is a forge.Runner that records argv and prints a PR URL.
type recordingRunner struct{ argv [][]string }

func (r *recordingRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	r.argv = append(r.argv, append([]string{name}, args...))
	return []byte("https://example.test/up/proj/pull/1\n"), nil
}

// Titles and bodies that look like flags reach gh as one --flag=value argument.
func TestDashTitleAndBodyAreInertWithRealForge(t *testing.T) {
	f := newFixture(t)
	rr := &recordingRunner{}
	f.deps.Forges["github"] = forge.GitHub{R: rr}
	_, err := f.deps.PRCreate(bg(), f.sess, PRCreateInput{RepoPath: "/workspace", Remote: "origin", Title: "--draft", Body: "--web", Base: "main", Head: "me:feat/x"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rr.argv) != 1 {
		t.Fatalf("argv = %q", rr.argv)
	}
	argv := rr.argv[0]
	if !slices.Contains(argv, "--title=--draft") || !slices.Contains(argv, "--body=--web") || slices.Contains(argv, "--draft") || slices.Contains(argv, "--web") {
		t.Fatalf("argv = %q", argv)
	}
}

func TestPathTraversalRejected(t *testing.T) {
	f := newFixture(t)
	outside := resolvedTemp(t)
	sh(t, outside, "init", "-q")
	if err := os.Symlink(outside, filepath.Join(f.hostDir, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(f.root, "proj2"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/workspace/../..", "/workspace/..", "/etc", "relative", "/workspace/escape", "/workspace2", "/workspace/../proj2", "/workspace/" + strings.Repeat("x/", 3000)} {
		_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: p, Message: "m"})
		if !errors.Is(err, gate.ErrRejected) {
			t.Errorf("%q: err = %v", p, err)
			continue
		}
		f.assertErrPathFree(t, err)
	}
	if f.runner.n.Load() != 0 {
		t.Fatal("git ran")
	}
	f.assertDeniedAudit(t, "git_commit", "")
}

func TestWorktreeOutsideRootsRejected(t *testing.T) {
	f := newFixture(t)
	outside := resolvedTemp(t)
	sh(t, outside, "init", "-q")
	sub := filepath.Join(f.hostDir, "wt")
	mustWrite(t, filepath.Join(sub, ".git"), "gitdir: "+filepath.Join(outside, ".git")+"\n", 0o644)
	_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace/wt", Message: "m"})
	if !errors.Is(err, pathmap.ErrOutside) || !errors.Is(err, gate.ErrRejected) {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
	if r := f.assertDeniedAudit(t, "git_commit", "outside"); r.Facts["repo_path"] != "/workspace/wt" || r.Facts["message_bytes"] != "1" {
		t.Fatalf("audit = %+v", r)
	}
}

func TestPrepareErrorsAreContainerized(t *testing.T) {
	f := newFixture(t)
	if err := os.MkdirAll(filepath.Join(f.hostDir, "notrepo"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace/notrepo", Message: "m"})
	if err == nil || !strings.Contains(err.Error(), "/workspace/notrepo/.git") {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
	if r := f.assertDeniedAudit(t, "git_commit", "not a git checkout"); !strings.Contains(r.Error, f.hostDir) {
		t.Fatalf("audit should keep the host path: %+v", r)
	}
	_, err = f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace/missing", Message: "m"})
	if err == nil || !strings.Contains(err.Error(), "/workspace/missing") {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
}

// Profiles are a fact now: a rule can deny a session's profile.
func TestPolicyDenialsAreAudited(t *testing.T) {
	f := newFixture(t)
	f.prependRules(t, "  - name: profile nope may not commit\n    tier: deny\n    match:\n      tools:\n        git_commit:\n          facts: {profile: nope}\n")
	f.sess.Profile = "nope"
	f.stageFile(t, "a")
	_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: a"})
	if !errors.Is(err, gate.ErrDenied) || !strings.Contains(err.Error(), "matched profile nope may not commit") {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
	if r := f.assertDeniedAudit(t, "git_commit", "profile nope may not commit"); r.Facts["repo"] != f.hostDir || r.Facts["policy.fact.profile"] != "nope" {
		t.Fatalf("audit = %+v", r)
	}
	if f.runner.n.Load() != 0 {
		t.Fatal("git ran")
	}
	f.deps.Policy = func() *policy.Config { return nil }
	_, err = f.deps.GitFetch(bg(), f.sess, FetchInput{RepoPath: "/workspace", Remote: "fork"})
	if !errors.Is(err, gate.ErrRejected) {
		t.Fatalf("nil policy: %v", err)
	}
	f.assertErrPathFree(t, err)
	f.assertDeniedAudit(t, "git_fetch", "no policy loaded")
}

func TestSandboxedFactReachesThePolicy(t *testing.T) {
	f := newFixture(t)
	f.prependRules(t, "  - name: unsandboxed may not commit\n    tier: deny\n    match:\n      tools:\n        git_commit:\n          facts: {sandboxed: false}\n")
	f.stageFile(t, "a")
	f.sess.Unsandboxed = true
	_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: a"})
	if !errors.Is(err, gate.ErrDenied) {
		t.Fatalf("err = %v", err)
	}
	if r := f.assertDeniedAudit(t, "git_commit", "unsandboxed may not commit"); r.Facts["policy.fact.sandboxed"] != "false" || r.Sandboxed == nil || *r.Sandboxed {
		t.Fatalf("audit = %+v", r)
	}
	if f.runner.n.Load() != 0 {
		t.Fatal("git ran")
	}
}

// ---------------------------------------------------------------- forge tools

func TestPRCreateAndComment(t *testing.T) {
	f := newFixture(t)
	out, err := f.deps.PRCreate(bg(), f.sess, PRCreateInput{RepoPath: "/workspace", Remote: "origin", Title: "t", Body: "b", Base: "main", Head: "me:feat/x"})
	if err != nil || out.Stdout != "https://x/pr/1" {
		t.Fatalf("%v %+v", err, out)
	}
	_, created, _, _ := f.forge.state()
	if len(created) != 1 || created[0] != "example.test/up/proj main me:feat/x t" {
		t.Fatalf("created = %v", created)
	}
	if r := f.lastRecord(t, "pr_create"); r.Decision != "executed" || r.Tier != "1" || r.Facts["body"] != "b" || r.Facts["title"] != "t" {
		t.Fatalf("audit = %+v", r)
	}
	if _, err := f.deps.PRComment(bg(), f.sess, PRCommentInput{RepoPath: "/workspace", Remote: "origin", Number: 1, Body: "hi"}); err != nil {
		t.Fatal(err)
	}
	if _, _, commented, _ := f.forge.state(); len(commented) != 1 || commented[0] != "hi" {
		t.Fatalf("commented = %v", commented)
	}
	if r := f.lastRecord(t, "pr_comment"); r.Decision != "executed" || r.Facts["body"] != "hi" || r.Facts["number"] != "1" {
		t.Fatalf("audit = %+v", r)
	}
	if _, err := f.deps.PRComment(bg(), f.sess, PRCommentInput{RepoPath: "/workspace", Remote: "origin", Number: 0, Body: "hi"}); !errors.Is(err, errInput) {
		t.Fatalf("number 0: %v", err)
	}
	if _, err := f.deps.PRComment(bg(), f.sess, PRCommentInput{RepoPath: "/workspace", Remote: "origin", Number: 1, Body: " \n"}); !errors.Is(err, errInput) {
		t.Fatalf("blank body: %v", err)
	}
	delete(f.deps.Forges, "github")
	_, err = f.deps.PRCreate(bg(), f.sess, PRCreateInput{RepoPath: "/workspace", Remote: "origin", Title: "t", Base: "main", Head: "x"})
	if !errors.Is(err, gate.ErrRejected) || !strings.Contains(err.Error(), "no github forge client") {
		t.Fatalf("missing forge: %v", err)
	}
	f.assertErrPathFree(t, err)
}

func mergeAsync(f *fixture, in PRMergeInput) chan error {
	done := make(chan error, 1)
	go func() {
		_, err := f.deps.PRMerge(bg(), f.sess, in)
		done <- err
	}()
	return done
}

func TestPRMergeRequiresFourEyes(t *testing.T) {
	for name, mod := range map[string]func(*forge.Review){
		"no approvers":      func(r *forge.Review) { r.Approvers = nil },
		"author approved":   func(r *forge.Review) { r.Approvers = []string{"Alice"} },
		"self approved":     func(r *forge.Review) { r.Approvers = []string{"ME"} },
		"problem":           func(r *forge.Review) { r.Problem = "too many reviews" },
		"head unknown":      func(r *forge.Review) { r.HeadSHA = "" },
		"host user unknown": func(r *forge.Review) { r.Self = "" },
		"author unknown":    func(r *forge.Review) { r.Author = "" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			mod(&f.forge.review)
			_, err := f.deps.PRMerge(bg(), f.sess, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Method: "squash"})
			if !errors.Is(err, gate.ErrRejected) || !strings.Contains(err.Error(), "four-eyes") {
				t.Fatalf("err = %v", err)
			}
			f.assertErrPathFree(t, err)
			if merged, _, _, _ := f.forge.state(); len(merged) != 0 {
				t.Fatal("merged without approval")
			}
			if len(f.notif.byKind("approval")) != 0 {
				t.Fatal("human asked to approve a merge that fails four-eyes")
			}
			if r := f.assertDeniedAudit(t, "pr_merge", "four-eyes"); r.Facts["number"] != "7" || r.Facts["four_eyes"] != "true" {
				t.Fatalf("audit = %+v", r)
			}
		})
	}
}

func TestPRMergeApprovalsErrorIsRejected(t *testing.T) {
	f := newFixture(t)
	f.forge.reviewErr = errors.New("gh: PR #7 is \"CLOSED\", not OPEN")
	_, err := f.deps.PRMerge(bg(), f.sess, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Method: "merge"})
	if !errors.Is(err, gate.ErrRejected) || !strings.Contains(err.Error(), "CLOSED") {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
	f.assertDeniedAudit(t, "pr_merge", "CLOSED")
}

func TestPRMergeApprovedFlowPinsHead(t *testing.T) {
	f := newFixture(t)
	f.forge.review.Approvers = []string{"zed", "bob"}
	done := mergeAsync(f, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Method: "squash"})
	id := f.approvalID(t)
	v := f.mgr.PendingViews()
	if len(v) != 1 || v[0].Desc.Facts["head_sha"] != headA || v[0].Desc.Facts["approvers"] != "bob,zed" ||
		v[0].Desc.Facts["four_eyes"] != "true" || v[0].Desc.Facts["method"] != "squash" || v[0].Desc.Facts["url"] != "example.test/up/proj" {
		t.Fatalf("pending = %+v", v)
	}
	if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	merged, _, _, calls := f.forge.state()
	if len(merged) != 1 || merged[0] != headA+" squash" || calls != 2 {
		t.Fatalf("merged = %v, approvals calls = %d", merged, calls)
	}
}

func TestPRMergeHeadMovesAfterApproval(t *testing.T) {
	f := newFixture(t)
	f.forge.headAfter = headB
	done := mergeAsync(f, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Method: "merge"})
	id := f.approvalID(t)
	if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	err := <-done
	if !errors.Is(err, gate.ErrStateChanged) {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
	if merged, _, _, _ := f.forge.state(); len(merged) != 0 {
		t.Fatal("merged despite head change")
	}
	if r := f.lastRecord(t, "pr_merge"); r.Decision != "state-changed" {
		t.Fatalf("audit = %+v", r)
	}
}

// The head moving after the re-check must not change what gets merged: the
// merge is pinned to the approved head (the forge refuses a mismatch).
func TestPRMergeUsesApprovedHeadNotLatest(t *testing.T) {
	f := newFixture(t)
	f.forge.headAfter, f.forge.moveAt = headB, 3
	done := mergeAsync(f, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Method: "rebase"})
	id := f.approvalID(t)
	if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if merged, _, _, _ := f.forge.state(); len(merged) != 1 || merged[0] != headA+" rebase" {
		t.Fatalf("merged = %v", merged)
	}
}

func TestPRMergeApprovalWithdrawnAfterApproval(t *testing.T) {
	f := newFixture(t)
	done := mergeAsync(f, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Method: "merge"})
	id := f.approvalID(t)
	f.forge.mu.Lock()
	f.forge.review.Approvers = nil
	f.forge.mu.Unlock()
	if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	err := <-done
	if !errors.Is(err, gate.ErrStateChanged) || !strings.Contains(err.Error(), "four-eyes") {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
	if merged, _, _, _ := f.forge.state(); len(merged) != 0 {
		t.Fatal("merged after the approval was withdrawn")
	}
}

func TestPRMergeFourEyesOverride(t *testing.T) {
	f := newFixture(t)
	f.forge.review.Approvers = nil
	f.prependRules(t, "  - tier: 2\n    four_eyes: false\n    match:\n      tools:\n        pr_merge: {}\n")
	done := mergeAsync(f, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Method: "squash"})
	id := f.approvalID(t)
	if v := f.mgr.PendingViews(); len(v) != 1 || v[0].Desc.Facts["four_eyes"] != "false" {
		t.Fatalf("pending = %+v", v)
	}
	if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("override ignored: %v", err)
	}
	if merged, _, _, _ := f.forge.state(); len(merged) != 1 || merged[0] != headA+" squash" {
		t.Fatalf("merged = %v", merged)
	}

	f.forge.mu.Lock()
	f.forge.review.HeadSHA = ""
	f.forge.mu.Unlock()
	if _, err := f.deps.PRMerge(bg(), f.sess, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Method: "squash"}); !errors.Is(err, gate.ErrRejected) || !strings.Contains(err.Error(), "head commit unknown") {
		t.Fatalf("override without head sha: %v", err)
	}
}

// ---------------------------------------------------------------- policy v2: rules, args and gathered facts

// pushAsync runs a push in the background, for calls that wait for approval.
func pushAsync(f *fixture, in PushInput) chan error {
	done := make(chan error, 1)
	go func() {
		_, err := f.deps.GitPush(bg(), f.sess, in)
		done <- err
	}()
	return done
}

// policyKeys returns the policy.* keys of facts, sorted.
func policyKeys(facts map[string]string) []string {
	var out []string
	for k := range facts {
		if strings.HasPrefix(k, "policy.") {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// TestPushToAnUnlistedRepoIsDenied: the allowlist is "a rule must say yes".
// The repository is even an own fork, but no rule names its namespace.
func TestPushToAnUnlistedRepoIsDenied(t *testing.T) {
	f := newFixture(t)
	const stranger = "example.test/stranger/proj"
	f.facts.set(func(ff *fakeFacts) {
		ff.repos[stranger] = forge.RepoFacts{Host: "example.test", Repo: stranger, Owner: "stranger", Forge: "github",
			IsFork: true, Parent: upstreamRepo, OwnFork: true, DefaultBranch: "main"}
	})
	f.commitOnBranch(t, "feat/x")
	sh(t, f.hostDir, "remote", "add", "stranger", "https://"+stranger+".git")
	_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "stranger", Branch: "feat/x"})
	if !errors.Is(err, gate.ErrDenied) || !strings.Contains(err.Error(), "no policy rule matches git_push; default") {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
	if r := f.assertDeniedAudit(t, "git_push", "default"); r.Tier != "deny" || r.Facts["policy.rule"] != "default" || r.Facts["url"] != stranger {
		t.Fatalf("audit = %+v", r)
	}
	if f.runner.n.Load() != 0 || len(f.notif.byKind("approval")) != 0 {
		t.Fatalf("denied push ran git or asked for approval: %v", f.runner.subcommands())
	}
	// The same push to the listed fork goes through: the denial is the rule's.
	if _, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"}); err != nil {
		t.Fatal(err)
	}
}

// TestDeniedPRToolsNeverAskTheForge: a PR tool call the policy denies (here a
// repository no rule allows) makes no forge call with the host's credentials,
// not even the forge detection, and the agent only learns the policy denial.
func TestDeniedPRToolsNeverAskTheForge(t *testing.T) {
	const stranger = "example.test/stranger/proj"
	for name, call := range map[string]func(f *fixture) error{
		"pr_merge": func(f *fixture) error {
			_, err := f.deps.PRMerge(bg(), f.sess, PRMergeInput{RepoPath: "/workspace", Remote: "stranger", Number: 7, Method: "merge"})
			return err
		},
		"pr_create": func(f *fixture) error {
			_, err := f.deps.PRCreate(bg(), f.sess, PRCreateInput{RepoPath: "/workspace", Remote: "stranger", Title: "t", Base: "main", Head: "x"})
			return err
		},
		"pr_comment": func(f *fixture) error {
			_, err := f.deps.PRComment(bg(), f.sess, PRCommentInput{RepoPath: "/workspace", Remote: "stranger", Number: 7, Body: "b"})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			// Four-eyes would fail too: the agent must not see that.
			f.forge.review.Approvers = nil
			sh(t, f.hostDir, "remote", "add", "stranger", "https://"+stranger+".git")
			err := call(f)
			if !errors.Is(err, gate.ErrDenied) || !strings.Contains(err.Error(), "no policy rule matches "+name+"; default") || strings.Contains(err.Error(), "four-eyes") {
				t.Fatalf("err = %v", err)
			}
			f.assertErrPathFree(t, err)
			if r := f.assertDeniedAudit(t, name, "default"); r.Facts["policy.rule"] != "default" || r.Facts["url"] != stranger {
				t.Fatalf("audit = %+v", r)
			}
			merged, created, commented, approvals := f.forge.state()
			if len(merged)+len(created)+len(commented)+approvals != 0 || f.facts.forgeDetections() != 0 {
				t.Fatalf("forge asked for a denied call: merged %v created %v commented %v approvals %d detections %d",
					merged, created, commented, approvals, f.facts.forgeDetections())
			}
		})
	}
}

// TestFactChangeAfterApprovalIsStateChangedForEveryTier2Tool: fetch, PR
// creation and comments re-check the facts after an approval like push and
// merge do.
func TestFactChangeAfterApprovalIsStateChangedForEveryTier2Tool(t *testing.T) {
	for _, tc := range []struct {
		tool, remote string
		call         func(f *fixture) error
	}{
		{"git_fetch", "fork", func(f *fixture) error {
			_, err := f.deps.GitFetch(bg(), f.sess, FetchInput{RepoPath: "/workspace", Remote: "fork"})
			return err
		}},
		{"pr_create", "origin", func(f *fixture) error {
			_, err := f.deps.PRCreate(bg(), f.sess, PRCreateInput{RepoPath: "/workspace", Remote: "origin", Title: "t", Base: "main", Head: "x"})
			return err
		}},
		{"pr_comment", "origin", func(f *fixture) error {
			_, err := f.deps.PRComment(bg(), f.sess, PRCommentInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Body: "b"})
			return err
		}},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			f := newFixture(t)
			f.commitOnBranch(t, "main")
			f.prependRules(t, "  - name: active repos need a human\n    tier: 2\n    match:\n      tools:\n        "+tc.tool+":\n          facts: {archived: false}\n")
			done := make(chan error, 1)
			go func() { done <- tc.call(f) }()
			id := f.approvalID(t)
			repo := forkRepo
			if tc.remote == "origin" {
				repo = upstreamRepo
			}
			f.facts.set(func(ff *fakeFacts) {
				rf := ff.repos[repo]
				rf.Archived = true
				ff.repos[repo] = rf
			})
			before := f.runner.subcommands()
			if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
				t.Fatal(err)
			}
			err := <-done
			if !errors.Is(err, gate.ErrStateChanged) {
				t.Fatalf("err = %v", err)
			}
			f.assertErrPathFree(t, err)
			if after := f.runner.subcommands(); slices.Contains(after[len(before):], "fetch") {
				t.Fatal("fetched although the facts changed after the approval")
			}
			if _, created, commented, _ := f.forge.state(); len(created)+len(commented) != 0 {
				t.Fatalf("forge acted although the facts changed: created %v commented %v", created, commented)
			}
			if r := f.lastRecord(t, tc.tool); r.Decision != "state-changed" {
				t.Fatalf("audit = %+v", r)
			}
			if _, forgot := f.facts.state(); !slices.Contains(forgot, repo) {
				t.Fatalf("the re-check did not bypass the cache: forgot = %q", forgot)
			}
		})
	}
}

// TestUnreachableForgeFallsThroughToDeny: when the forge cannot be asked, every
// rule naming a gathered fact fails to match (not even a `false` matches), so
// the push ends at the default.
func TestUnreachableForgeFallsThroughToDeny(t *testing.T) {
	f := newFixture(t)
	logs := captureLog(t)
	// An unknown fact read as its zero value would make this rule allow the push.
	f.prependRules(t, "  - name: not archived\n    tier: 0\n    match:\n      tools:\n        git_(push|fetch):\n          facts: {archived: false}\n")
	f.facts.set(func(ff *fakeFacts) { ff.repoErr = errors.New("HTTP 403: API rate limit exceeded") })
	f.commitOnBranch(t, "feat/x")
	_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"})
	if !errors.Is(err, gate.ErrDenied) {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
	// policy_unknown names the facts the candidate rules needed (facts are
	// consulted in name order and a rule stops at its first unknown one).
	if r := f.assertDeniedAudit(t, "git_push", "default"); r.Facts["policy.rule"] != "default" || r.Rule != "default" ||
		!slices.Equal(r.PolicyUnknown, []string{"archived", "has_own_fork", "own_fork"}) {
		t.Fatalf("audit = %+v", r)
	}
	// The operator sees why: one warning per call naming the repository and the
	// gather error.
	if logs := logs.String(); !strings.Contains(logs, "example.test/me/proj") || !strings.Contains(logs, "API rate limit exceeded") {
		t.Fatalf("no warning about the failed lookup:\n%s", logs)
	}
	if _, err := f.deps.GitFetch(bg(), f.sess, FetchInput{RepoPath: "/workspace", Remote: "fork"}); !errors.Is(err, gate.ErrDenied) {
		t.Fatalf("fetch: err = %v", err)
	}
	if r := f.assertDeniedAudit(t, "git_fetch", "default"); !slices.Equal(r.PolicyUnknown, []string{"archived", "repo"}) {
		t.Fatalf("fetch audit = %+v", r)
	}
	if f.runner.n.Load() != 0 || execGit(f.bare, "for-each-ref") != "" {
		t.Fatalf("git ran although the policy denied: %v", f.runner.subcommands())
	}
	if calls, _ := f.facts.state(); calls == 0 {
		t.Fatal("the forge was never asked")
	}
}

// TestProtectedFallsBackToTheBranchName: when the forge cannot say whether a
// branch is protected, protected_fallback (default main, master) decides.
//
// For any other branch a failed lookup (API error, exhausted lookup budget, a
// remembered failure) leaves protected UNKNOWN, never false: an agent that
// drains the budget must not turn an API-protected branch into an unprotected
// one. Rules relying on protected: false then do not match and the push falls
// to the default deny.
func TestProtectedFallsBackToTheBranchName(t *testing.T) {
	f := newFixture(t)
	f.facts.set(func(ff *fakeFacts) {
		ff.protErr = errors.New("forge lookup budget exhausted, try again later")
		ff.protected[forkRepo+"#feature/x"] = true // what the forge would say
	})
	head := f.commitOnBranch(t, "main")
	done := pushAsync(f, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "main"})
	id := f.approvalID(t)
	if v := f.mgr.PendingViews(); len(v) != 1 || v[0].Desc.Facts["commit"] != head ||
		v[0].Desc.Facts["policy.rule"] != "protected branches need a human" || v[0].Desc.Facts["policy.fact.protected"] != "true" {
		t.Fatalf("pending = %+v", v)
	}
	if err := f.mgr.DecideID(id, false, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, gate.ErrApprovalDenied) {
		t.Fatalf("main: err = %v", err)
	}

	sh(t, f.hostDir, "switch", "-q", "-c", "feature/x")
	_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feature/x"})
	if !errors.Is(err, gate.ErrDenied) {
		t.Fatalf("feature/x with the lookup failing: err = %v", err)
	}
	if r := f.assertDeniedAudit(t, "git_push", "default"); r.Tier != "deny" || !slices.Contains(r.PolicyUnknown, "protected") {
		t.Fatalf("feature/x audit = %+v", r)
	}
	if execGit(f.bare, "rev-parse", "--verify", "refs/heads/feature/x") != "" {
		t.Fatal("pushed feature/x without knowing whether it is protected")
	}

	// With the forge answering, the API-protected branch needs a human.
	f.facts.set(func(ff *fakeFacts) { ff.protErr = nil })
	done = pushAsync(f, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feature/x"})
	ids := f.approvalIDs(t, 2)
	if err := f.mgr.DecideID(ids[1], false, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, gate.ErrApprovalDenied) {
		t.Fatalf("API-protected feature/x: err = %v", err)
	}
}

// TestProtectedNamesStayProtectedWhatEverTheAPISays: a branch named in
// protected_fallback (default main, master) is always protected, even when the
// forge reports it unprotected (rulesets are not queried); for any other
// branch the API answer decides.
func TestProtectedNamesStayProtectedWhatEverTheAPISays(t *testing.T) {
	f := newFixture(t)
	f.facts.set(func(ff *fakeFacts) {
		ff.protected[forkRepo+"#main"] = false
		ff.protected[forkRepo+"#feature/x"] = false
	})
	f.commitOnBranch(t, "main")
	done := pushAsync(f, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "main"})
	id := f.approvalID(t)
	if v := f.mgr.PendingViews(); len(v) != 1 || v[0].Desc.Facts["policy.fact.protected"] != "true" ||
		v[0].Desc.Facts["policy.rule"] != "protected branches need a human" {
		t.Fatalf("pending = %+v", v)
	}
	if err := f.mgr.DecideID(id, false, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, gate.ErrApprovalDenied) {
		t.Fatalf("main: err = %v", err)
	}
	sh(t, f.hostDir, "switch", "-q", "-c", "feature/x")
	if _, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feature/x"}); err != nil {
		t.Fatalf("feature/x: %v", err)
	}
	if r := f.lastRecord(t, "git_push"); r.Decision != "executed" || r.Tier != "1" || r.Facts["policy.fact.protected"] != "false" {
		t.Fatalf("feature/x audit = %+v", r)
	}
}

// TestTierTwoApprovalCarriesPolicyFacts: the approver sees the deciding rule
// and every fact it consulted, and nothing else from the policy.
func TestTierTwoApprovalCarriesPolicyFacts(t *testing.T) {
	f := newFixture(t)
	f.facts.set(func(ff *fakeFacts) { ff.protected[forkRepo+"#main"] = true })
	f.commitOnBranch(t, "main")
	done := pushAsync(f, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "main"})
	id := f.approvalID(t)
	v := f.mgr.PendingViews()
	if len(v) != 1 {
		t.Fatalf("pending = %+v", v)
	}
	facts := v[0].Desc.Facts
	if got, want := policyKeys(facts), []string{"policy.fact.protected", "policy.fact.repo", "policy.rule", "policy.tier"}; !slices.Equal(got, want) || facts["policy.tier"] != "2" {
		t.Fatalf("policy facts = %q, want %q", got, want)
	}
	if facts["policy.rule"] != "protected branches need a human" || facts["policy.fact.repo"] != forkRepo || facts["policy.fact.protected"] != "true" {
		t.Fatalf("pending facts = %+v", facts)
	}
	if err := f.mgr.DecideID(id, false, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, gate.ErrApprovalDenied) {
		t.Fatalf("err = %v", err)
	}
}

// A re-check that lands on a rule with the same name but another tier must
// change the approved description: two rules may share a name.
func TestPolicyFactsCarryTheTier(t *testing.T) {
	a := policyFacts(policy.Decision{Tier: policy.Tier2, Rule: "same"})
	b := policyFacts(policy.Decision{Tier: policy.Tier1, Rule: "same"})
	if a["policy.tier"] != "2" || b["policy.tier"] != "1" {
		t.Fatalf("policy facts = %v / %v", a, b)
	}
	da, db := approval.Desc{Tool: "git_push", Facts: a}, approval.Desc{Tool: "git_push", Facts: b}
	if da.Hash() == db.Hash() {
		t.Fatal("same rule name, other tier: the approval hash did not change")
	}
}

// TestFactChangeAfterApprovalIsStateChanged: the re-check after an approval
// gathers the facts again (bypassing the cache); a different fact set refuses
// the push.
func TestFactChangeAfterApprovalIsStateChanged(t *testing.T) {
	f := newFixture(t)
	// feature/x is not in protected_fallback, so only the API protects it.
	f.facts.set(func(ff *fakeFacts) { ff.protected[forkRepo+"#feature/x"] = true })
	f.commitOnBranch(t, "feature/x")
	done := pushAsync(f, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feature/x"})
	id := f.approvalID(t)
	f.facts.set(func(ff *fakeFacts) { ff.protected[forkRepo+"#feature/x"] = false })
	if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	err := <-done
	if !errors.Is(err, gate.ErrStateChanged) {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
	if execGit(f.bare, "for-each-ref") != "" || slices.Contains(f.runner.subcommands(), "push") {
		t.Fatal("pushed although the facts changed after the approval")
	}
	if r := f.lastRecord(t, "git_push"); r.Decision != "state-changed" {
		t.Fatalf("audit = %+v", r)
	}
	if _, forgot := f.facts.state(); !slices.Contains(forgot, forkRepo) {
		t.Fatalf("the re-check did not bypass the cache: forgot = %q", forgot)
	}
}

// TestMergeFourEyesFollowsTheRule: four_eyes: false on the deciding rule lets
// an author-only review merge; the default refuses the same review.
func TestMergeFourEyesFollowsTheRule(t *testing.T) {
	authorOnly := func(f *fixture) { f.forge.review.Approvers = []string{"alice"} }

	f := newFixture(t)
	authorOnly(f)
	_, err := f.deps.PRMerge(bg(), f.sess, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Method: "squash"})
	if !errors.Is(err, gate.ErrRejected) || !strings.Contains(err.Error(), "four-eyes") {
		t.Fatalf("default rule: err = %v", err)
	}
	if r := f.assertDeniedAudit(t, "pr_merge", "four-eyes"); r.Facts["four_eyes"] != "true" || r.Facts["policy.rule"] != "merges" {
		t.Fatalf("audit = %+v", r)
	}

	f = newFixture(t)
	authorOnly(f)
	f.prependRules(t, "  - name: upstream merges without four eyes\n    tier: 2\n    four_eyes: false\n    match:\n      tools:\n        pr_merge:\n          facts: {repo: 'example\\.test/up/[^/]+'}\n")
	done := mergeAsync(f, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Method: "squash"})
	id := f.approvalID(t)
	if v := f.mgr.PendingViews(); len(v) != 1 || v[0].Desc.Facts["four_eyes"] != "false" ||
		v[0].Desc.Facts["policy.rule"] != "upstream merges without four eyes" || v[0].Desc.Facts["policy.fact.repo"] != upstreamRepo {
		t.Fatalf("pending = %+v", v)
	}
	if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("four_eyes: false rule: %v", err)
	}
	if merged, _, _, _ := f.forge.state(); len(merged) != 1 || merged[0] != headA+" squash" {
		t.Fatalf("merged = %v", merged)
	}
}

// TestRulesSeeTheAgentArgs: args match what the agent sent, per tool.
func TestRulesSeeTheAgentArgs(t *testing.T) {
	f := newFixture(t)
	f.prependRules(t, `  - name: feature branches
    tier: 0
    match:
      tools:
        git_push:
          args: {branch: 'feature/.*'}
          facts: {repo: 'example\.test/me/[^/]+'}
  - name: prs against main
    tier: 0
    match:
      tools:
        pr_create:
          args: {base: main}
  - name: comments on 7
    tier: 0
    match:
      tools:
        pr_comment:
          args: {number: '7'}
`)
	tierOf := func(tool string) (tier, rule string) {
		r := f.lastRecord(t, tool)
		if r.Decision != "executed" {
			t.Fatalf("%s audit = %+v", tool, r)
		}
		return r.Tier, r.Facts["policy.rule"]
	}
	want := func(tool, tier, rule string) {
		t.Helper()
		if gt, gr := tierOf(tool); gt != tier || gr != rule {
			t.Fatalf("%s: tier %s rule %q, want tier %s rule %q", tool, gt, gr, tier, rule)
		}
	}
	f.commitOnBranch(t, "feature/a")
	if _, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feature/a"}); err != nil {
		t.Fatal(err)
	}
	want("git_push", "0", "feature branches")
	sh(t, f.hostDir, "switch", "-q", "-c", "chore/a")
	if _, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "chore/a"}); err != nil {
		t.Fatal(err)
	}
	want("git_push", "1", "our fork")

	for _, tc := range []struct{ base, tier, rule string }{{"main", "0", "prs against main"}, {"develop", "1", "pull requests"}} {
		if _, err := f.deps.PRCreate(bg(), f.sess, PRCreateInput{RepoPath: "/workspace", Remote: "origin", Title: "t", Base: tc.base, Head: "x"}); err != nil {
			t.Fatal(err)
		}
		want("pr_create", tc.tier, tc.rule)
	}
	for _, tc := range []struct {
		number     int
		tier, rule string
	}{{7, "0", "comments on 7"}, {8, "1", "pull requests"}, {77, "1", "pull requests"}} {
		if _, err := f.deps.PRComment(bg(), f.sess, PRCommentInput{RepoPath: "/workspace", Remote: "origin", Number: tc.number, Body: "b"}); err != nil {
			t.Fatal(err)
		}
		want("pr_comment", tc.tier, tc.rule)
	}
}

// TestNoRepoFactsForGitCommit: a call decided by rules that name no gathered
// fact never asks the forge.
func TestNoRepoFactsForGitCommit(t *testing.T) {
	f := newFixture(t)
	f.stageFile(t, "a")
	if _, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: a"}); err != nil {
		t.Fatal(err)
	}
	if calls, _ := f.facts.state(); calls != 0 {
		t.Fatalf("git_commit asked the forge %d times", calls)
	}
	// A push decided by a fact-free rule does not either: facts are gathered
	// lazily, only for a rule whose tool name and args already matched.
	f.prependRules(t, "  - tier: 0\n    match:\n      tools:\n        git_push:\n          args: {branch: 'feature/.*'}\n")
	sh(t, f.hostDir, "switch", "-q", "-c", "feature/a")
	if _, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feature/a"}); err != nil {
		t.Fatal(err)
	}
	if calls, _ := f.facts.state(); calls != 0 {
		t.Fatalf("a push decided by a fact-free rule asked the forge %d times", calls)
	}
}

func TestPRMergeBadMethod(t *testing.T) {
	f := newFixture(t)
	for _, m := range []string{"--admin", "", "Merge", "squash "} {
		_, err := f.deps.PRMerge(bg(), f.sess, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Method: m})
		if !errors.Is(err, errInput) {
			t.Fatalf("%q: %v", m, err)
		}
		f.assertErrPathFree(t, err)
	}
	if _, _, _, calls := f.forge.state(); calls != 0 {
		t.Fatal("forge queried for a bad method")
	}
}

// ---------------------------------------------------------------- facts bounds

func TestTextLimits(t *testing.T) {
	f := newFixture(t)
	pr := func(title, body string) error {
		_, err := f.deps.PRCreate(bg(), f.sess, PRCreateInput{RepoPath: "/workspace", Remote: "origin", Title: title, Body: body, Base: "main", Head: "x"})
		return err
	}
	comment := func(body string) error {
		_, err := f.deps.PRComment(bg(), f.sess, PRCommentInput{RepoPath: "/workspace", Remote: "origin", Number: 1, Body: body})
		return err
	}
	commit := func(msg string) error {
		_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: msg})
		return err
	}
	// "é" is 2 bytes, "€" is 3 bytes: rune limits count runes, byte limits count bytes.
	euroBody := strings.Repeat("€", maxTextBytes/3) + "x" // 16384 bytes, 5462 runes
	for _, tc := range []struct {
		name string
		call func() error
		ok   bool
	}{
		{"title 256 runes", func() error { return pr(strings.Repeat("é", 256), "") }, true},
		{"title 257 runes", func() error { return pr(strings.Repeat("é", 257), "") }, false},
		{"title 257 ascii", func() error { return pr(strings.Repeat("a", 257), "") }, false},
		{"title newline", func() error { return pr("a\nb", "") }, false},
		{"title invalid utf8", func() error { return pr("a\xff", "") }, false},
		{"title blank", func() error { return pr("  ", "") }, false},
		{"body 16 KiB", func() error { return pr("t", strings.Repeat("a", maxTextBytes)) }, true},
		{"body 16 KiB multibyte", func() error { return pr("t", euroBody) }, true},
		{"body 16 KiB + 1", func() error { return pr("t", strings.Repeat("a", maxTextBytes+1)) }, false},
		{"body multibyte + 1 byte", func() error { return pr("t", euroBody+"x") }, false},
		{"body NUL", func() error { return pr("t", "a\x00b") }, false},
		{"comment 16 KiB", func() error { return comment(strings.Repeat("a", maxTextBytes)) }, true},
		{"comment 16 KiB + 1", func() error { return comment(strings.Repeat("a", maxTextBytes+1)) }, false},
		{"comment multibyte over bytes", func() error { return comment(strings.Repeat("€", maxTextBytes/3+1)) }, false},
		{"commit message 16 KiB + 1", func() error { return commit(strings.Repeat("a", maxTextBytes+1)) }, false},
		{"commit message invalid utf8", func() error { return commit("feat: \xff") }, false},
		{"commit message blank", func() error { return commit(" \n\t") }, false},
	} {
		err := tc.call()
		if tc.ok && err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		if !tc.ok {
			if !errors.Is(err, errInput) {
				t.Errorf("%s: want input error, got %v", tc.name, err)
				continue
			}
			f.assertErrPathFree(t, err)
			if len(err.Error()) > 200 {
				t.Errorf("%s: error echoes the input (%d bytes)", tc.name, len(err.Error()))
			}
		}
	}
	_, created, commented, _ := f.forge.state()
	if len(created) != 3 || len(commented) != 1 {
		t.Fatalf("created %d, commented %d: rejected input reached the forge", len(created), len(commented))
	}
	f.stageFile(t, "a")
	msg := "feat: big\n\n" + strings.Repeat("€", (maxTextBytes-11)/3)
	msg += strings.Repeat("x", maxTextBytes-len(msg))
	if err := commit(msg); err != nil {
		t.Fatalf("16 KiB commit message: %v", err)
	}
	if got := sh(t, f.hostDir, "log", "-1", "--format=%B"); got != strings.TrimSpace(msg) {
		t.Fatal("commit message altered")
	}
}

func TestCheckText(t *testing.T) {
	euro := strings.Repeat("€", maxTextBytes/3) + "x" // exactly 16384 bytes, 5462 runes
	for _, tc := range []struct {
		name string
		s    string
		ok   bool
	}{
		{"16 KiB ascii", strings.Repeat("a", maxTextBytes), true},
		{"16 KiB + 1 ascii", strings.Repeat("a", maxTextBytes+1), false},
		{"16 KiB multibyte", euro, true},
		{"16 KiB + 1 multibyte (5463 runes)", euro + "x", false},
		{"invalid utf8", "a\xffb", false},
		{"NUL", "a\x00b", false},
		{"empty", "", true},
	} {
		err := checkText("body", tc.s, false)
		if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, errInput)) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if err := checkText("body", " \n", true); !errors.Is(err, errInput) {
		t.Errorf("blank required: %v", err)
	}
}

func TestCheckFacts(t *testing.T) {
	facts := func(n int) map[string]string {
		m := map[string]string{}
		for i := range n {
			m[fmt.Sprintf("k%d", i)] = "v"
		}
		return m
	}
	for _, tc := range []struct {
		name  string
		facts map[string]string
		ok    bool
	}{
		{"nil", nil, true},
		{"32 facts", facts(32), true},
		{"33 facts", facts(33), false},
		{"key 64 runes", map[string]string{strings.Repeat("ü", 64): "v"}, true},
		{"key 65 runes", map[string]string{strings.Repeat("ü", 65): "v"}, false},
		{"value 16 KiB", map[string]string{"k": strings.Repeat("a", maxFactValueBytes)}, true},
		{"value 16 KiB + 1", map[string]string{"k": strings.Repeat("a", maxFactValueBytes+1)}, false},
		{"value multibyte over bytes", map[string]string{"k": strings.Repeat("€", maxFactValueBytes/3+1)}, false},
	} {
		err := checkFacts(tc.facts)
		if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, errInput)) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func mustBegin(t *testing.T, f *fixture, tool string) *call {
	t.Helper()
	c, err := f.deps.begin(f.sess, tool)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// do refuses oversized descriptions before the gate sees them.
func TestDoRejectsOversizedFacts(t *testing.T) {
	f := newFixture(t)
	ran := false
	_, err := mustBegin(t, f, "git_commit").do(bg(), f.cfg, gate.Request{
		Action: policy.Action{Tool: "git_commit"},
		Run:    func(context.Context) (gate.Output, error) { ran = true; return gate.Output{}, nil },
	})
	if err != nil || !ran {
		t.Fatalf("empty desc: %v ran=%v", err, ran)
	}
	ran = false
	r := gate.Request{
		Action: policy.Action{Tool: "git_commit"},
		Run:    func(context.Context) (gate.Output, error) { ran = true; return gate.Output{}, nil },
	}
	r.Desc.Facts = map[string]string{"k": strings.Repeat("a", maxFactValueBytes+1)}
	if _, err := mustBegin(t, f, "git_commit").do(bg(), f.cfg, r); !errors.Is(err, errInput) || ran {
		t.Fatalf("oversized: %v ran=%v", err, ran)
	}
	if rec := f.assertDeniedAudit(t, "git_commit", "longer than"); rec.Facts != nil {
		t.Fatalf("oversized facts written to the audit log: %d", len(rec.Facts))
	}
}

// ---------------------------------------------------------------- containerize

func TestContainerize(t *testing.T) {
	root := resolvedTemp(t)
	for _, d := range []string{"h/a/b", "real"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	a, ab := filepath.Join(root, "h", "a"), filepath.Join(root, "h", "a", "b")
	t.Setenv("HOME", filepath.Join(root, "h"))
	sess := session.Session{PathMap: []session.PathPair{
		{Container: "/m", Host: filepath.Join(root, "h", "m", "b")},
		{Container: "/x", Host: a},
		{Container: "/y/", Host: ab + "/"},
		{Container: "/l", Host: filepath.Join(root, "link")},
	}}
	for _, tc := range []struct{ in, want string }{
		{"resolve " + ab + "/c: no such file", "resolve /y/c: no such file"},
		{"open " + a + "/c", "open /x/c"},
		{a, "/x"},
		{`"` + ab + `"`, `"/y"`},
		{"(" + a + "/q)", "(/x/q)"},
		{"lstat " + a + "bc/d: nope", "lstat <host path>: nope"},
		{"read " + root + "/real/f", "read /l/f"},
		{"read " + root + "/link/f", "read /l/f"},
		{"two " + a + "/1 and " + ab + "/2", "two /x/1 and /y/2"},
		{"other /etc/passwd: denied", "other <host path>: denied"},
		{"git: " + root + "/elsewhere/.git", "git: <host path>"},
		{"url https://example.test/me/proj.git kept", "url https://example.test/me/proj.git kept"},
		{"scrubbed <worktree>/sub and <gitdir>/x and refs/heads/main kept", "scrubbed <worktree>/sub and <gitdir>/x and refs/heads/main kept"},
		{"To ~/elsewhere/bare.git", "To <host path>"},
		{"home '~' and ~", "home '<host path>' and <host path>"},
		{"from ~/m/b/f:1", "from /m/f:1"},
		{"a~b and x~/y kept", "a~b and x~/y kept"},
		{"file://" + os.TempDir() + "/zz", "file://<host path>/zz"},
		{"quoted '/" + "srv/x'", "quoted '<host path>'"},
		{"nul \x00/etc", "nul ?<host path>"},
		{"a / b and // c", "a / b and // c"},
	} {
		if got := containerize(sess, tc.in); got != tc.want {
			t.Errorf("containerize(%q)\n got %q\nwant %q", tc.in, got, tc.want)
		}
	}
	if got := containerizeIn(sess, ab+"/w", "error: <worktree>/f and <worktree>"); got != "error: /y/w/f and /y/w" {
		t.Errorf("worktree mapping: %q", got)
	}
	if got := containerizeIn(sess, root+"/unmapped", "error: <worktree>/f"); got != "error: <worktree>/f" {
		t.Errorf("unmapped worktree: %q", got)
	}
	if got := containerize(session.Session{}, "resolve "+ab+"/c: x"); got != "resolve <host path>: x" {
		t.Errorf("empty map: %q", got)
	}
	if got := containerize(session.Session{}, "no paths here"); got != "no paths here" {
		t.Errorf("plain: %q", got)
	}
}

func TestAgentErrorKeepsOnlySentinels(t *testing.T) {
	sess := session.Session{PathMap: []session.PathPair{{Container: "/w", Host: "/h/p"}}}
	inner := fmt.Errorf("resolve /h/p/x: %w", os.ErrNotExist)
	err := toAgent(sess, fmt.Errorf("%w: %w", errInput, fmt.Errorf("wrap: %w: %w", context.Canceled, inner)))
	if err.Error() != "invalid input: wrap: context canceled: resolve /w/x: file does not exist" {
		t.Fatalf("msg = %q", err.Error())
	}
	if !errors.Is(err, errInput) || !errors.Is(err, context.Canceled) {
		t.Fatal("sentinels lost")
	}
	if errors.Is(err, os.ErrNotExist) {
		t.Fatal("unwraps to a non-sentinel error that may embed host paths")
	}
	if toAgent(sess, nil) != nil {
		t.Fatal("nil error wrapped")
	}
}

// ---------------------------------------------------------------- fix round 1: binding and races

func tier2For(f *fixture, tools ...string) {
	var rules []policy.Rule
	for _, tool := range tools {
		rules = append(rules, policy.ToolRule(tool, policy.Tier2))
	}
	f.cfg.Rules = append(rules, f.cfg.Rules...)
}

// The sandbox swaps proj/.git for a symlink to another host repo's .git while
// the action waits for approval: the action must fail closed.
func TestRepoSwappedWhileWaitingIsRefused(t *testing.T) {
	for _, op := range []string{"commit", "push", "fetch"} {
		t.Run(op, func(t *testing.T) {
			f := newFixture(t)
			tier2For(f, "git_commit", "git_fetch")
			f.commitOnBranch(t, "main")
			f.stageFile(t, "staged")
			other := resolvedTemp(t)
			sh(t, other, "init", "-q", "-b", "main")
			mustWrite(t, filepath.Join(other, "secret"), "s", 0o644)
			sh(t, other, "add", "secret")
			sh(t, other, "-c", "user.name=O", "-c", "user.email=o@example.com", "commit", "-q", "-m", "other")
			otherHead := sh(t, other, "rev-parse", "HEAD")
			mustWrite(t, filepath.Join(other, "staged2"), "x", 0o644)
			sh(t, other, "add", "staged2")
			sh(t, f.hostDir, "push", "-q", f.bare, "main")
			if op == "push" {
				// upstream push without a fork of ours: tier 2
				f.facts.set(func(ff *fakeFacts) {
					up := ff.repos[upstreamRepo]
					up.HasOwnFork = false
					ff.repos[upstreamRepo] = up
				})
			}

			done := make(chan error, 1)
			go func() {
				var err error
				switch op {
				case "commit":
					_, err = f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: x"})
				case "push":
					_, err = f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "origin", Branch: "main"})
				case "fetch":
					_, err = f.deps.GitFetch(bg(), f.sess, FetchInput{RepoPath: "/workspace", Remote: "fork"})
				}
				done <- err
			}()
			id := f.approvalID(t)
			if err := os.Rename(filepath.Join(f.hostDir, ".git"), filepath.Join(f.hostDir, ".git.orig")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(other, ".git"), filepath.Join(f.hostDir, ".git")); err != nil {
				t.Fatal(err)
			}
			before := slices.Clone(f.runner.subcommands())
			tampers := f.countTampers()
			if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
				t.Fatal(err)
			}
			err := <-done
			if !errors.Is(err, gitexec.ErrTampered) {
				t.Fatalf("err = %v", err)
			}
			f.assertErrPathFree(t, err)
			if after := f.runner.subcommands(); len(after) != len(before) {
				t.Fatalf("git ran after the swap: %v", after[len(before):])
			}
			if got := sh(t, other, "rev-parse", "HEAD"); got != otherHead {
				t.Fatal("other repo got a commit")
			}
			if execGit(f.upBare, "for-each-ref") != "" {
				t.Fatal("other repo pushed")
			}
			if execGit(other, "for-each-ref", "refs/remotes") != "" {
				t.Fatal("other repo fetched into")
			}
			// push re-resolves its commit in Verify, which already trips over the swap;
			// commit and fetch reach gitexec's own re-check.
			want := "failed"
			if op == "push" {
				want = "state-changed"
			}
			recs := f.toolRecords(t, "git_"+op)
			if len(recs) < 2 || recs[len(recs)-2].Decision != want {
				t.Fatalf("audit = %+v", recs)
			}
			f.assertTamperHandled(t, "git_"+op, tampers)
		})
	}
}

func TestPushBranchMovedAfterApprovalIsRefused(t *testing.T) {
	f := newFixture(t)
	head := f.commitOnBranch(t, "main")
	done := make(chan error, 1)
	go func() {
		_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "main"})
		done <- err
	}()
	id := f.approvalID(t)
	if v := f.mgr.PendingViews(); len(v) != 1 || v[0].Desc.Facts["commit"] != head {
		t.Fatalf("pending = %+v", v)
	}
	f.stageFile(t, "sneaky")
	sh(t, f.hostDir, "commit", "-q", "-m", "sneaky")
	if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	err := <-done
	if !errors.Is(err, gate.ErrStateChanged) {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
	if execGit(f.bare, "for-each-ref") != "" {
		t.Fatal("pushed after the branch moved")
	}
	if slices.Contains(f.runner.subcommands(), "push") {
		t.Fatal("git push ran")
	}
}

// forcePushSetup pushes feat/x at A to the fork, then rewrites it locally to B.
func forcePushSetup(t *testing.T, f *fixture) (a, b string) {
	t.Helper()
	a = f.commitOnBranch(t, "feat/x")
	sh(t, f.hostDir, "push", "-q", f.bare, "feat/x")
	sh(t, f.hostDir, "commit", "-q", "--amend", "-m", "rewritten")
	return a, sh(t, f.hostDir, "rev-parse", "HEAD")
}

// newClone makes a commit in a separate repo that can later be force-pushed over the fork's feat/x.
func newClone(t *testing.T) (dir, head string) {
	t.Helper()
	dir = resolvedTemp(t)
	sh(t, dir, "init", "-q", "-b", "main")
	mustWrite(t, filepath.Join(dir, "c"), "c", 0o644)
	sh(t, dir, "add", "c")
	sh(t, dir, "-c", "user.name=C", "-c", "user.email=c@example.com", "commit", "-q", "-m", "someone else")
	return dir, sh(t, dir, "rev-parse", "HEAD")
}

// moveRemote force-pushes clone's main over the fork's feat/x. It does not use t,
// so it is safe to call from the gate's goroutine.
func moveRemote(f *fixture, clone string) error {
	cmd := exec.Command("git", "-C", clone, "push", "-q", "--force", f.bare, "main:feat/x")
	cmd.Env = gitEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("move remote: %w: %s", err, out)
	}
	return nil
}

func forcePushAsync(f *fixture) chan error {
	done := make(chan error, 1)
	go func() {
		_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x", Force: true})
		done <- err
	}()
	return done
}

func TestForcePushWithLease(t *testing.T) {
	t.Run("approved lands", func(t *testing.T) {
		f := newFixture(t)
		a, b := forcePushSetup(t, f)
		done := forcePushAsync(f)
		id := f.approvalID(t)
		if v := f.mgr.PendingViews(); len(v) != 1 || v[0].Desc.Facts["remote_tip"] != a || v[0].Desc.Facts["commit"] != b {
			t.Fatalf("pending = %+v", v)
		}
		if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if got := execGit(f.bare, "rev-parse", "refs/heads/feat/x"); got != b {
			t.Fatalf("remote = %s, want %s", got, b)
		}
	})
	t.Run("remote moved after approval", func(t *testing.T) {
		f := newFixture(t)
		forcePushSetup(t, f)
		done := forcePushAsync(f)
		id := f.approvalID(t)
		clone, c := newClone(t)
		if err := moveRemote(f, clone); err != nil {
			t.Fatal(err)
		}
		if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, gate.ErrStateChanged) {
			t.Fatalf("err = %v", err)
		}
		if got := execGit(f.bare, "rev-parse", "refs/heads/feat/x"); got != c {
			t.Fatalf("remote overwritten: %s, want %s", got, c)
		}
	})
	t.Run("remote moved between check and push", func(t *testing.T) {
		f := newFixture(t)
		forcePushSetup(t, f)
		clone, c := newClone(t)
		hookErr := make(chan error, 1)
		f.runner.mu.Lock()
		f.runner.before = func(sub string) {
			if sub == "push" {
				hookErr <- moveRemote(f, clone)
			}
		}
		f.runner.mu.Unlock()
		done := forcePushAsync(f)
		id := f.approvalID(t)
		if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
			t.Fatal(err)
		}
		err := <-done
		if !errors.Is(err, gate.ErrExitCode) || !strings.Contains(err.Error(), "stale info") {
			t.Fatalf("err = %v", err)
		}
		f.assertErrPathFree(t, err)
		if err := <-hookErr; err != nil {
			t.Fatal(err)
		}
		if got := execGit(f.bare, "rev-parse", "refs/heads/feat/x"); got != c {
			t.Fatalf("remote overwritten despite the lease: %s, want %s", got, c)
		}
	})
	t.Run("new branch must not exist", func(t *testing.T) {
		f := newFixture(t)
		f.commitOnBranch(t, "feat/x")
		clone, c := newClone(t)
		hookErr := make(chan error, 1)
		f.runner.mu.Lock()
		f.runner.before = func(sub string) {
			if sub == "push" {
				hookErr <- moveRemote(f, clone)
			}
		}
		f.runner.mu.Unlock()
		done := forcePushAsync(f)
		id := f.approvalID(t)
		if v := f.mgr.PendingViews(); len(v) != 1 || v[0].Desc.Facts["remote_tip"] != noRemoteBranch {
			t.Fatalf("pending = %+v", v)
		}
		if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, gate.ErrExitCode) {
			t.Fatalf("err = %v", err)
		}
		if err := <-hookErr; err != nil {
			t.Fatal(err)
		}
		if got := execGit(f.bare, "rev-parse", "refs/heads/feat/x"); got != c {
			t.Fatalf("remote overwritten despite the must-not-exist lease: %s, want %s", got, c)
		}
	})
}

func TestPushOutputHasNoHomePaths(t *testing.T) {
	f := newFixture(t)
	if !strings.HasPrefix(f.bare, f.home+"/") {
		t.Fatalf("fixture bare %s is not under HOME %s", f.bare, f.home)
	}
	f.commitOnBranch(t, "feat/x")
	out, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"})
	if err != nil {
		t.Fatal(err)
	}
	f.assertOutPathFree(t, out)
	if !strings.Contains(out.Stderr, "To <host path>") {
		t.Fatalf("stderr = %q", out.Stderr)
	}
}

func TestShadowReachableFromOtherSessionIsRefused(t *testing.T) {
	f := newFixture(t)
	other := session.Session{ID: "s2", PathMap: []session.PathPair{{Container: "/all", Host: f.root}}}
	f.deps.AllRoots = func() []string {
		var out []string
		for _, s := range []session.Session{f.sess, other} {
			for _, p := range s.PathMap {
				out = append(out, p.Host)
			}
		}
		return out
	}
	f.stageFile(t, "a")
	_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: a"})
	if !errors.Is(err, errShadowReachable) {
		t.Fatalf("err = %v", err)
	}
	if f.runner.n.Load() != 0 {
		t.Fatal("git ran")
	}
	other.PathMap[0].Host = filepath.Join(f.root, "unrelated")
	if _, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: a"}); err != nil {
		t.Fatalf("unrelated other session: %v", err)
	}
}

func TestRejectsAuditBoundedInputs(t *testing.T) {
	f := newFixture(t)
	huge := strings.Repeat("é", 1<<19)
	_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: huge})
	if !errors.Is(err, errInput) {
		t.Fatalf("err = %v", err)
	}
	r := f.assertDeniedAudit(t, "git_push", "branch")
	if r.Facts["repo_path"] != "/workspace" || r.Facts["remote"] != "fork" || r.Facts["force"] != "false" ||
		len(r.Facts["branch"]) > maxAuditInput+32 || !strings.HasPrefix(r.Facts["branch"], "éé") ||
		!strings.HasSuffix(r.Facts["branch"], fmt.Sprintf("...[%d bytes]", len(huge))) {
		t.Fatalf("audit facts = %q", r.Facts)
	}
	_, err = f.deps.PRCreate(bg(), f.sess, PRCreateInput{RepoPath: "/workspace", Remote: "nope", Title: "t", Body: huge, Base: "main", Head: "x"})
	if !errors.Is(err, gate.ErrRejected) {
		t.Fatalf("err = %v", err)
	}
	if r := f.assertDeniedAudit(t, "pr_create", "longer than"); r.Facts["body_bytes"] != strconv.Itoa(len(huge)) || r.Facts["remote"] != "nope" || r.Facts["body"] != "" {
		t.Fatalf("audit facts = %q", r.Facts)
	}

	f.forge.review.Author = strings.Repeat("a", 10000)
	f.forge.review.Approvers = []string{strings.Repeat("a", 10000)}
	if _, err := f.deps.PRMerge(bg(), f.sess, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 7, Method: "merge"}); !errors.Is(err, gate.ErrRejected) {
		t.Fatalf("err = %v", err)
	}
	r = f.assertDeniedAudit(t, "pr_merge", "four-eyes")
	for k, v := range r.Facts {
		if len(v) > maxAuditInput+32 {
			t.Fatalf("unbounded forge value %s (%d bytes) audited", k, len(v))
		}
	}
}

// The gate decides with the same policy snapshot the handler built the request
// from, not with a fresh (possibly reloaded) one.
func TestGateUsesTheHandlersPolicySnapshot(t *testing.T) {
	f := newFixture(t)
	denyAll := &policy.Config{}
	f.deps.Gate.Policy = func() *policy.Config { return denyAll }
	f.stageFile(t, "a")
	if _, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: a"}); err != nil {
		t.Fatalf("snapshot not used: %v", err)
	}
	if r := f.lastRecord(t, "git_commit"); r.Decision != "executed" || r.Tier != "0" {
		t.Fatalf("audit = %+v", r)
	}
}

func TestShadowBasesForSweeping(t *testing.T) {
	root := resolvedTemp(t)
	for _, d := range []string{"work/a", "work/b", "other/c", "nest/inner", "real"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(filepath.Join(root, "real"), link); err != nil {
		t.Fatal(err)
	}
	sessions := []session.Session{
		{ID: "1", PathMap: []session.PathPair{{Container: "/w", Host: filepath.Join(root, "work/a")}}},
		{ID: "2", PathMap: []session.PathPair{
			{Container: "/w", Host: filepath.Join(root, "work/b")},
			{Container: "/c", Host: filepath.Join(root, "other/c")},
			{Container: "/gone", Host: filepath.Join(root, "missing")},
		}},
		// nest/inner's base (nest/.gatekeeper-shadow) lies inside session 4's root: never used, never swept.
		{ID: "3", PathMap: []session.PathPair{{Container: "/w", Host: filepath.Join(root, "nest/inner")}}},
		{ID: "4", PathMap: []session.PathPair{{Container: "/w", Host: filepath.Join(root, "nest")}}},
		// A symlinked root resolves like the tools resolve it.
		{ID: "5", PathMap: []session.PathPair{{Container: "/w", Host: link}}},
	}
	got := ShadowBases(sessions)
	want := []string{
		filepath.Join(root, shadowDirName),
		filepath.Join(root, "other", shadowDirName),
		filepath.Join(root, "work", shadowDirName),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ShadowBases = %q, want %q", got, want)
	}
	// Every returned base is exactly what a tool call in that root would use.
	pm := sessions[0].PathMap
	if b, err := shadowBase(pm, nil, pm[0].Host); err != nil || b != want[2] {
		t.Fatalf("shadowBase = %q, %v", b, err)
	}
	if got := ShadowBases(nil); len(got) != 0 {
		t.Fatalf("ShadowBases(nil) = %q", got)
	}
}
