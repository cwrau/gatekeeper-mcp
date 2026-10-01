package tools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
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
	if r.Decision != "executed" || r.Tier != "1" || r.Facts["url"] != "example.test/me/proj" || r.Facts["protected"] != "false" {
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
	if r := f.lastRecord(t, "git_push"); r.Tier != "2" || r.Facts["protected"] != "true" || r.Decision != "executed" {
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
	if v := f.mgr.PendingViews(); len(v) != 1 || v[0].Desc.Facts["force"] != "true" || v[0].Desc.Facts["branch"] != "feat/x" {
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

func TestPushUpstreamTiersFollowForkExists(t *testing.T) {
	f := newFixture(t)
	f.commitOnBranch(t, "feat/x")
	_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "origin", Branch: "feat/x"})
	if !errors.Is(err, gate.ErrDenied) {
		t.Fatalf("upstream push with a fork: err = %v", err)
	}
	f.assertErrPathFree(t, err)
	if r := f.assertDeniedAudit(t, "git_push", "matched rule"); r.Tier != "deny" || r.Facts["role"] != "upstream" {
		t.Fatalf("audit = %+v", r)
	}
	if len(f.notif.byKind("approval")) != 0 || f.runner.n.Load() != 0 {
		t.Fatal("denied push notified or ran git")
	}

	sh(t, f.hostDir, "remote", "remove", "fork")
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
	f.commitOnBranch(t, "main")
	out, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "nope"})
	if !errors.Is(err, gate.ErrExitCode) || out.ExitCode == 0 {
		t.Fatalf("%v %+v", err, out)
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
	sh(t, f.hostDir, "config", "--unset", "user.email")
	sh(t, f.hostDir, "config", "--unset", "user.name")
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
	got, err := shadowBase([]session.PathPair{{Container: "/w", Host: proj}, {Container: "/b", Host: filepath.Join(root, "b")}}, proj)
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
		if got, err := shadowBase(pm, proj); !errors.Is(err, errShadowReachable) || got != "" {
			t.Errorf("%s: got %q %v", name, got, err)
		}
	}
	if _, err := shadowBase([]session.PathPair{{Container: "/w", Host: proj}}, filepath.Join(root, "b")); !errors.Is(err, pathmap.ErrOutside) {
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
		{"core.hooksPath", "/tmp"},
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
			if !errors.Is(err, gate.ErrRejected) || !(strings.Contains(err.Error(), "allowlist") || strings.Contains(err.Error(), "unsupported URL")) {
				t.Fatalf("err = %v", err)
			}
			f.assertErrPathFree(t, err)
			if f.runner.n.Load() != 0 {
				t.Fatal("git ran")
			}
			f.assertDeniedAudit(t, "git_push", "remote")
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
	if r := f.assertDeniedAudit(t, "git_commit", "outside"); r.Facts != nil {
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

func TestPolicyDenialsAreAudited(t *testing.T) {
	f := newFixture(t)
	f.sess.Profile = "nope"
	f.stageFile(t, "a")
	_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: a"})
	if !errors.Is(err, gate.ErrDenied) || !strings.Contains(err.Error(), "unknown profile") {
		t.Fatalf("err = %v", err)
	}
	f.assertErrPathFree(t, err)
	if r := f.assertDeniedAudit(t, "git_commit", "unknown profile"); r.Facts["repo"] != f.hostDir {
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
	off := false
	for i := range f.cfg.Remotes {
		f.cfg.Remotes[i].FourEyes = &off
	}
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

// do refuses oversized descriptions before the gate sees them.
func TestDoRejectsOversizedFacts(t *testing.T) {
	f := newFixture(t)
	ran := false
	_, err := f.deps.do(bg(), gate.Request{
		Session: f.sess, Tool: "git_commit", Action: policy.Action{Tool: "git_commit"},
		Run: func(context.Context) (gate.Output, error) { ran = true; return gate.Output{}, nil },
	})
	if err != nil || !ran {
		t.Fatalf("empty desc: %v ran=%v", err, ran)
	}
	ran = false
	r := gate.Request{
		Session: f.sess, Tool: "git_commit", Action: policy.Action{Tool: "git_commit"},
		Run: func(context.Context) (gate.Output, error) { ran = true; return gate.Output{}, nil },
	}
	r.Desc.Facts = map[string]string{"k": strings.Repeat("a", maxFactValueBytes+1)}
	if _, err := f.deps.do(bg(), r); !errors.Is(err, errInput) || ran {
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
	sess := session.Session{PathMap: []session.PathPair{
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
		{"scrubbed <worktree>/sub and ~/x and refs/heads/main kept", "scrubbed <worktree>/sub and ~/x and refs/heads/main kept"},
		{"file://" + os.TempDir() + "/zz", "file://<host path>/zz"},
		{"quoted '/" + "srv/x'", "quoted '<host path>'"},
		{"nul \x00/etc", "nul ?<host path>"},
		{"a / b and // c", "a / b and // c"},
	} {
		if got := containerize(sess, tc.in); got != tc.want {
			t.Errorf("containerize(%q)\n got %q\nwant %q", tc.in, got, tc.want)
		}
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
