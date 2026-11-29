package tools

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
)

func (rf *remoteFx) inheritHostHooks() {
	rf.cfg.GitHooks = "host"
	rf.cfg.RemoteHosts = map[string]policy.RemoteHost{"example-host": {GitHooks: "inherit"}}
}

func (rf *remoteFx) hostDiffDir() string { return filepath.Join(rf.deps.DiffDir, "example-host") }

func TestRemoteCommitStoresTheDiffInAPerHostDirectory(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	c1, _ := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	_, t2 := rf.commitSource(t, map[string]string{"a.txt": "two\n"})
	patch, err := rf.repo.Diff(bg(), c1, t2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args(c1, t2)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(rf.hostDiffDir(), patch.SHA256+".patch.gz")); err != nil {
		t.Fatalf("diff is not under <diffs>/<host>: %v", err)
	}
	if _, err := os.Stat(filepath.Join(rf.deps.DiffDir, patch.SHA256+".patch.gz")); !os.IsNotExist(err) {
		t.Fatalf("flat diff layout still written: %v", err)
	}
}

func TestRemoteCommitRefusesToStoreADiffOverTheHostBudgetAndKeepsTheEvidence(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	c1, _ := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	c2, t2 := rf.commitSource(t, map[string]string{"a.txt": "two\n"})
	_, t3 := rf.commitSource(t, map[string]string{"a.txt": "three\n"})
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args(c1, t2)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadDir(rf.hostDiffDir())
	if len(before) != 1 {
		t.Fatalf("store = %v", before)
	}
	fi, err := before[0].Info()
	if err != nil {
		t.Fatal(err)
	}
	rf.deps.DiffStoreBytes = func(string) int64 { return fi.Size() }
	_, err = rf.deps.RemoteCommit(bg(), rf.rsess, rf.args(c2, t3))
	if err == nil || err.Error() != "rejected: host storage quota exceeded" {
		t.Fatalf("err = %v", err)
	}
	after, _ := os.ReadDir(rf.hostDiffDir())
	if len(before) != 1 || len(after) != 1 || before[0].Name() != after[0].Name() {
		t.Fatalf("store changed: %v -> %v", before, after)
	}
	rf.assertDeniedHost(t, "stored")
	if rf.repo.IsSigned(c2, "example-host", remoteRepoID) {
		t.Fatal("a commit was signed without its diff on record")
	}
}

func TestRemoteCommitDiffBudgetIsPerHost(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	c1, _ := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	_, t2 := rf.commitSource(t, map[string]string{"a.txt": "two\n"})
	if err := os.MkdirAll(filepath.Join(rf.deps.DiffDir, "other-host"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rf.deps.DiffDir, "other-host", "filler.patch.gz"), make([]byte, 10<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	rf.deps.DiffStoreBytes = func(string) int64 { return 5 << 10 }
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args(c1, t2)); err != nil {
		t.Fatalf("another host's evidence counted against this host: %v", err)
	}
}

func TestRemoteCommitErrorsToTheHostAreFixedTextsWithTheDetailAudited(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	rf.deps.AllRoots = func() []string { return []string{rf.scratchDir} }
	_, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1))
	if err == nil || err.Error() != "rejected: repository not available" {
		t.Fatalf("err = %v", err)
	}
	rf.assertDeniedHost(t, "reachable")
}

func TestRemoteCommitRunFailureTextIsFixedAndDetailGoesToTheAudit(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	mustWrite(t, filepath.Join(rf.home, ".gitconfig"), "[user]\n\tuseConfigOnly = true\n", 0o644)
	_, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1))
	if err == nil {
		t.Fatal("commit succeeded without an identity")
	}
	if err.Error() != "could not create the commit" {
		t.Fatalf("err = %q", err)
	}
	for _, leak := range []string{rf.root, "fatal", "identity", ".git"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("err %q leaks %q", err, leak)
		}
	}
	last := rf.lastRecord(t, "git_commit")
	if last.Phase != "result" || last.Decision != "failed" || last.Error == "" || last.Error == err.Error() {
		t.Fatalf("audit has no detail: %+v", last)
	}
}

func TestRemoteCommitWithoutIdentityBindingIsRefused(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	mgr, err := scratch.NewManager(filepath.Join(rf.root, "state2"), func(string) (scratch.Config, bool) {
		return scratch.Config{}, true
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	rf.deps.Scratch = mgr
	_, err = rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1))
	if err == nil || err.Error() != "rejected: no identity is configured for this repository" {
		t.Fatalf("err = %v", err)
	}
	rf.assertDeniedHost(t, "no identity")
}

func TestRemoteCommitDeniedByPolicyIsRefusedBeforeTheDiff(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.prependRules(t, "  - name: no\n    tier: deny\n    match:\n      tools:\n        git_commit:\n          facts:\n            session_host: example-host\n")
	c1, _ := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	_, t2 := rf.commitSource(t, map[string]string{"a.txt": "two\n"})
	_, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args(c1, t2))
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(rf.deps.DiffDir); !os.IsNotExist(err) {
		t.Fatalf("a diff was stored for a denied call: %v", err)
	}
}

func TestRemoteCommitOfAnInactiveSessionIsRefusedBeforeTheDiff(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.deps.Gate.Active = func(string) bool { return false }
	c1, _ := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	_, t2 := rf.commitSource(t, map[string]string{"a.txt": "two\n"})
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args(c1, t2)); err == nil {
		t.Fatal("inactive session accepted")
	}
	if _, err := os.Stat(rf.deps.DiffDir); !os.IsNotExist(err) {
		t.Fatalf("a diff was stored for an inactive session: %v", err)
	}
}

func TestRemoteCommitAuditsTheBundleHash(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	sum := strings.Repeat("ab", 32)
	ctx := WithBundleSHA256(context.Background(), sum)
	if _, err := rf.deps.RemoteCommit(ctx, rf.rsess, rf.args("", t1)); err != nil {
		t.Fatal(err)
	}
	recs := rf.toolRecords(t, "git_commit")
	if recs[0].Facts["bundle_sha256"] != sum {
		t.Fatalf("facts = %+v", recs[0].Facts)
	}
}

func TestRemoteRepoLocksAreReleasedWhenIdle(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1)); err != nil {
		t.Fatal(err)
	}
	if n := remoteRepoLockCount(); n != 0 {
		t.Fatalf("%d repository locks kept", n)
	}
}

func TestRemoteCommitDefaultHostHooksAreNone(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.cfg.GitHooks = "host"
	logPath := rf.hostHook(t, "pre-commit")
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(logPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the host hook ran for a remote host without git_hooks: inherit (%v)", err)
	}
}

func TestHookStderrIsBoundedAndSanitised(t *testing.T) {
	got := hookStderr("  bad\x1b[31m thing\x00\n" + strings.Repeat("é", 2000))
	if len(got) > 1100 || strings.ContainsAny(got, "\x1b\x00") || !strings.HasPrefix(got, "bad") {
		t.Fatalf("%q", got)
	}
}
