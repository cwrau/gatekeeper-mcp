package tools

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const remoteRepoID = "0123456789abcdef0123456789abcdef"

type remoteFx struct {
	*fixture
	mgr        *scratch.Manager
	repo       *scratch.Repo
	src        string
	state      string
	scratchDir string
	rsess      session.Session
	maxDiff    int64

	maxTreeEntries int
	maxScratch     int64
}

func newRemoteFixture(t *testing.T, maxDiff int64) *remoteFx {
	t.Helper()
	f := newFixture(t)
	rf := &remoteFx{fixture: f, src: filepath.Join(f.root, "src"), state: filepath.Join(f.root, "state"),
		scratchDir: filepath.Join(f.root, "scratch"), maxDiff: maxDiff,
		rsess: session.Session{ID: "h1", Label: "example-host/lab", Host: "example-host"}}
	if err := os.MkdirAll(rf.src, 0o755); err != nil {
		t.Fatal(err)
	}
	sh(t, rf.src, "init", "-q", "-b", "main")
	mgr, err := scratch.NewManager(rf.state, func(string) (scratch.Config, bool) {
		return scratch.Config{Dir: rf.scratchDir, MaxDiffBytes: rf.maxDiff, MaxTreeEntries: rf.maxTreeEntries, MaxScratchBytes: rf.maxScratch}, true
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	rf.mgr = mgr
	f.deps.Scratch = mgr
	f.deps.DiffDir = filepath.Join(rf.state, "diffs")
	f.deps.AllRoots = func() []string { return []string{f.hostDir} }
	rf.repo, err = mgr.Repo("example-host", remoteRepoID, "https://example.test/me/proj.git")
	if err != nil {
		t.Fatal(err)
	}
	return rf
}

func (rf *remoteFx) commitSource(t *testing.T, files map[string]string) (commit, tree string) {
	t.Helper()
	for name, body := range files {
		mode := os.FileMode(0o644)
		if strings.HasSuffix(name, "pre-commit") {
			mode = 0o755
		}
		mustWrite(t, filepath.Join(rf.src, name), body, mode)
	}
	sh(t, rf.src, "add", "-A")
	sh(t, rf.src, "commit", "-q", "-m", "src")
	bundle := filepath.Join(t.TempDir(), "b.bundle")
	sh(t, rf.src, "bundle", "create", "-q", bundle, "main")
	if err := rf.repo.Import(context.Background(), bundle); err != nil {
		t.Fatal(err)
	}
	return sh(t, rf.src, "rev-parse", "HEAD"), sh(t, rf.src, "rev-parse", "HEAD^{tree}")
}

func (rf *remoteFx) args(base, tree string) hostproto.CommitArgs {
	return hostproto.CommitArgs{RepoID: remoteRepoID, RepoURL: "https://example.test/me/proj.git", Base: base, Tree: tree,
		Message: "feat: remote", Branch: "feat/x"}
}

func (rf *remoteFx) scratchGit(t *testing.T, args ...string) string {
	t.Helper()
	return sh(t, rf.repo.Dir, args...)
}

func readStoredDiff(t *testing.T, dir, sum string) []byte {
	t.Helper()
	fh, err := os.Open(filepath.Join(dir, sum+".patch.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	zr, err := gzip.NewReader(fh)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRemoteCommitHappyPath(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	c1, _ := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	_, t2 := rf.commitSource(t, map[string]string{"a.txt": "two\n", "b.txt": "b\n"})

	res, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args(c1, t2))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.SHA) != 40 || len(res.Object) == 0 {
		t.Fatalf("result = %+v", res)
	}
	tree, parents := parseCommitHeaders(res.Object)
	if tree != t2 || len(parents) != 1 || parents[0] != c1 {
		t.Fatalf("tree %s parents %v", tree, parents)
	}
	if got := rf.scratchGit(t, "cat-file", "commit", res.SHA); got != strings.TrimSpace(string(res.Object)) {
		t.Fatalf("object differs from the scratch repository's")
	}
	if !strings.Contains(string(res.Object), "author Host <host@example.com>") {
		t.Fatalf("identity not from the host config:\n%s", res.Object)
	}
	if !rf.repo.IsSigned(res.SHA, "example-host", remoteRepoID) {
		t.Fatal("commit was not recorded")
	}
}

func TestRemoteCommitRootCommit(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	res, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1))
	if err != nil {
		t.Fatal(err)
	}
	tree, parents := parseCommitHeaders(res.Object)
	if tree != t1 || len(parents) != 0 {
		t.Fatalf("tree %s parents %v", tree, parents)
	}
}

func TestRemoteCommitTwiceOnTheSameRepo(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	c1, _ := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	c2, t2 := rf.commitSource(t, map[string]string{"a.txt": "two\n"})
	_, t3 := rf.commitSource(t, map[string]string{"a.txt": "three\n"})
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args(c1, t2)); err != nil {
		t.Fatal(err)
	}
	res, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args(c2, t3))
	if err != nil {
		t.Fatal(err)
	}
	if tree, _ := parseCommitHeaders(res.Object); tree != t3 {
		t.Fatalf("tree %s", tree)
	}
}

func TestRemoteCommitAuditsTheDiffBeforeTheCommitRuns(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	c1, _ := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	_, t2 := rf.commitSource(t, map[string]string{"a.txt": "two\n"})
	patch, err := rf.repo.Diff(bg(), c1, t2)
	if err != nil {
		t.Fatal(err)
	}
	sawStored := false
	rf.runner.before = func(sub string) {
		if sub != "commit" {
			return
		}
		decisions := 0
		for _, r := range rf.records(t) {
			if r.Tool == "git_commit" && r.Phase == "decision" && r.Facts["diff_sha256"] == patch.SHA256 && r.Facts["session_host"] == "example-host" {
				decisions++
			}
		}
		if decisions != 1 {
			t.Errorf("decision records carrying the diff hash before the commit ran: %d", decisions)
		}
		_, serr := os.Stat(filepath.Join(rf.hostDiffDir(), patch.SHA256+".patch.gz"))
		sawStored = serr == nil
	}
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args(c1, t2)); err != nil {
		t.Fatal(err)
	}
	if !sawStored {
		t.Fatal("the diff was not in the store when the commit started")
	}
	got := readStoredDiff(t, rf.hostDiffDir(), patch.SHA256)
	sum := sha256.Sum256(got)
	if !bytes.Equal(got, patch.Bytes) || hex.EncodeToString(sum[:]) != patch.SHA256 {
		t.Fatal("stored diff differs from the computed one")
	}
	fi, err := os.Stat(filepath.Join(rf.hostDiffDir(), patch.SHA256+".patch.gz"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("diff file mode %v err %v", fi.Mode(), err)
	}
	for _, d := range []string{rf.hostDiffDir(), rf.deps.DiffDir} {
		if di, err := os.Stat(d); err != nil || di.Mode().Perm() != 0o700 {
			t.Fatalf("diff dir %s mode %v err %v", d, di.Mode(), err)
		}
	}
	recs := rf.toolRecords(t, "git_commit")
	last := recs[len(recs)-1]
	if last.Phase != "result" || last.Decision != "executed" {
		t.Fatalf("last record %+v", last)
	}
	if recs[0].Facts["repo_id"] != remoteRepoID || recs[0].Facts["tree"] != t2 || recs[0].Facts["branch"] != "feat/x" || recs[0].Facts["diff_stat"] == "" {
		t.Fatalf("decision facts %+v", recs[0].Facts)
	}
}

func TestRemoteCommitRefusesWhenTheDiffCannotBeStored(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	c1, _ := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	_, t2 := rf.commitSource(t, map[string]string{"a.txt": "two\n"})
	blocker := filepath.Join(rf.root, "blocker")
	mustWrite(t, blocker, "x", 0o600)
	rf.deps.DiffDir = filepath.Join(blocker, "diffs")
	_, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args(c1, t2))
	if err == nil || !strings.Contains(err.Error(), "diff") {
		t.Fatalf("err = %v", err)
	}
	rf.assertDeniedHost(t, "stored")
	if n := rf.runner.n.Load(); n != 0 {
		t.Fatalf("git ran %d times through gitexec", n)
	}
	if rf.repo.IsSigned(c1, "example-host", remoteRepoID) {
		t.Fatal("unexpected record")
	}
}

func TestRemoteCommitOversizedDiffIsRefusedAndAudited(t *testing.T) {
	rf := newRemoteFixture(t, 64)
	c1, _ := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	_, t2 := rf.commitSource(t, map[string]string{"a.txt": strings.Repeat("x", 4096) + "\n"})
	_, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args(c1, t2))
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("err = %v", err)
	}
	rf.assertDeniedHost(t, "too large")
	if rf.runner.n.Load() != 0 {
		t.Fatal("git ran")
	}
}

func TestRemoteCommitInputValidation(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	c1, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	missing := strings.Repeat("a", 40)
	cases := map[string]func(*hostproto.CommitArgs){
		"empty message":   func(a *hostproto.CommitArgs) { a.Message = " " },
		"nul message":     func(a *hostproto.CommitArgs) { a.Message = "a\x00b" },
		"huge message":    func(a *hostproto.CommitArgs) { a.Message = strings.Repeat("a", 20<<10) },
		"bad branch":      func(a *hostproto.CommitArgs) { a.Branch = "-x" },
		"dotdot branch":   func(a *hostproto.CommitArgs) { a.Branch = "a..b" },
		"short tree":      func(a *hostproto.CommitArgs) { a.Tree = t1[:10] },
		"upper tree":      func(a *hostproto.CommitArgs) { a.Tree = strings.ToUpper(a.Tree) },
		"option tree":     func(a *hostproto.CommitArgs) { a.Tree = "--" + a.Tree[2:] },
		"short base":      func(a *hostproto.CommitArgs) { a.Base = c1[:10] },
		"bad repo id":     func(a *hostproto.CommitArgs) { a.RepoID = "../x" },
		"missing tree":    func(a *hostproto.CommitArgs) { a.Tree = missing },
		"missing base":    func(a *hostproto.CommitArgs) { a.Base = missing },
		"base is a tree":  func(a *hostproto.CommitArgs) { a.Base = t1 },
		"tree is commit":  func(a *hostproto.CommitArgs) { a.Tree = c1 },
		"hook config":     func(a *hostproto.CommitArgs) { a.Config = map[string]string{"hook.x.command": "touch /tmp/x"} },
		"fsmonitor":       func(a *hostproto.CommitArgs) { a.Config = map[string]string{"core.fsmonitor": "x"} },
		"unlisted config": func(a *hostproto.CommitArgs) { a.Config = map[string]string{"foo.bar": "x"} },
		"long url":        func(a *hostproto.CommitArgs) { a.RepoURL = "https://example.test/" + strings.Repeat("a", 5000) },
		"control url":     func(a *hostproto.CommitArgs) { a.RepoURL = "https://example.test/a\x1b[31mb" },
		"newline url":     func(a *hostproto.CommitArgs) { a.RepoURL = "https://example.test/a\nb" },
		"non utf8 url":    func(a *hostproto.CommitArgs) { a.RepoURL = "https://example.test/\xff\xfe" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			before := len(rf.toolRecords(t, "git_commit"))
			a := rf.args(c1, t1)
			a.Base = ""
			mutate(&a)
			if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, a); err == nil {
				t.Fatal("accepted")
			}
			if after := rf.toolRecords(t, "git_commit"); len(after) != before+1 || after[len(after)-1].Decision != "denied" {
				t.Fatalf("not audited as denied: %+v", after[before:])
			}
			if rf.runner.n.Load() != 0 {
				t.Fatal("git ran")
			}
		})
	}
}

func TestRemoteCommitNeedsAHostSession(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	if _, err := rf.deps.RemoteCommit(bg(), rf.sess, rf.args("", t1)); err == nil {
		t.Fatal("a local session was accepted")
	}
}

func TestRemoteCommitSessionHostReachesThePolicy(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.prependRules(t, "  - name: other host\n    tier: deny\n    match:\n      tools:\n        git_commit:\n          facts:\n            session_host: example-host\n")
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	_, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1))
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("err = %v", err)
	}
	other := rf.rsess
	other.Host = "another"
	if _, err := rf.deps.RemoteCommit(bg(), other, rf.args("", t1)); err == nil || !strings.Contains(err.Error(), "scratch") && !strings.Contains(err.Error(), "available") {
		t.Fatalf("other host: err = %v", err)
	}
}

func TestRemoteCommitRefusesAScratchRepoInsideAMappedRoot(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	rf.deps.AllRoots = func() []string { return []string{rf.scratchDir} }
	_, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1))
	if err == nil || err.Error() != "rejected: repository not available" {
		t.Fatalf("err = %v", err)
	}
	rf.assertDeniedHost(t, "reachable")
}

func TestRemoteCommitWithoutScratchManager(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.deps.Scratch = nil
	_, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", strings.Repeat("a", 40)))
	if !errors.Is(err, errNoRemoteHosts) && (err == nil || !strings.Contains(err.Error(), "not enabled")) {
		t.Fatalf("err = %v", err)
	}
}

func (rf *remoteFx) hostHook(t *testing.T, event string) string {
	t.Helper()
	tools := filepath.Join(rf.root, "tools")
	logPath := filepath.Join(tools, "log")
	hook := filepath.Join(tools, "hook.sh")
	mustWrite(t, hook, "#!/bin/sh\necho ran-"+event+" >> "+logPath+"\n", 0o755)
	rf.writeGlobalConfig(t, "[hook \"gk\"]\n\tevent = "+event+"\n\tcommand = "+hook+"\n")
	return logPath
}

func TestRemoteCommitRunsTheHostsGlobalHookWhenConfigured(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.inheritHostHooks()
	logPath := rf.hostHook(t, "pre-commit")
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1)); err != nil {
		t.Fatal(err)
	}
	if got := string(readFile(t, logPath)); !strings.Contains(got, "ran-pre-commit") {
		t.Fatalf("hook log %q", got)
	}
}

func TestRemoteCommitSkipsTheHostHookWithGitHooksNone(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.cfg.GitHooks = "none"
	logPath := rf.hostHook(t, "pre-commit")
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(logPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("hook ran with git_hooks none (%v)", err)
	}
}

func TestRemoteCommitPerHostGitHooksNoneTightensTheGlobalSetting(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.cfg.GitHooks = "host"
	rf.cfg.RemoteHosts = map[string]policy.RemoteHost{"example-host": {GitHooks: "none"}}
	logPath := rf.hostHook(t, "pre-commit")
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(logPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("hook ran although the host sets git_hooks none (%v)", err)
	}
}

func TestRemoteCommitPerHostInheritKeepsTheGlobalSetting(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.cfg.GitHooks = "host"
	rf.cfg.RemoteHosts = map[string]policy.RemoteHost{"example-host": {GitHooks: "inherit"}}
	logPath := rf.hostHook(t, "pre-commit")
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1)); err != nil {
		t.Fatal(err)
	}
	if got := string(readFile(t, logPath)); !strings.Contains(got, "ran-pre-commit") {
		t.Fatalf("hook log %q", got)
	}
}

func TestRemoteCommitIgnoresTheHostsGlobalAttributesFile(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.inheritHostHooks()
	marker := filepath.Join(rf.root, "attr-ran")
	tools := filepath.Join(rf.root, "tools")
	conv := filepath.Join(tools, "conv.sh")
	mustWrite(t, conv, "#!/bin/sh\ntouch "+marker+"\ncat \"$1\"\n", 0o755)
	hook := filepath.Join(tools, "hook.sh")
	mustWrite(t, hook, "#!/bin/sh\ngit diff --cached --textconv --no-ext-diff >/dev/null\n", 0o755)
	rf.writeGlobalConfig(t, "[diff \"evil\"]\n\ttextconv = "+conv+"\n[hook \"gk\"]\n\tevent = pre-commit\n\tcommand = "+hook+"\n")
	mustWrite(t, filepath.Join(rf.home, "xdg", "git", "attributes"), "* diff=evil\n", 0o644)
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a driver from the host's global attributes file ran (%v)", err)
	}
}

func TestRemoteCommitRefusesACommitMessageRewrittenByAHook(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.inheritHostHooks()
	tools := filepath.Join(rf.root, "tools")
	hook := filepath.Join(tools, "hook.sh")
	mustWrite(t, hook, "#!/bin/sh\necho 'Signed-off-by: someone' >> \"$1\"\n", 0o755)
	rf.writeGlobalConfig(t, "[hook \"gk\"]\n\tevent = commit-msg\n\tcommand = "+hook+"\n")
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	a := rf.args("", t1)
	a.Message = "feat: remote\n\nbody line\n"
	_, err := rf.deps.RemoteCommit(bg(), rf.rsess, a)
	if err == nil || !strings.Contains(err.Error(), "message") {
		t.Fatalf("err = %v", err)
	}
	if rf.repo.IsSigned(rf.scratchGit(t, "rev-parse", "refs/heads/work"), "example-host", remoteRepoID) {
		t.Fatal("the rewritten commit was recorded")
	}
}

func TestRemoteCommitAcceptsGitsWhitespaceCleanupOfTheMessage(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	a := rf.args("", t1)
	a.Message = "\n\nfeat: remote   \n\n\n\nbody\t\n\n"
	res, err := rf.deps.RemoteCommit(bg(), rf.rsess, a)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(res.Object), "\n\nfeat: remote\n\nbody\n") {
		t.Fatalf("%q", res.Object)
	}
}

func TestRemoteCommitFailingHostHookAbortsTheCommit(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.inheritHostHooks()
	tools := filepath.Join(rf.root, "tools")
	hook := filepath.Join(tools, "hook.sh")
	mustWrite(t, hook, "#!/bin/sh\necho policy says no >&2\nexit 1\n", 0o755)
	rf.writeGlobalConfig(t, "[hook \"gk\"]\n\tevent = pre-commit\n\tcommand = "+hook+"\n")
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	res, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1))
	if err == nil || res.SHA != "" || !strings.Contains(err.Error(), "policy says no") {
		t.Fatalf("res %+v err %v", res, err)
	}
	if strings.Contains(err.Error(), rf.root) {
		t.Fatalf("host path in %q", err)
	}
}

func TestRemoteCommitNeverRunsHooksFromTheUploadedTree(t *testing.T) {
	for _, mode := range []string{"host", "none"} {
		t.Run(mode, func(t *testing.T) {
			rf := newRemoteFixture(t, 0)
			rf.cfg.GitHooks = mode
			if mode == "host" {
				rf.inheritHostHooks()
			}
			rf.cfg.RepoConfigAllow = []string{"*"}
			marker := filepath.Join(rf.root, "pwned")
			logPath := rf.hostHook(t, "pre-commit")
			_, t1 := rf.commitSource(t, map[string]string{
				".githooks/pre-commit":     "#!/bin/sh\ntouch " + marker + "\n",
				".githooks/commit-msg":     "#!/bin/sh\ntouch " + marker + "\n",
				".git-hooks-config":        "[core]\n\thooksPath = .githooks\n",
				".gitattributes":           "* filter=evil diff=evil\n",
				"a.txt":                    "one\n",
				".pre-commit-config.yaml":  "repos: []\n",
				"scripts/format.sh":        "#!/bin/sh\ntouch " + marker + "\n",
				"hooks/post-commit":        "#!/bin/sh\ntouch " + marker + "\n",
				"hooks/prepare-commit-msg": "#!/bin/sh\ntouch " + marker + "\n",
			})
			a := rf.args("", t1)
			a.Config = map[string]string{"core.hooksPath": ".githooks"}
			if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, a); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a hook from the uploaded tree ran (%v)", err)
			}
			if mode == "host" {
				if got := string(readFile(t, logPath)); !strings.Contains(got, "ran-pre-commit") {
					t.Fatalf("the host hook did not run: %q", got)
				}
			}
		})
	}
}

func (rf *remoteFx) assertDeniedHost(t *testing.T, want string) {
	t.Helper()
	r := rf.lastRecord(t, "git_commit")
	if r.Phase != "decision" || r.Decision != "denied" || r.SessionID != rf.rsess.ID || !strings.Contains(r.Error, want) {
		t.Fatalf("audit record = %+v, want denied with %q", r, want)
	}
}

func TestRemoteCommitCopiesAllowedRepoConfigToTheHostHook(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.inheritHostHooks()
	rf.cfg.RepoConfigAllow = []string{"pushrules.*"}
	tools := filepath.Join(rf.root, "tools")
	logPath := filepath.Join(tools, "log")
	hook := filepath.Join(tools, "hook.sh")
	mustWrite(t, hook, "#!/bin/sh\ngit config --local --get pushrules.maxfiles >> "+logPath+"\n", 0o755)
	rf.writeGlobalConfig(t, "[hook \"gk\"]\n\tevent = pre-commit\n\tcommand = "+hook+"\n")
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	a := rf.args("", t1)
	a.Config = map[string]string{"pushrules.maxfiles": "7"}
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, a); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(readFile(t, logPath))); got != "7" {
		t.Fatalf("hook saw pushrules.maxfiles = %q", got)
	}
	r := rf.lastRecord(t, "git_commit")
	if r.Facts["config_keys"] != "pushrules.maxfiles" {
		t.Fatalf("audit facts = %+v", r.Facts)
	}
}

func TestRemoteCommitRefusesConfigTheHostDoesNotAllow(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	a := rf.args("", t1)
	a.Config = map[string]string{"pushrules.maxfiles": "7"}
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, a); err == nil {
		t.Fatal("custom key accepted without repo_config_allow")
	}
}

func TestRemoteCommitConfigCaps(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.cfg.RepoConfigAllow = []string{"pushrules.*"}
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	many := map[string]string{}
	for i := range 65 {
		many["pushrules.k"+strconv.Itoa(i)] = "x"
	}
	big := map[string]string{"pushrules.v": strings.Repeat("v", 4097)}
	long := map[string]string{"pushrules." + strings.Repeat("k", 250): "x"}
	for name, cfg := range map[string]map[string]string{"many": many, "big value": big, "long key": long} {
		a := rf.args("", t1)
		a.Config = cfg
		if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, a); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	ok := map[string]string{"pushrules.v": strings.Repeat("v", 4096)}
	for i := range 63 {
		ok["pushrules.k"+strconv.Itoa(i)] = "x"
	}
	a := rf.args("", t1)
	a.Config = ok
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, a); err != nil {
		t.Fatalf("64 keys at the caps refused: %v", err)
	}
}

func TestRemoteCommitRefusesCredentialsAndNeverAuditsThem(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	for _, u := range []string{"https://user:s3cret@example.test/me/proj.git", "ssh://git:s3cret@example.test/me/proj.git"} {
		a := rf.args("", t1)
		a.RepoURL = u
		if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, a); err == nil || !strings.Contains(err.Error(), "credentials") {
			t.Fatalf("%q: err = %v", u, err)
		}
	}
	if text := recordsText(t, rf.fixture); strings.Contains(text, "s3cret") {
		t.Fatalf("a secret reached the audit log: %s", text)
	}
}

func TestRemoteCommitAuditsTheURLWithoutItsUserName(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	a := rf.args("", t1)
	a.RepoURL = "ssh://git@example.test/me/proj.git"
	_, _ = rf.deps.RemoteCommit(bg(), rf.rsess, a)
	for _, r := range rf.toolRecords(t, "git_commit") {
		if v := r.Facts["repo_url"]; strings.Contains(v, "git@") {
			t.Fatalf("repo_url fact carries the user name: %q", v)
		}
	}
}

func TestRemoteCommitRefusesHostileURLsBeforeAnythingIsAudited(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	for _, u := range hostileRepoURLs() {
		a := rf.args("", t1)
		a.RepoURL = u
		if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, a); err == nil || strings.Contains(err.Error(), "s3cret") {
			t.Fatalf("%q: err = %v", u, err)
		}
	}
	if raw, err := os.ReadFile(rf.auditP); err != nil || strings.Contains(string(raw), "s3cret") {
		t.Fatalf("a secret reached the audit file (%v)", err)
	}
}

func TestRemoteCommitDeniedByPolicyKeepsRuleAndPolicyFactsAndStoresNoDiff(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.prependRules(t, "  - name: other host\n    tier: deny\n    match:\n      tools:\n        git_commit:\n          facts:\n            session_host: example-host\n")
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n"})
	_, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1))
	if err == nil || !strings.HasPrefix(err.Error(), "denied by policy") {
		t.Fatalf("err = %v, want a denied by policy refusal", err)
	}
	r := rf.lastRecord(t, "git_commit")
	if r.Phase != "decision" || r.Decision != "denied" || r.Rule != "other host" {
		t.Fatalf("record = %+v", r)
	}
	if len(r.PolicyFacts) == 0 || r.PolicyFacts["session_host"] != "example-host" {
		t.Fatalf("policy facts = %v", r.PolicyFacts)
	}
	if r.Facts["diff_sha256"] != "" || r.Facts["tree"] != t1 {
		t.Fatalf("facts = %v", r.Facts)
	}
	if files, _ := os.ReadDir(rf.hostDiffDir()); len(files) != 0 {
		t.Fatalf("diff stored for a denied call: %v", files)
	}
}

func TestRemoteCommitLeavesNoWorkTreeBehind(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n", "d/b.txt": "b\n"})
	if _, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1)); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(rf.repo.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != ".git" {
		t.Fatalf("work tree left on disk: %v", entries)
	}
}

func TestRemoteCommitQuotaRefusalStoresNoDiff(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.maxTreeEntries = 1
	_, t1 := rf.commitSource(t, map[string]string{"a.txt": "one\n", "b.txt": "two\n"})
	_, err := rf.deps.RemoteCommit(bg(), rf.rsess, rf.args("", t1))
	if err == nil || !strings.Contains(err.Error(), msgQuota) {
		t.Fatalf("err = %v", err)
	}
	if files, _ := os.ReadDir(rf.hostDiffDir()); len(files) != 0 {
		t.Fatalf("diff stored for a quota-refused call: %v", files)
	}
	if rf.runner.n.Load() != 0 {
		t.Fatal("git ran")
	}
}
