package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
)

func (p *pushFx) fargs(have ...string) hostproto.FetchArgs {
	return hostproto.FetchArgs{RepoID: remoteRepoID, RepoURL: pushURL, RepoPath: "/home/sandbox/proj", Remote: "fork", Have: have}
}

func (p *pushFx) fetchCtx(t *testing.T, limit int64) (context.Context, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dl")
	return WithDownloadTarget(bg(), DownloadTarget{Path: path, MaxBytes: limit}), path
}

func (p *pushFx) seedRemote(t *testing.T, n int) string {
	t.Helper()
	var tip string
	for i := range n {
		tip = p.commit(t, "feat: seed", map[string]string{"s.txt": strings.Repeat("x", i+1)})
	}
	sh(t, p.src, "push", "-q", p.bare, "main")
	return tip
}

func TestRemoteFetchProducesABundleOfTheRemoteBranches(t *testing.T) {
	p := newPushFx(t, 0)
	tip := p.seedRemote(t, 2)
	ctx, path := p.fetchCtx(t, 1<<20)
	res, err := p.deps.RemoteFetch(ctx, p.rsess, p.fargs())
	if err != nil {
		t.Fatal(err)
	}
	b, rerr := os.ReadFile(path)
	if rerr != nil || res.Empty || res.Path != path || res.Size != int64(len(b)) {
		t.Fatalf("%+v %v", res, rerr)
	}
	sum := sha256.Sum256(b)
	if res.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("sha256 differs")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	fresh := t.TempDir()
	sh(t, fresh, "init", "-q", "--bare")
	sh(t, fresh, "fetch", "-q", path, "+refs/heads/*:refs/remotes/fork/*")
	if got := sh(t, fresh, "rev-parse", "refs/remotes/fork/main"); got != tip {
		t.Fatalf("fetched %q want %q", got, tip)
	}
	if got := sh(t, p.repo.Dir, "rev-parse", "refs/remotes/fork/main"); got != tip {
		t.Fatalf("scratch tracking ref %q", got)
	}
}

func TestRemoteFetchWithEverythingKnownIsEmpty(t *testing.T) {
	p := newPushFx(t, 0)
	tip := p.seedRemote(t, 2)
	ctx, path := p.fetchCtx(t, 1<<20)
	res, err := p.deps.RemoteFetch(ctx, p.rsess, p.fargs(tip))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Empty || res.Stdout != "Already up to date." {
		t.Fatalf("%+v", res)
	}
	if _, serr := os.Stat(path); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("a file was left: %v", serr)
	}
}

func TestRemoteFetchHaveNegotiationShrinksTheBundle(t *testing.T) {
	p := newPushFx(t, 0)
	first := p.seedRemote(t, 3)
	ctx1, path1 := p.fetchCtx(t, 1<<20)
	if _, err := p.deps.RemoteFetch(ctx1, p.rsess, p.fargs()); err != nil {
		t.Fatal(err)
	}
	p.commit(t, "feat: more", map[string]string{"m.txt": "m\n"})
	sh(t, p.src, "push", "-q", p.bare, "main")
	ctx2, path2 := p.fetchCtx(t, 1<<20)
	if _, err := p.deps.RemoteFetch(ctx2, p.rsess, p.fargs(first)); err != nil {
		t.Fatal(err)
	}
	f1, _ := os.Stat(path1)
	f2, _ := os.Stat(path2)
	if f2.Size() >= f1.Size() {
		t.Fatalf("second bundle %d not smaller than first %d", f2.Size(), f1.Size())
	}
}

func TestRemoteFetchOverTheSizeCapFailsAndLeavesNothing(t *testing.T) {
	p := newPushFx(t, 0)
	p.seedRemote(t, 3)
	ctx, path := p.fetchCtx(t, 64)
	if _, err := p.deps.RemoteFetch(ctx, p.rsess, p.fargs()); err == nil {
		t.Fatal("oversized bundle accepted")
	}
	if _, serr := os.Stat(path); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("file left: %v", serr)
	}
}

func TestRemoteFetchNeedsADownloadTarget(t *testing.T) {
	p := newPushFx(t, 0)
	p.seedRemote(t, 1)
	if _, err := p.deps.RemoteFetch(bg(), p.rsess, p.fargs()); err == nil {
		t.Fatal("fetch without a download target ran")
	}
}

func TestRemoteFetchDeniedByPolicyDoesNoWork(t *testing.T) {
	p := newPushFx(t, 0)
	p.seedRemote(t, 1)
	a := p.fargs()
	a.RepoURL = "https://example.test/stranger/proj.git"
	ctx, _ := p.fetchCtx(t, 1<<20)
	before := len(p.subs())
	if _, err := p.deps.RemoteFetch(ctx, p.rsess, a); !errors.Is(err, gate.ErrDenied) {
		t.Fatalf("err = %v", err)
	}
	if len(p.subs()) != before {
		t.Fatalf("git ran: %v", p.subs()[before:])
	}
}

func TestRemoteFetchValidation(t *testing.T) {
	p := newPushFx(t, 0)
	p.seedRemote(t, 1)
	long := make([]string, 300)
	for i := range long {
		long[i] = strings.Repeat("a", 40)
	}
	cases := map[string]func(*hostproto.FetchArgs){
		"remote":      func(a *hostproto.FetchArgs) { a.Remote = "-x" },
		"credentials": func(a *hostproto.FetchArgs) { a.RepoURL = "https://u:secret@example.test/me/proj.git" },
		"repo id":     func(a *hostproto.FetchArgs) { a.RepoID = "x" },
		"bad have":    func(a *hostproto.FetchArgs) { a.Have = []string{"nothex"} },
		"many haves":  func(a *hostproto.FetchArgs) { a.Have = long },
	}
	for name, mod := range cases {
		a := p.fargs()
		mod(&a)
		ctx, _ := p.fetchCtx(t, 1<<20)
		if _, err := p.deps.RemoteFetch(ctx, p.rsess, a); err == nil {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: credentials echoed", name)
		}
	}
	ctx, _ := p.fetchCtx(t, 1<<20)
	if _, err := p.deps.RemoteFetch(ctx, p.sess, p.fargs()); err == nil {
		t.Error("local session accepted")
	}
}

func TestRemoteFetchWithoutAnIdentityBindingIsRefused(t *testing.T) {
	p := newPushFx(t, 0)
	p.seedRemote(t, 1)
	mgr, err := scratch.NewManager(filepath.Join(p.root, "state2"), func(string) (scratch.Config, bool) {
		return scratch.Config{MaxDiffBytes: 1 << 20}, true
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	p.deps.Scratch = mgr
	ctx, _ := p.fetchCtx(t, 1<<20)
	_, ferr := p.deps.RemoteFetch(ctx, p.rsess, p.fargs())
	if ferr == nil || ferr.Error() != "rejected: "+scratch.ErrNoIdentity.Error() {
		t.Fatalf("err = %v", ferr)
	}
	if slices.Contains(p.subs(), "fetch") {
		t.Fatal("network work without an identity binding")
	}
}

func TestRemoteFetchAuditsTheSessionHost(t *testing.T) {
	p := newPushFx(t, 0)
	p.seedRemote(t, 1)
	ctx, _ := p.fetchCtx(t, 1<<20)
	if _, err := p.deps.RemoteFetch(ctx, p.rsess, p.fargs()); err != nil {
		t.Fatal(err)
	}
	recs := p.toolRecords(t, "git_fetch")
	if recs[0].Facts["session_host"] != "example-host" || recs[0].Facts["repo_id"] != remoteRepoID {
		t.Fatalf("%+v", recs[0].Facts)
	}
}

func TestRemoteFetchReportsTheRemoteBranchesAndPrunesDeletedOnes(t *testing.T) {
	p := newPushFx(t, 0)
	p.seedRemote(t, 2)
	sh(t, p.src, "push", "-q", p.bare, "main:refs/heads/feat/gone")
	ctx, _ := p.fetchCtx(t, 1<<20)
	res, err := p.deps.RemoteFetch(ctx, p.rsess, p.fargs())
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(res.Branches, ","); got != "feat/gone,main" {
		t.Fatalf("branches = %q", got)
	}
	sh(t, p.bare, "update-ref", "-d", "refs/heads/feat/gone")
	tip := p.commit(t, "feat: more", map[string]string{"m.txt": "m\n"})
	sh(t, p.src, "push", "-q", p.bare, "main")
	ctx2, _ := p.fetchCtx(t, 1<<20)
	res, err = p.deps.RemoteFetch(ctx2, p.rsess, p.fargs())
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(res.Branches, ","); got != "main" {
		t.Fatalf("branches after delete = %q", got)
	}
	if out, rerr := exec.Command("git", "-C", p.repo.Dir, "rev-parse", "--verify", "-q", "refs/remotes/fork/feat/gone").Output(); rerr == nil {
		t.Fatalf("stale scratch ref survived: %s", out)
	}
	if got := sh(t, p.repo.Dir, "rev-parse", "refs/remotes/fork/main"); got != tip {
		t.Fatalf("main = %s", got)
	}
}

func TestRemoteFetchNothingNewStillReportsBranches(t *testing.T) {
	p := newPushFx(t, 0)
	tip := p.seedRemote(t, 2)
	ctx, _ := p.fetchCtx(t, 1<<20)
	res, err := p.deps.RemoteFetch(ctx, p.rsess, p.fargs(tip))
	if err != nil || !res.Empty || strings.Join(res.Branches, ",") != "main" {
		t.Fatalf("%+v %v", res, err)
	}
}
