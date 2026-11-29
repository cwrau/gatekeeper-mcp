package scratch

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	urlA = "https://example.invalid/example-org/a.git"
	urlB = "https://example.invalid/example-org/b.git"
)

func trackingRefs(t *testing.T, c *chainEnv, remote string) string {
	t.Helper()
	return g(t, c.repo.Dir, nil, "--git-dir="+c.repo.Dir+"/.git", "for-each-ref", "--format=%(refname)", "refs/remotes/"+remote+"/")
}

func TestBindRemoteClearsTheNamespaceWhenTheURLChanges(t *testing.T) {
	c := newChainEnv(t, 2)
	if err := c.repo.BindRemote(ctx(), "fork", urlA); err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"fork", "other"} {
		if err := c.repo.SetTracking(ctx(), r, "main", c.tips[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.repo.BindRemote(ctx(), "fork", urlA); err != nil {
		t.Fatal(err)
	}
	if got := trackingRefs(t, c, "fork"); got != "refs/remotes/fork/main" {
		t.Fatalf("same url cleared the refs: %q", got)
	}
	if err := c.repo.BindRemote(ctx(), "fork", urlB); err != nil {
		t.Fatal(err)
	}
	if got := trackingRefs(t, c, "fork"); got != "" {
		t.Fatalf("refs of the previous url survived: %q", got)
	}
	if got := trackingRefs(t, c, "other"); got != "refs/remotes/other/main" {
		t.Fatalf("another remote name was touched: %q", got)
	}
	if err := c.repo.SetTracking(ctx(), "fork", "main", c.tips[0]); err != nil {
		t.Fatal(err)
	}
	if err := c.repo.BindRemote(ctx(), "fork", urlA); err != nil {
		t.Fatal(err)
	}
	if got := trackingRefs(t, c, "fork"); got != "" {
		t.Fatalf("switching back did not clear: %q", got)
	}
}

func TestBindRemoteClearsRefsThatHaveNoRecordedURL(t *testing.T) {
	c := newChainEnv(t, 1)
	if err := c.repo.SetTracking(ctx(), "fork", "main", c.tips[0]); err != nil {
		t.Fatal(err)
	}
	if err := c.repo.BindRemote(ctx(), "fork", urlA); err != nil {
		t.Fatal(err)
	}
	if got := trackingRefs(t, c, "fork"); got != "" {
		t.Fatalf("unbound refs survived: %q", got)
	}
}

func TestBindRemoteRefusesBadInput(t *testing.T) {
	c := newChainEnv(t, 1)
	for _, name := range []string{"", "-x", "a/b"} {
		if err := c.repo.BindRemote(ctx(), name, urlA); err == nil {
			t.Fatalf("name %q accepted", name)
		}
	}
	if err := c.repo.BindRemote(ctx(), "fork", ""); err == nil {
		t.Fatal("empty url accepted")
	}
}

func TestDropTrackingRemovesOnlyTheNamedBranches(t *testing.T) {
	c := newChainEnv(t, 1)
	for _, b := range []string{"main", "feat/x", "keep"} {
		if err := c.repo.SetTracking(ctx(), "fork", b, c.tips[0]); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.repo.DropTracking(ctx(), "fork", []string{"main", "feat/x", "missing"}); err != nil {
		t.Fatal(err)
	}
	if got := trackingRefs(t, c, "fork"); got != "refs/remotes/fork/keep" {
		t.Fatalf("refs %q", got)
	}
	if err := c.repo.DropTracking(ctx(), "fork", []string{"-x"}); err == nil {
		t.Fatal("bad branch accepted")
	}
}

func TestBeginFetchReturnsTheLimits(t *testing.T) {
	c := newChainEnv(t, 1)
	lim, err := c.repo.BeginFetch(ctx(), "fork", urlA)
	if err != nil {
		t.Fatal(err)
	}
	if lim.Limiter == "" || lim.FileBytes != defaultMaxScratchBytes/4 || lim.MemBytes != defaultImportMemLimit {
		t.Fatalf("%+v", lim)
	}
}

func TestRemoveFetchTempsRemovesOnlyTheTempFilesTheFetchLeft(t *testing.T) {
	c := newChainEnv(t, 1)
	objects := filepath.Join(c.repo.Dir, ".git", "objects")
	write := func(rel string) {
		p := filepath.Join(objects, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := []string{"pack/tmp_pack_old", "pack/tmp_idx_old", "ab/tmp_obj_old"}
	for _, rel := range old {
		write(rel)
	}
	lim, err := c.repo.BeginFetch(ctx(), "fork", urlA)
	if err != nil {
		t.Fatal(err)
	}
	fresh := []string{"pack/tmp_pack_new", "pack/tmp_idx_new", "pack/tmp_rev_new", "ab/tmp_obj_new", "cd/tmp_obj_new", "tmp_obj_top"}
	kept := []string{"pack/pack-new.pack", "ab/0123456789", "pack/tmp_other_new", "info/tmp_pack_elsewhere"}
	for _, rel := range append(append([]string{}, fresh...), kept...) {
		write(rel)
	}
	if err := c.repo.RemoveFetchTemps(lim); err != nil {
		t.Fatal(err)
	}
	for _, rel := range fresh {
		if _, err := os.Lstat(filepath.Join(objects, rel)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s left: %v", rel, err)
		}
	}
	for _, rel := range append(old, kept...) {
		if _, err := os.Lstat(filepath.Join(objects, rel)); err != nil {
			t.Fatalf("%s removed: %v", rel, err)
		}
	}
}

func TestDropRemoteTrackingRemovesTheWholeNamespaceOnly(t *testing.T) {
	c := newChainEnv(t, 1)
	for _, r := range []string{"fork", "other"} {
		if err := c.repo.SetTracking(ctx(), r, "feat/x", c.tips[0]); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.repo.DropRemoteTracking(ctx(), "fork"); err != nil {
		t.Fatal(err)
	}
	if got := trackingRefs(t, c, "fork"); got != "" {
		t.Fatalf("refs %q", got)
	}
	if got := trackingRefs(t, c, "other"); got != "refs/remotes/other/feat/x" {
		t.Fatalf("other remote touched: %q", got)
	}
	if err := c.repo.DropRemoteTracking(ctx(), "a/b"); err == nil {
		t.Fatal("bad remote name accepted")
	}
}

func TestBeginFetchWithoutPrlimitFailsClosedWhenRequired(t *testing.T) {
	c := newChainEnv(t, 1)
	c.m.lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	if _, err := c.repo.BeginFetch(ctx(), "fork", urlA); !errors.Is(err, ErrNoMemLimit) {
		t.Fatalf("err = %v", err)
	}
	c.m.SetRequireMemLimit(false)
	lim, err := c.repo.BeginFetch(ctx(), "fork", urlA)
	if err != nil || lim.Limiter != "" {
		t.Fatalf("%+v %v", lim, err)
	}
}

func TestBeginFetchEvictsIdleReposForTheHeadroom(t *testing.T) {
	e := newEnv(t, Config{})
	now := time.Now()
	e.m.SetClock(func() time.Time { return now })
	other, err := e.m.Repo("example-host", strings.Repeat("b", 32), "https://example.invalid/example-org/example-repo.git")
	if err != nil {
		t.Fatal(err)
	}
	size := dirSize(e.parent)
	e.repo.cfg.MaxScratchBytes = size * 5 / 4
	now = now.Add(5 * time.Minute)
	if _, err := e.repo.BeginFetch(ctx(), "fork", urlA); err != nil {
		t.Fatal(err)
	}
	if _, serr := os.Stat(other.Dir); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("idle repository kept: %v", serr)
	}
	if got := e.m.hostUsage(e.repo.cfg, "example-host", true); got+e.repo.cfg.maxScratch()/4 > e.repo.cfg.maxScratch() {
		t.Fatalf("no headroom after eviction: usage %d limit %d", got, e.repo.cfg.maxScratch())
	}
}

func TestBeginFetchRefusesWhenThereIsNoRoomEvenAfterEviction(t *testing.T) {
	e := newEnv(t, Config{})
	e.repo.cfg.MaxScratchBytes = 1
	if _, err := e.repo.BeginFetch(ctx(), "fork", urlA); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("err = %v", err)
	}
}

func TestEndFetchOverTheBudgetDropsTheTrackingRefsAndRefuses(t *testing.T) {
	c := newChainEnv(t, 1)
	if err := c.repo.SetTracking(ctx(), "fork", "main", c.tips[0]); err != nil {
		t.Fatal(err)
	}
	if err := c.repo.EndFetch(ctx(), "fork"); err != nil {
		t.Fatal(err)
	}
	if got := trackingRefs(t, c, "fork"); got == "" {
		t.Fatal("refs dropped within budget")
	}
	c.repo.cfg.MaxScratchBytes = 1
	if err := c.repo.EndFetch(ctx(), "fork"); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("err = %v", err)
	}
	if got := trackingRefs(t, c, "fork"); got != "" {
		t.Fatalf("refs kept after refusal: %q", got)
	}
}

func manyBranches(t *testing.T, c *chainEnv, n int) {
	t.Helper()
	var tx strings.Builder
	for i := range n {
		fmt.Fprintf(&tx, "update refs/remotes/fork/b%04d %s\n", i, c.tips[0])
	}
	g(t, c.repo.Dir, []byte(tx.String()), "--git-dir="+c.repo.Dir+"/.git", "update-ref", "--stdin")
}

func TestFetchedBundleCarriesUpTo1000BranchesWhileUploadsStayAt64(t *testing.T) {
	c := newChainEnv(t, 1)
	manyBranches(t, c, 300)
	out := filepath.Join(t.TempDir(), "fetch.bundle")
	if err := c.repo.FetchedBundle(ctx(), "fork", nil, out, 1<<20); err != nil {
		t.Fatalf("300 branches: %v", err)
	}
	names, err := c.repo.RemoteBranches(ctx(), "fork", 1000)
	if err != nil || len(names) != 300 {
		t.Fatalf("%d %v", len(names), err)
	}
	manyBranches(t, c, 1001)
	var tm *TooManyRefsError
	if err := c.repo.FetchedBundle(ctx(), "fork", nil, out+"2", 1<<20); !errors.As(err, &tm) || tm.Limit != 1000 {
		t.Fatalf("err = %v", err)
	}
	if got := (Config{}).maxBundleRefs(); got != 64 {
		t.Fatalf("upload cap %d", got)
	}
}
