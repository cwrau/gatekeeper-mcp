package gitexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// ---------------------------------------------------------------- legitimate git activity

func inode(t *testing.T, p string) uint64 {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Ino
}

// Other git commands rewrite packed-refs and the index; that is not tampering. Each activity runs
// at a check point and must really replace the file it is about (else the case is vacuous).
func TestLegitimateGitActivityIsNotTampering(t *testing.T) {
	type activity struct {
		name, op string
		file     func(Repo) string // the file the activity must replace
		setup    func(t *testing.T, repo Repo)
		run      func(t *testing.T, repo Repo)
	}
	packed := func(r Repo) string { return filepath.Join(r.CommonDir, "packed-refs") }
	index := func(r Repo) string { return filepath.Join(r.GitDir, "index") }
	acts := []activity{
		{name: "pack-refs during fetch", op: "fetch", file: packed,
			setup: func(t *testing.T, r Repo) { runGit(t, r.WorkTree, "pack-refs", "--all") },
			run: func(t *testing.T, r Repo) {
				runGit(t, r.WorkTree, "branch", "-f", "fresh")
				runGit(t, r.WorkTree, "pack-refs", "--all")
			}},
		{name: "branch -D of a packed branch during fetch", op: "fetch", file: packed,
			setup: func(t *testing.T, r Repo) {
				runGit(t, r.WorkTree, "branch", "old")
				runGit(t, r.WorkTree, "pack-refs", "--all")
			},
			run: func(t *testing.T, r Repo) { runGit(t, r.WorkTree, "branch", "-D", "old") }},
		{name: "gc during push", op: "push", file: packed,
			setup: func(t *testing.T, r Repo) { runGit(t, r.WorkTree, "pack-refs", "--all") },
			run: func(t *testing.T, r Repo) {
				runGit(t, r.WorkTree, "branch", "-f", "fresh")
				runGit(t, r.WorkTree, "gc", "--quiet")
			}},
		{name: "status refreshing a stat-dirty index before commit", op: "commit", file: index,
			run: func(t *testing.T, r Repo) {
				future := time.Now().Add(time.Hour)
				if err := os.Chtimes(filepath.Join(r.WorkTree, "a"), future, future); err != nil {
					t.Fatal(err)
				}
				runGit(t, r.WorkTree, "status", "--porcelain")
			}},
	}
	for _, a := range acts {
		for _, point := range []string{checkBeforeExec, checkAfterExit} {
			t.Run(a.name+"/"+point, func(t *testing.T) {
				isolateHome(t, "")
				repo := plainRepo(t)
				tip := commitFile(t, repo.WorkTree, "a", "1", "one")
				stage(t, repo.WorkTree, "b", "2")
				bare := initBare(t)
				if a.setup != nil {
					a.setup(t, repo)
				}
				before := uint64(0)
				fired := false
				setCheckHook(t, func(p string) {
					if p != point || fired {
						return
					}
					fired = true
					before = inode(t, a.file(repo))
					a.run(t, repo)
				})
				var res Result
				var err error
				switch a.op {
				case "fetch":
					res, err = Fetch(ctx(t), OSRunner{}, repo, bare, "fork")
				case "push":
					res, err = Push(ctx(t), OSRunner{}, repo, bare, "main", tip, nil)
				case "commit":
					res, err = Commit(ctx(t), OSRunner{}, repo, "feat: b", false)
				}
				if !fired {
					t.Fatal("hook point not reached")
				}
				if err != nil || res.ExitCode != 0 {
					t.Fatalf("%s: %v %+v", a.op, err, res)
				}
				if after := inode(t, a.file(repo)); after == before {
					t.Fatalf("%s did not replace %s: the case proves nothing", a.name, a.file(repo))
				}
				assertNoShadows(t, repo.ShadowBase)
			})
		}
	}
}

// ---------------------------------------------------------------- per-repository serialization

// overlapRunner stages a unique file before every commit (so each commit has content), tracks
// how many runs are in flight and holds each run long enough for an overlap to show.
type overlapRunner struct {
	inFlight, maxInFlight atomic.Int32
	n                     atomic.Int32
	hold                  time.Duration
}

func (o *overlapRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) (Result, error) {
	cur := o.inFlight.Add(1)
	defer o.inFlight.Add(-1)
	for {
		m := o.maxInFlight.Load()
		if cur <= m || o.maxInFlight.CompareAndSwap(m, cur) {
			break
		}
	}
	f := fmt.Sprintf("c%d", o.n.Add(1))
	if err := os.WriteFile(filepath.Join(dir, f), []byte(f), 0o644); err != nil {
		return Result{}, err
	}
	add := exec.Command("git", "-C", dir, "add", f)
	add.Env = append(cleanEnv(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := add.CombinedOutput(); err != nil {
		return Result{}, fmt.Errorf("git add: %v: %s", err, out)
	}
	time.Sleep(o.hold)
	return OSRunner{}.Run(ctx, dir, env, name, args...)
}

func TestConcurrentCommitsOnOneRepoAreSerialized(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	commitFile(t, repo.WorkTree, "a", "1", "one")
	r := &overlapRunner{hold: 50 * time.Millisecond}
	const n = 4
	c := ctx(t)
	var wg sync.WaitGroup
	results := make([]Result, n)
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = Commit(c, r, repo, fmt.Sprintf("feat: %d", i), false)
		}()
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil || results[i].ExitCode != 0 {
			t.Errorf("commit %d: %v %+v", i, errs[i], results[i])
		}
	}
	if m := r.maxInFlight.Load(); m != 1 {
		t.Fatalf("%d git runs on one repo overlapped", m)
	}
	if got := runGit(t, repo.WorkTree, "rev-list", "--count", "HEAD"); got != fmt.Sprint(n+1) {
		t.Fatalf("commits = %s, want %d", got, n+1)
	}
	assertNoShadows(t, repo.ShadowBase)
	assertNoRepoLocks(t)
}

// The rev-parse of ResolveBranchTip and the ls-remote of RemoteTip take the same lock.
func TestQueriesTakeTheRepoLock(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	commitFile(t, repo.WorkTree, "a", "1", "one")
	unlock, err := lockRepo(ctx(t), repo.CommonDir)
	if err != nil {
		t.Fatal(err)
	}
	r := &countRunner{}
	for name, op := range map[string]func(context.Context) error{
		"rev-parse": func(c context.Context) error { _, err := ResolveBranchTip(c, r, repo, "main"); return err },
		"ls-remote": func(c context.Context) error { _, err := RemoteTip(c, r, repo, initBare(t), "main"); return err },
		"push":      func(c context.Context) error { _, err := Push(c, r, repo, "/r", "main", fakeSHA, nil); return err },
		"fetch":     func(c context.Context) error { _, err := Fetch(c, r, repo, "/r", "fork"); return err },
		"commit":    func(c context.Context) error { _, err := Commit(c, r, repo, "feat: x", false); return err },
	} {
		c, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		err := op(c)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "repository lock") {
			t.Errorf("%s while the repo is locked: %v", name, err)
		}
	}
	if r.n.Load() != 0 {
		t.Fatal("git ran while the repo was locked")
	}
	unlock()
	if _, err := ResolveBranchTip(ctx(t), r, repo, "main"); err != nil {
		t.Fatal(err)
	}
	assertNoRepoLocks(t)
}

func assertNoRepoLocks(t *testing.T) {
	t.Helper()
	repoLocksMu.Lock()
	defer repoLocksMu.Unlock()
	if len(repoLocks) != 0 {
		t.Fatalf("repo locks leaked: %d entries", len(repoLocks))
	}
}

// ---------------------------------------------------------------- mapped root verification

func TestReadBranchTipRootChecks(t *testing.T) {
	t.Run("root path through a symlink", func(t *testing.T) {
		root, common := tipTree(t)
		looseRef(t, common, "main", fakeSHA+"\n")
		alias := filepath.Join(resolved(t, t.TempDir()), "alias")
		mustSymlink(t, root, alias)
		got, err := readBranchTip(alias, filepath.Join(alias, "proj", ".git"), "main", 40)
		if !errors.Is(err, ErrInvalidRepo) || !strings.Contains(err.Error(), "symlinks") || got != "" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
	t.Run("root replaced between check and open", func(t *testing.T) {
		root, common := tipTree(t)
		looseRef(t, common, "main", fakeSHA+"\n")
		fired := false
		setCheckHook(t, func(p string) {
			if p != checkOpenRoot || fired {
				return
			}
			fired = true
			if err := os.Rename(root, root+".orig"); err != nil {
				t.Fatal(err)
			}
			looseRef(t, common, "main", otherSHA+"\n") // recreates root/proj/.git with another tip
		})
		got, err := readBranchTip(root, common, "main", 40)
		if !fired || !errors.Is(err, ErrTampered) || got != "" {
			t.Fatalf("got %q, %v (fired %v)", got, err, fired)
		}
		assertPathFree(t, err.Error())
	})
}

func TestTamperErrorNamesTheReplacedEntry(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	commitFile(t, repo.WorkTree, "a", "1", "one")
	bare := initBare(t)
	setCheckHook(t, func(p string) {
		if p == checkAfterExit {
			if err := renameAndRecreateDir(filepath.Join(repo.CommonDir, "refs")); err != nil {
				t.Fatal(err)
			}
		}
	})
	_, err := Fetch(ctx(t), OSRunner{}, repo, bare, "fork")
	if !errors.Is(err, ErrTampered) || !strings.Contains(err.Error(), "<commondir>/refs was replaced") {
		t.Fatalf("err = %v", err)
	}
	assertPathFree(t, err.Error())
}
