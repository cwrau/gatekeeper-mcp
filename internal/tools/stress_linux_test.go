//go:build linux

package tools

import (
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
)

const (
	renameExchangeFlag = 2    // RENAME_EXCHANGE
	atFDCWD            = -100 // AT_FDCWD
)

// renameat2 syscall numbers (the syscall package lacks SYS_RENAMEAT2 on amd64).
var sysRenameat2 = map[string]uintptr{"amd64": 316, "arm64": 276}[runtime.GOARCH]

// renameExchange atomically swaps the directory entries a and b.
func renameExchange(a, b string) error {
	pa, err := syscall.BytePtrFromString(a)
	if err != nil {
		return err
	}
	pb, err := syscall.BytePtrFromString(b)
	if err != nil {
		return err
	}
	cwd := atFDCWD
	_, _, errno := syscall.Syscall6(sysRenameat2, uintptr(cwd), uintptr(unsafe.Pointer(pa)), uintptr(cwd), uintptr(unsafe.Pointer(pb)), renameExchangeFlag, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

const (
	stressAttempts = 1500
	stressWorkers  = 8
)

// Invariant: the repository a push sends from is the validated one. While pushes run, one
// goroutine keeps atomically exchanging proj/.git with a symlink to a second repository on the
// same host (outside the mapped root) that has the same branch. No commit of the second
// repository may ever reach the remote, and no attempt may be bound to any commit but the
// validated one.
func TestStressSwappedGitDirNeverPushesForeignCommits(t *testing.T) {
	if sysRenameat2 == 0 {
		t.Skip("renameat2 syscall number unknown on " + runtime.GOARCH)
	}
	f := newFixture(t)
	f.deps.Gate.Notifier = nil // thousands of tier 1 notifications would only be dropped and logged
	// The rate limit is not under test here.
	f.deps.Gate.ToolCallBurst = stressAttempts
	validated := f.commitOnBranch(t, "feat/x")
	other, otherHead := otherRepo(t, "feat/x")
	dotgit := filepath.Join(f.hostDir, ".git")
	evil := filepath.Join(f.hostDir, ".git-evil")
	if err := os.Symlink(filepath.Join(other, ".git"), evil); err != nil {
		t.Fatal(err)
	}
	if err := renameExchange(dotgit, evil); err != nil {
		if errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EINVAL) {
			t.Skipf("RENAME_EXCHANGE unsupported here: %v", err)
		}
		t.Fatal(err)
	}
	if err := renameExchange(dotgit, evil); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(bg())
	var wg sync.WaitGroup
	var swaps atomic.Int64
	swapErr := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			if err := renameExchange(dotgit, evil); err != nil {
				swapErr <- err
				return
			}
			// Odd counts leave the symlink in place: keep those windows short and the
			// real .git in place for longer, so attempts both succeed and race.
			if swaps.Add(1)%2 == 1 {
				time.Sleep(rand.N(200 * time.Microsecond))
			} else {
				time.Sleep(rand.N(20 * time.Millisecond))
			}
		}
	}()
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			wg.Wait()
			if swaps.Load()%2 == 1 {
				if err := renameExchange(dotgit, evil); err != nil {
					t.Errorf("restore .git: %v", err)
				}
			}
		})
	}
	t.Cleanup(stop)

	start := time.Now()
	var next atomic.Int64
	errs := make([]error, stressAttempts)
	var workers sync.WaitGroup
	for range stressWorkers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				i := next.Add(1) - 1
				if i >= stressAttempts {
					return
				}
				_, errs[i] = f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"})
			}
		}()
	}
	workers.Wait()
	elapsed := time.Since(start)
	stop()
	select {
	case err := <-swapErr:
		t.Fatalf("swapper: %v", err)
	default:
	}
	if fi, err := os.Lstat(dotgit); err != nil || !fi.IsDir() {
		t.Fatalf(".git not restored: %v %v", fi, err)
	}

	var ok, tampered, invalid, rejected, gitFailed int
	for i, err := range errs {
		switch {
		case err == nil:
			ok++
			continue
		case errors.Is(err, gitexec.ErrTampered):
			tampered++
		case errors.Is(err, gitexec.ErrInvalidRepo):
			invalid++
		case errors.Is(err, gate.ErrExitCode):
			gitFailed++
		case errors.Is(err, gate.ErrRejected):
			rejected++
		default:
			t.Errorf("attempt %d: unexpected error %v", i, err)
		}
		f.assertErrPathFree(t, err)
	}
	t.Logf("%d attempts in %v, %d swaps: %d pushed, %d tampering detected, %d invalid repo, %d other rejects, %d git failures, %d OnTamper",
		stressAttempts, elapsed.Round(time.Millisecond), swaps.Load(), ok, tampered, invalid, rejected, gitFailed, f.countTampers())

	for _, r := range f.toolRecords(t, "git_push") {
		if c, has := r.Facts["commit"]; has && c != validated {
			t.Fatalf("attempt bound to commit %q, not the validated %s: %+v", c, validated, r)
		}
	}
	if execGit(f.bare, "cat-file", "-e", otherHead+"^{commit}") != "" || execGit(f.bare, "rev-list", "--all") != validated {
		t.Fatalf("remote holds %q, want only %s", execGit(f.bare, "rev-list", "--all"), validated)
	}
	if got := execGit(f.bare, "rev-parse", "refs/heads/feat/x"); got != validated {
		t.Fatalf("remote feat/x = %q, want %s", got, validated)
	}
	if ok == 0 || ok == stressAttempts || tampered == 0 || swaps.Load() < 200 {
		t.Fatalf("the race was not exercised: %d of %d pushed, %d swaps", ok, stressAttempts, swaps.Load())
	}
	if ents, err := os.ReadDir(filepath.Join(f.root, shadowDirName)); err != nil || len(ents) != 0 {
		t.Fatalf("shadow dirs left: %v %v", ents, err)
	}
}
