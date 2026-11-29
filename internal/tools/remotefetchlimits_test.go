package tools

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

func (p *pushFx) commitNoise(t *testing.T, name string, size int) string {
	t.Helper()
	noise := make([]byte, size)
	if _, err := rand.Read(noise); err != nil {
		t.Fatal(err)
	}
	return p.commit(t, "feat: noise "+name, map[string]string{name: string(noise)})
}

func assertFetchLimits(t *testing.T, calls [][]string, want int, fileBytes int64) {
	t.Helper()
	if len(calls) != want {
		t.Fatalf("%d fetches, want %d", len(calls), want)
	}
	prefix := []string{fmt.Sprintf("--fsize=%d", fileBytes), fmt.Sprintf("--as=%d", int64(2<<30)), "--", "git"}
	for _, c := range calls {
		if len(c) < len(prefix) || !slices.Equal(c[:len(prefix)], prefix) {
			t.Fatalf("fetch limits %v, want %v", c, prefix)
		}
	}
}

func (p *pushFx) tempObjects(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(filepath.Join(p.repo.Dir, ".git", "objects"), func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasPrefix(d.Name(), "tmp_") {
			out = append(out, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (p *pushFx) growScratchAfterFetch(t *testing.T, size int) {
	t.Helper()
	p.runner.mu.Lock()
	defer p.runner.mu.Unlock()
	p.runner.after = func(sub string) {
		if sub == "fetch" {
			mustWrite(t, filepath.Join(p.repo.Dir, ".git", "filler"), strings.Repeat("f", size), 0o600)
		}
	}
}

func TestRemoteFetchRunsUnderAQuarterBudgetFileCapAndTheImportMemoryLimit(t *testing.T) {
	p := newPushFx(t, 0)
	p.maxScratch = 8 << 20
	p.seedRemote(t, 1)
	ctx, _ := p.fetchCtx(t, 1<<20)
	if _, err := p.deps.RemoteFetch(ctx, p.rsess, p.fargs()); err != nil {
		t.Fatal(err)
	}
	assertFetchLimits(t, p.runner.argsOf("fetch"), 1, 2<<20)
}

func TestRemotePushFetchesRunUnderAQuarterBudgetFileCapAndTheImportMemoryLimit(t *testing.T) {
	p := newPushFx(t, 0)
	p.maxScratch = 8 << 20
	c1 := p.commit(t, "feat: one", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	p.mustPush(t, c1)
	assertFetchLimits(t, p.runner.argsOf("fetch"), 2, 2<<20)
}

func TestRemotePushReservesHeadroomBeforeEveryFetch(t *testing.T) {
	p := newPushFx(t, 0)
	p.maxScratch = 2 << 20
	p.seedRemote(t, 1)
	tip := p.commit(t, "feat: tiny", map[string]string{"t.txt": "t\n"})
	p.upload(t)
	p.growScratchAfterFetch(t, 1600<<10)
	_, err := p.push(t, tip)
	if err == nil || !strings.Contains(err.Error(), msgQuota) {
		t.Fatalf("err = %v", err)
	}
	if got := len(p.runner.argsOf("fetch")); got != 1 {
		t.Fatalf("%d fetches ran without room for the second", got)
	}
}

func TestRemoteFetchStoppedByTheFileCapLeavesNoTempFiles(t *testing.T) {
	p := newPushFx(t, 0)
	p.maxScratch = 1 << 20
	p.commitNoise(t, "big.bin", 900<<10)
	sh(t, p.src, "push", "-q", p.bare, "main")
	ctx, _ := p.fetchCtx(t, 4<<20)
	if _, err := p.deps.RemoteFetch(ctx, p.rsess, p.fargs()); err == nil {
		t.Fatal("fetch passed the cap")
	}
	if got := p.tempObjects(t); len(got) != 0 {
		t.Fatalf("temp files left: %v", got)
	}
}

func TestRemotePushFetchStoppedByTheFileCapLeavesNoTempFiles(t *testing.T) {
	p := newPushFx(t, 0)
	p.maxScratch = 1 << 20
	tip := p.commit(t, "feat: tiny", map[string]string{"t.txt": "t\n"})
	p.upload(t)
	p.commitNoise(t, "big.bin", 900<<10)
	sh(t, p.src, "push", "-q", p.bare, "main")
	_, err := p.push(t, tip)
	if err == nil || !strings.Contains(err.Error(), msgRemoteRead) {
		t.Fatalf("err = %v", err)
	}
	if got := p.tempObjects(t); len(got) != 0 {
		t.Fatalf("temp files left: %v", got)
	}
}

func TestRemoteFetchRefusedForTooManyBranchesDropsTheTrackingRefs(t *testing.T) {
	p := newPushFx(t, 0)
	tip := p.seedRemote(t, 1)
	var tx strings.Builder
	for i := range hostproto.MaxBranches + 1 {
		fmt.Fprintf(&tx, "create refs/heads/b%04d %s\n", i, tip)
	}
	cmd := exec.Command("git", "-C", p.bare, "update-ref", "--stdin")
	cmd.Env = gitEnv()
	cmd.Stdin = strings.NewReader(tx.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	ctx, _ := p.fetchCtx(t, 1<<20)
	_, err := p.deps.RemoteFetch(ctx, p.rsess, p.fargs())
	if err == nil || !strings.Contains(err.Error(), msgFetchTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if got := execGit(p.repo.Dir, "for-each-ref", "--count=1", "refs/remotes/fork/"); got != "" {
		t.Fatalf("tracking refs kept: %q", got)
	}
}

func TestRemoteFetchFailingToBundleDropsTheTrackingRefs(t *testing.T) {
	p := newPushFx(t, 0)
	p.seedRemote(t, 1)
	ctx, _ := p.fetchCtx(t, 10)
	_, err := p.deps.RemoteFetch(ctx, p.rsess, p.fargs())
	if err == nil || !strings.Contains(err.Error(), msgFetchTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if got := execGit(p.repo.Dir, "for-each-ref", "--count=1", "refs/remotes/fork/"); got != "" {
		t.Fatalf("tracking refs kept: %q", got)
	}
}

func TestRemoteFetchOfAPackAboveTheFileSizeCapIsStopped(t *testing.T) {
	p := newPushFx(t, 0)
	p.maxScratch = 1 << 20
	p.commitNoise(t, "big.bin", 900<<10)
	sh(t, p.src, "push", "-q", p.bare, "main")
	ctx, path := p.fetchCtx(t, 4<<20)
	_, err := p.deps.RemoteFetch(ctx, p.rsess, p.fargs())
	if err == nil || !strings.Contains(err.Error(), msgFetchFailed) {
		t.Fatalf("err = %v", err)
	}
	if _, serr := os.Stat(path); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("bundle left: %v", serr)
	}
	if got := execGit(p.repo.Dir, "rev-parse", "--verify", "-q", "refs/remotes/fork/main"); got != "" {
		t.Fatalf("tracking ref after a stopped fetch: %q", got)
	}
}

func TestRemoteFetchOverTheBudgetAfterwardsDropsTheRefsAndRefusesWithTheQuotaText(t *testing.T) {
	p := newPushFx(t, 0)
	p.maxScratch = 2 << 20
	p.seedRemote(t, 1)
	p.growScratchAfterFetch(t, 3<<20)
	ctx, path := p.fetchCtx(t, 4<<20)
	_, err := p.deps.RemoteFetch(ctx, p.rsess, p.fargs())
	if err == nil || !strings.Contains(err.Error(), msgQuota) {
		t.Fatalf("err = %v", err)
	}
	if got := execGit(p.repo.Dir, "rev-parse", "--verify", "-q", "refs/remotes/fork/main"); got != "" {
		t.Fatalf("tracking ref kept over the budget: %q", got)
	}
	if _, serr := os.Stat(path); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("bundle left: %v", serr)
	}
}

func TestRemotePushFetchOverTheBudgetIsRefusedWithTheQuotaText(t *testing.T) {
	p := newPushFx(t, 0)
	p.maxScratch = 2 << 20
	p.seedRemote(t, 1)
	tip := p.commit(t, "feat: tiny", map[string]string{"t.txt": "t\n"})
	p.upload(t)
	p.growScratchAfterFetch(t, 3<<20)
	_, err := p.push(t, tip)
	if err == nil || !strings.Contains(err.Error(), msgQuota) {
		t.Fatalf("err = %v", err)
	}
	if p.remoteBranch("feat/x") != "" {
		t.Fatal("pushed")
	}
	if got := execGit(p.repo.Dir, "rev-parse", "--verify", "-q", "refs/remotes/fork/main"); got != "" {
		t.Fatalf("tracking ref kept over the budget: %q", got)
	}
}

func TestRemotePushOfAHugeTreeWithATinyDiffIsNotRefusedForItsCheckoutSize(t *testing.T) {
	p := newPushFx(t, 0)
	p.maxTreeEntries = 5
	files := map[string]string{}
	for i := range 40 {
		files[filepath.Join("d", fmt.Sprintf("f%02d.txt", i))] = "x\n"
	}
	base := p.commit(t, "chore: many files", files)
	p.upload(t)
	if p.maxTreeEntries != 5 {
		t.Fatal("fixture")
	}
	res := p.mustPush(t, base)
	if len(res.Resigned) != 1 || p.remoteBranch("feat/x") != res.NewTip {
		t.Fatalf("%+v", res)
	}
}
