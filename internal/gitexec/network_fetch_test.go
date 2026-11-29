package gitexec

import (
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type networkFetch struct {
	name string
	run  func(t *testing.T, r Runner, repo Repo, url string) (Result, error)
}

func networkFetches() []networkFetch {
	return []networkFetch{
		{"branches", func(t *testing.T, r Runner, repo Repo, url string) (Result, error) {
			return FetchBranches(ctx(t), r, repo, url, "fork", []string{"main"})
		}},
		{"pruned", func(t *testing.T, r Runner, repo Repo, url string) (Result, error) {
			return FetchPruned(ctx(t), r, repo, url, "fork")
		}},
	}
}

func noisySource(t *testing.T, blobs, size int) string {
	t.Helper()
	bare := initBare(t)
	src := initRepo(t, true)
	for i := range blobs {
		noise := make([]byte, size)
		if _, err := rand.Read(noise); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(src, fmt.Sprintf("n%d", i)), string(noise), 0o644)
	}
	runGit(t, src, "add", "-A")
	runGit(t, src, "-c", "user.name=Setup", "-c", "user.email=setup@example.com", "commit", "-q", "-m", "noise")
	runGit(t, src, "push", "-q", bare, "main")
	return bare
}

func looseObjects(t *testing.T, repo Repo) []string {
	t.Helper()
	got, err := filepath.Glob(filepath.Join(repo.CommonDir, "objects", "[0-9a-f][0-9a-f]", "*"))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestNetworkFetchOfFewLargeObjectsIsStoppedByTheFileSizeCap(t *testing.T) {
	isolateHome(t, "")
	limiter, err := LookLimiter()
	if err != nil {
		t.Skip("prlimit not available")
	}
	bare := noisySource(t, 6, 250_000)
	for _, f := range networkFetches() {
		t.Run(f.name, func(t *testing.T) {
			repo := repoFor(t, initRepo(t, true))
			res, err := f.run(t, LimitFileSize(OSRunner{}, limiter, 300_000), repo, bare)
			if err == nil && res.ExitCode == 0 {
				t.Fatalf("a fetch of 1.5 MB passed a 300000 byte file size cap: %+v", res)
			}
			if got := looseObjects(t, repo); len(got) != 0 {
				t.Fatalf("loose objects written: %d", len(got))
			}
			if hasRef(t, repo.WorkTree, "refs/remotes/fork/main") {
				t.Fatal("ref created by a stopped fetch")
			}
		})
	}
}

func TestNetworkFetchStoresASmallResultAsAPack(t *testing.T) {
	isolateHome(t, "")
	bare := noisySource(t, 2, 100)
	for _, f := range networkFetches() {
		t.Run(f.name, func(t *testing.T) {
			repo := repoFor(t, initRepo(t, true))
			if res, err := f.run(t, OSRunner{}, repo, bare); err != nil || res.ExitCode != 0 {
				t.Fatalf("%v %+v", err, res)
			}
			packs, _ := filepath.Glob(filepath.Join(repo.CommonDir, "objects", "pack", "*.pack"))
			if len(packs) != 1 || len(looseObjects(t, repo)) != 0 {
				t.Fatalf("packs %v loose %v", packs, looseObjects(t, repo))
			}
		})
	}
}

func hostileDateSource(t *testing.T, date string) string {
	t.Helper()
	bare := initBare(t)
	tree := runGit(t, bare, "hash-object", "-t", "tree", "-w", os.DevNull)
	raw := "tree " + tree + "\nauthor Ada <ada@example.com> " + date +
		"\ncommitter Ada <ada@example.com> 1700000000 +0000\n\nbad date\n"
	cmd := exec.Command("git", "-C", bare, "hash-object", "-t", "commit", "-w", "--stdin", "--literally")
	cmd.Env = append(cleanEnv(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	cmd.Stdin = strings.NewReader(raw)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	runGit(t, bare, "update-ref", "refs/heads/main", strings.TrimSpace(string(out)))
	return bare
}

func TestNetworkFetchRefusesACommitWithAZeroPaddedDate(t *testing.T) {
	isolateHome(t, "")
	bare := hostileDateSource(t, "0123 +0000")
	for _, f := range networkFetches() {
		t.Run(f.name, func(t *testing.T) {
			repo := repoFor(t, initRepo(t, true))
			res, err := f.run(t, OSRunner{}, repo, bare)
			if err == nil && res.ExitCode == 0 {
				t.Fatalf("fetch accepted a zero padded date: %+v", res)
			}
			if !strings.Contains(res.Stderr, "zeroPaddedDate") {
				t.Fatalf("stderr %q", res.Stderr)
			}
			if hasRef(t, repo.WorkTree, "refs/remotes/fork/main") {
				t.Fatal("ref created for a refused commit")
			}
		})
	}
}

func TestLocalFetchRunsNoObjectCheck(t *testing.T) {
	isolateHome(t, "")
	repo := repoFor(t, initRepo(t, true))
	bare := hostileDateSource(t, "0123 +0000")
	if res, err := Fetch(ctx(t), OSRunner{}, repo, bare, "fork"); err != nil || res.ExitCode != 0 {
		t.Fatalf("Fetch: %v %+v", err, res)
	}
	rec := &argRecorder{}
	if _, err := Fetch(ctx(t), rec, repo, bare, "fork"); err != nil {
		t.Fatal(err)
	}
	for _, a := range rec.args {
		if strings.Contains(a, "fsck") || strings.Contains(a, "unpackLimit") {
			t.Fatalf("the local fetch changed: %v", rec.args)
		}
	}
}

func TestLimitsStackOnOneLimiterInvocation(t *testing.T) {
	rec := &argRecorder{}
	r := LimitMemory(LimitFileSize(rec, "/usr/bin/prlimit", 1<<20), "/usr/bin/prlimit", 2<<30)
	if _, err := r.Run(ctx(t), "/", nil, "git", "fetch", "x"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rec.args, " "); rec.name != "/usr/bin/prlimit" || got != "--fsize=1048576 --as=2147483648 -- git fetch x" {
		t.Fatalf("%s %s", rec.name, got)
	}
}
