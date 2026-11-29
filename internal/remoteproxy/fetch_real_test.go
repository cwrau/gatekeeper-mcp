package remoteproxy

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

func (r *rig) sourceRepo(hostileTree bool) string {
	r.t.Helper()
	src := filepath.Join(resolvedTemp(r.t), "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		r.t.Fatal(err)
	}
	runGit(r.t, src, "init", "-q", "-b", "main")
	runGit(r.t, src, "config", "user.email", "t@example.com")
	runGit(r.t, src, "config", "user.name", "T")
	runGit(r.t, src, "config", "commit.gpgsign", "false")
	writeFile(r.t, filepath.Join(src, "x.txt"), "x\n")
	runGit(r.t, src, "add", "x.txt")
	runGit(r.t, src, "commit", "-q", "-m", "one")
	if hostileTree {
		blob := runGit(r.t, src, "hash-object", "-w", "x.txt")
		tree := runGitStdin(r.t, src, "100644 blob "+blob+"\t.git\n", "mktree")
		commit := runGit(r.t, src, "commit-tree", tree, "-m", "hostile")
		runGit(r.t, src, "update-ref", "refs/heads/main", commit)
	}
	return src
}

func runGitStdin(t *testing.T, dir, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(cleanEnv(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+filepath.Join(dir, "..", "gitconfig"))
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r *rig) bundleOf(src string) []byte {
	r.t.Helper()
	out := filepath.Join(r.t.TempDir(), "f.bundle")
	runGit(r.t, src, "bundle", "create", out, "refs/heads/main")
	data, err := os.ReadFile(out)
	if err != nil {
		r.t.Fatal(err)
	}
	return data
}

func TestFetchRealImportsIntoTheTrackingRefsOnly(t *testing.T) {
	r := newRig(t)
	r.prRepo()
	src := r.sourceRepo(false)
	want := runGit(t, src, "rev-parse", "refs/heads/main")
	info := r.host.serveDownload(r.bundleOf(src), 0)
	r.answer(hostproto.CallOutput{Stdout: "From example", Download: &info})
	mainBefore := runGit(t, r.repo, "rev-parse", "refs/heads/main")
	out, err := r.c.Fetch(context.Background(), r.sess, fetchIn())
	if err != nil || out != "From example" {
		t.Fatalf("out=%q err=%v", out, err)
	}
	if got := runGit(t, r.repo, "rev-parse", "refs/remotes/origin/main"); got != want {
		t.Fatalf("tracking ref = %s, want %s", got, want)
	}
	if got := runGit(t, r.repo, "rev-parse", "refs/heads/main"); got != mainBefore {
		t.Fatal("local branch moved")
	}
	refs := runGit(t, r.repo, "for-each-ref", "--format=%(refname)")
	if refs != "refs/heads/main\nrefs/remotes/origin/main" {
		t.Fatalf("refs = %q", refs)
	}
	r.noTempLeft()
}

func TestFetchRealHostileDownloadsLeaveTheRepositoryUntouched(t *testing.T) {
	cases := map[string]func(r *rig, info *hostproto.DownloadInfo, data []byte){
		"bundle with a .git tree entry": nil,
		"whole-file digest wrong": func(r *rig, info *hostproto.DownloadInfo, data []byte) {
			info.SHA256 = strings.Repeat("0", 64)
		},
		"chunk altered after signing": func(r *rig, info *hostproto.DownloadInfo, data []byte) {
			r.host.dlMangle = func(n int, p []byte) []byte { q := append([]byte(nil), p...); q[len(q)-1] ^= 1; return q }
		},
		"unsigned chunk": func(r *rig, info *hostproto.DownloadInfo, data []byte) { r.host.dlUnsigned = true },
		"garbage instead of a bundle": func(r *rig, info *hostproto.DownloadInfo, data []byte) {
			*info = r.host.serveDownload([]byte("this is not a bundle"), 0)
		},
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.prRepo()
			src := r.sourceRepo(mod == nil)
			data := r.bundleOf(src)
			info := r.host.serveDownload(data, 0)
			if mod != nil {
				mod(r, &info, data)
			}
			r.answer(hostproto.CallOutput{Stdout: "From example", Download: &info})
			before := r.snapshot()
			if out, err := r.c.Fetch(context.Background(), r.sess, fetchIn()); err == nil {
				t.Fatalf("hostile download accepted: %q", out)
			} else if strings.Contains(err.Error(), r.repo) {
				t.Fatalf("error leaks the path: %v", err)
			}
			if after := r.snapshot(); after != before {
				t.Fatalf("repository changed:\n%s\n---\n%s", before, after)
			}
			r.noTempLeft()
		})
	}
}

func TestFetchRealImportsAFetchWith300Branches(t *testing.T) {
	r := newRig(t)
	r.prRepo()
	src := r.sourceRepo(false)
	head := runGit(t, src, "rev-parse", "refs/heads/main")
	var tx strings.Builder
	for i := range 300 {
		fmt.Fprintf(&tx, "create refs/heads/b%03d %s\n", i, head)
	}
	runGitStdin(t, src, tx.String(), "update-ref", "--stdin")
	out := filepath.Join(t.TempDir(), "many.bundle")
	runGit(t, src, "bundle", "create", out, "--branches")
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	info := r.host.serveDownload(data, 0)
	r.answer(hostproto.CallOutput{Stdout: "From example", Download: &info})
	if _, err := r.c.Fetch(context.Background(), r.sess, fetchIn()); err != nil {
		t.Fatal(err)
	}
	got := runGit(t, r.repo, "for-each-ref", "--format=%(refname)", "refs/remotes/origin/")
	if n := len(strings.Split(got, "\n")); n != 301 {
		t.Fatalf("%d tracking refs, want 301", n)
	}
}

func withoutPrlimit(t *testing.T) {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git missing")
	}
	bin := t.TempDir()
	if err := os.Symlink(gitPath, filepath.Join(bin, "git")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
}

func TestFetchRealRequireMemLimitFailsClosedWithoutPrlimit(t *testing.T) {
	r := newRig(t)
	r.prRepo()
	src := r.sourceRepo(false)
	withoutPrlimit(t)
	r.c.RequireMemLimit = true
	info := r.host.serveDownload(r.bundleOf(src), 0)
	r.answer(hostproto.CallOutput{Stdout: "From example", Download: &info})
	if _, err := r.c.Fetch(context.Background(), r.sess, fetchIn()); err == nil {
		t.Fatal("import ran without a memory limit although one is required")
	}
	if got := runGit(t, r.repo, "for-each-ref", "--format=%(refname)", "refs/remotes/"); got != "" {
		t.Fatalf("refs written: %q", got)
	}
}

func TestFetchRealWithoutRequireMemLimitRunsWithoutPrlimit(t *testing.T) {
	r := newRig(t)
	r.prRepo()
	src := r.sourceRepo(false)
	withoutPrlimit(t)
	info := r.host.serveDownload(r.bundleOf(src), 0)
	r.answer(hostproto.CallOutput{Stdout: "From example", Download: &info})
	if _, err := r.c.Fetch(context.Background(), r.sess, fetchIn()); err != nil {
		t.Fatal(err)
	}
}
