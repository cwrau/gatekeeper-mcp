package remotegit

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
)

func cleanEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			out = append(out, kv)
		}
	}
	return out
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "gc.auto=0", "-c", "maintenance.auto=false"}, args...)...)
	cmd.Env = append(cleanEnv(), "GIT_CONFIG_GLOBAL="+filepath.Join(dir, "..", "no-global"), "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func resolved(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func isolate(t *testing.T) {
	t.Helper()
	home := resolved(t, t.TempDir())
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(home, ".gitconfig"))
	write(t, filepath.Join(home, ".gitconfig"), "[user]\n\tname = Global\n\temail = global@example.com\n[commit]\n\tgpgsign = false\n")
}

func newRepo(t *testing.T) string {
	t.Helper()
	isolate(t)
	dir := resolved(t, t.TempDir())
	runGit(t, dir, "init", "-q", "-b", "main")
	runGit(t, dir, "config", "user.email", "t@example.com")
	runGit(t, dir, "config", "user.name", "T")
	runGit(t, dir, "config", "commit.gpgsign", "false")
	return dir
}

func commit(t *testing.T, dir, name, content, msg string) string {
	t.Helper()
	write(t, filepath.Join(dir, name), content)
	runGit(t, dir, "add", name)
	runGit(t, dir, "commit", "-q", "-m", msg)
	return runGit(t, dir, "rev-parse", "HEAD")
}

func stage(t *testing.T, dir, name, content string) {
	t.Helper()
	write(t, filepath.Join(dir, name), content)
	runGit(t, dir, "add", name)
}

func repoFor(t *testing.T, wt string) gitexec.Repo {
	t.Helper()
	gitDir := resolved(t, runGit(t, wt, "rev-parse", "--absolute-git-dir"))
	common := resolved(t, runGit(t, wt, "rev-parse", "--path-format=absolute", "--git-common-dir"))
	entries, err := gitsafe.LoadRepoConfig(context.Background(), gitDir, common)
	if err != nil {
		t.Fatal(err)
	}
	return gitexec.Repo{
		WorkTree: wt, GitDir: gitDir, CommonDir: common, Entries: entries,
		ShadowBase: filepath.Join(resolved(t, t.TempDir()), "shadow"),
		Root:       filepath.Dir(common),
	}
}

func unsignedCommitObject(t *testing.T, dir string, tree string, parents []string, msg string) []byte {
	t.Helper()
	args := []string{"commit-tree", "-m", msg}
	for _, p := range parents {
		args = append(args, "-p", p)
	}
	sha := runGit(t, dir, append(args, tree)...)
	return []byte(runGit(t, dir, "cat-file", "commit", sha) + "\n")
}

func commitObject(t *testing.T, dir string, tree string, parents []string, msg string) []byte {
	t.Helper()
	header, rest, _ := strings.Cut(string(unsignedCommitObject(t, dir, tree, parents, msg)), "\n\n")
	return []byte(header + "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n fake\n -----END PGP SIGNATURE-----\n\n" + rest)
}

func TestSnapshotStaged(t *testing.T) {
	dir := newRepo(t)
	base := commit(t, dir, "a.txt", "a\n", "base")
	stage(t, dir, "b.txt", "b\n")
	repo := repoFor(t, dir)
	snap, err := Snapshot(context.Background(), gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Base != base || snap.Branch != "main" || snap.Tree != runGit(t, dir, "write-tree") {
		t.Fatalf("snap = %+v", snap)
	}
}

func TestSnapshotWritesTreeButNoRefs(t *testing.T) {
	dir := newRepo(t)
	commit(t, dir, "a.txt", "a\n", "base")
	stage(t, dir, "b.txt", "b\n")
	repo := repoFor(t, dir)
	refs := runGit(t, dir, "for-each-ref")
	snap, err := Snapshot(context.Background(), gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	if got := runGit(t, dir, "for-each-ref"); got != refs {
		t.Fatalf("refs changed: %s", got)
	}
	if err := exec.Command("git", "-C", dir, "cat-file", "-e", snap.Tree).Run(); err != nil {
		t.Fatalf("snapshot tree missing from the repository: %v", err)
	}
}

func TestSnapshotNothingToCommit(t *testing.T) {
	dir := newRepo(t)
	commit(t, dir, "a.txt", "a\n", "base")
	_, err := Snapshot(context.Background(), gitexec.OSRunner{}, repoFor(t, dir))
	if !errors.Is(err, ErrNothingToCommit) {
		t.Fatalf("err = %v", err)
	}
}

func TestSnapshotUnborn(t *testing.T) {
	dir := newRepo(t)
	repo := repoFor(t, dir)
	if _, err := Snapshot(context.Background(), gitexec.OSRunner{}, repo); !errors.Is(err, ErrNothingToCommit) {
		t.Fatalf("empty index: err = %v", err)
	}
	stage(t, dir, "a.txt", "a\n")
	snap, err := Snapshot(context.Background(), gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Base != "" || snap.Branch != "main" || snap.Tree == "" {
		t.Fatalf("snap = %+v", snap)
	}
}

func TestSnapshotDetachedRefused(t *testing.T) {
	dir := newRepo(t)
	base := commit(t, dir, "a.txt", "a\n", "base")
	runGit(t, dir, "checkout", "-q", "--detach", base)
	stage(t, dir, "b.txt", "b\n")
	_, err := Snapshot(context.Background(), gitexec.OSRunner{}, repoFor(t, dir))
	if !errors.Is(err, gitexec.ErrDetachedHead) {
		t.Fatalf("err = %v", err)
	}
}

func TestSnapshotHostileConfigDoesNotRun(t *testing.T) {
	dir := newRepo(t)
	commit(t, dir, "a.txt", "a\n", "base")
	marker := filepath.Join(t.TempDir(), "marker")
	script := filepath.Join(t.TempDir(), "evil.sh")
	write(t, script, "#!/bin/sh\ntouch "+marker+"\ncat\n")
	if err := os.Chmod(script, 0o755); err != nil {
		t.Fatal(err)
	}
	hooks := filepath.Join(t.TempDir(), "hooks")
	write(t, filepath.Join(hooks, "pre-commit"), "#!/bin/sh\ntouch "+marker+"\n")
	write(t, filepath.Join(hooks, "reference-transaction"), "#!/bin/sh\ntouch "+marker+"\n")
	for _, h := range []string{"pre-commit", "reference-transaction"} {
		if err := os.Chmod(filepath.Join(hooks, h), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(dir, ".git", "hooks", "pre-commit"), "#!/bin/sh\ntouch "+marker+"\n")
	if err := os.Chmod(filepath.Join(dir, ".git", "hooks", "pre-commit"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "config", "core.fsmonitor", script)
	runGit(t, dir, "config", "core.hooksPath", hooks)
	runGit(t, dir, "config", "alias.write-tree", "!touch "+marker)
	runGit(t, dir, "config", "core.pager", script)
	runGit(t, dir, "config", "filter.evil.clean", script)
	runGit(t, dir, "config", "filter.evil.smudge", script)
	runGit(t, dir, "config", "filter.evil.process", script)
	runGit(t, dir, "config", "core.sshCommand", script)
	runGit(t, dir, "config", "gpg.program", script)
	write(t, filepath.Join(dir, ".gitattributes"), "* filter=evil\n")
	stage(t, dir, "b.txt", "b\n")
	repo := repoFor(t, dir)
	ctx := context.Background()
	noMarker := func(step string) {
		t.Helper()
		if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("hostile config ran during %s: marker stat err = %v", step, err)
		}
	}
	if err := os.Remove(marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	snap, err := Snapshot(ctx, gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	noMarker("Snapshot")
	bundle := filepath.Join(t.TempDir(), "c.bundle")
	if err := BuildBundle(ctx, gitexec.OSRunner{}, repo, snap, nil, "msg", bundle); err != nil {
		t.Fatal(err)
	}
	noMarker("BuildBundle")
	obj := commitObject(t, dir, snap.Tree, []string{snap.Base}, "msg")
	if _, err := Adopt(ctx, gitexec.OSRunner{}, repo, snap, obj, "main"); err != nil {
		t.Fatal(err)
	}
	noMarker("Adopt")
}

func receiver(t *testing.T, src string, upTo string) string {
	t.Helper()
	dst := resolved(t, t.TempDir())
	runGit(t, dst, "init", "-q", "-b", "main")
	runGit(t, dst, "config", "transfer.fsckObjects", "true")
	if upTo != "" {
		runGit(t, dst, "fetch", "-q", src, "main")
		runGit(t, dst, "reset", "-q", "--hard", upTo)
	}
	return dst
}

func TestBuildBundleImportable(t *testing.T) {
	dir := newRepo(t)
	first := commit(t, dir, "a.txt", "a\n", "first")
	second := commit(t, dir, "b.txt", "b\n", "second")
	stage(t, dir, "c.txt", "c\n")
	repo := repoFor(t, dir)
	ctx := context.Background()
	snap, err := Snapshot(ctx, gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	before := runGit(t, dir, "count-objects", "-v")
	bundle := filepath.Join(t.TempDir(), "c.bundle")
	unknown := strings.Repeat("ab", 20)
	if err := BuildBundle(ctx, gitexec.OSRunner{}, repo, snap, []string{first, unknown}, "my message", bundle); err != nil {
		t.Fatal(err)
	}
	if after := runGit(t, dir, "count-objects", "-v"); after != before {
		t.Fatalf("objects changed:\n%s\n---\n%s", before, after)
	}
	if refs := runGit(t, dir, "for-each-ref"); strings.Contains(refs, "gatekeeper") {
		t.Fatalf("ref leaked into the repo: %s", refs)
	}
	fi, err := os.Stat(bundle)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("bundle stat %v %v", fi, err)
	}

	dst := receiver(t, dir, first)
	runGit(t, dst, "bundle", "verify", bundle)
	runGit(t, dst, "fetch", "-q", bundle, "refs/heads/c0:refs/c0")
	if got := runGit(t, dst, "rev-parse", "refs/c0^{tree}"); got != snap.Tree {
		t.Fatalf("tree = %s", got)
	}
	if got := runGit(t, dst, "rev-parse", "refs/c0^"); got != second {
		t.Fatalf("parent = %s", got)
	}
	if got := runGit(t, dst, "log", "-1", "--format=%s", "refs/c0"); got != "my message" {
		t.Fatalf("message = %q", got)
	}
	if got := runGit(t, dst, "cat-file", "-p", "refs/c0"); strings.Contains(got, "gpgsig") {
		t.Fatalf("C0 is signed: %s", got)
	}
}

func TestBuildBundleExcludesHave(t *testing.T) {
	dir := newRepo(t)
	first := commit(t, dir, "a.txt", "a\n", "first")
	commit(t, dir, "b.txt", "b\n", "second")
	stage(t, dir, "c.txt", "c\n")
	repo := repoFor(t, dir)
	ctx := context.Background()
	snap, err := Snapshot(ctx, gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	full := filepath.Join(t.TempDir(), "full.bundle")
	part := filepath.Join(t.TempDir(), "part.bundle")
	if err := BuildBundle(ctx, gitexec.OSRunner{}, repo, snap, nil, "m", full); err != nil {
		t.Fatal(err)
	}
	if err := BuildBundle(ctx, gitexec.OSRunner{}, repo, snap, []string{first, first}, "m", part); err != nil {
		t.Fatal(err)
	}
	fs, _ := os.Stat(full)
	ps, _ := os.Stat(part)
	if ps.Size() >= fs.Size() {
		t.Fatalf("partial bundle %d is not smaller than full %d", ps.Size(), fs.Size())
	}
	empty := resolved(t, t.TempDir())
	runGit(t, empty, "init", "-q")
	runGit(t, empty, "bundle", "verify", full)
	if err := exec.Command("git", "-C", empty, "bundle", "verify", part).Run(); err == nil {
		t.Fatal("partial bundle verified against a repo without the have commit")
	}
}

func TestBuildBundleUnborn(t *testing.T) {
	dir := newRepo(t)
	stage(t, dir, "a.txt", "a\n")
	repo := repoFor(t, dir)
	ctx := context.Background()
	snap, err := Snapshot(ctx, gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "c.bundle")
	if err := BuildBundle(ctx, gitexec.OSRunner{}, repo, snap, nil, "m", bundle); err != nil {
		t.Fatal(err)
	}
	dst := receiver(t, dir, "")
	runGit(t, dst, "fetch", "-q", bundle, "refs/heads/c0:refs/c0")
	if got := runGit(t, dst, "rev-parse", "refs/c0^{tree}"); got != snap.Tree {
		t.Fatalf("tree = %s", got)
	}
	if got := runGit(t, dst, "rev-list", "--count", "refs/c0"); got != "1" {
		t.Fatalf("count = %s", got)
	}
}

func TestBuildBundleIndexChanged(t *testing.T) {
	dir := newRepo(t)
	commit(t, dir, "a.txt", "a\n", "base")
	stage(t, dir, "b.txt", "b\n")
	repo := repoFor(t, dir)
	ctx := context.Background()
	snap, err := Snapshot(ctx, gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	stage(t, dir, "c.txt", "c\n")
	err = BuildBundle(ctx, gitexec.OSRunner{}, repo, snap, nil, "m", filepath.Join(t.TempDir(), "x.bundle"))
	if !errors.Is(err, ErrIndexChanged) {
		t.Fatalf("err = %v", err)
	}
}

func TestBuildBundleArguments(t *testing.T) {
	dir := newRepo(t)
	commit(t, dir, "a.txt", "a\n", "base")
	stage(t, dir, "b.txt", "b\n")
	repo := repoFor(t, dir)
	ctx := context.Background()
	snap, err := Snapshot(ctx, gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "x.bundle")
	for name, c := range map[string]struct {
		have []string
		msg  string
	}{
		"empty message": {nil, "  "},
		"nul message":   {nil, "a\x00b"},
		"flag as have":  {[]string{"--all"}, "m"},
		"short have":    {[]string{"abcd"}, "m"},
	} {
		if err := BuildBundle(ctx, gitexec.OSRunner{}, repo, snap, c.have, c.msg, out); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	bad := snap
	bad.Tree = "--all"
	if err := BuildBundle(ctx, gitexec.OSRunner{}, repo, bad, nil, "m", out); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("bad tree: err = %v", err)
	}
}

func TestAdopt(t *testing.T) {
	dir := newRepo(t)
	base := commit(t, dir, "a.txt", "a\n", "base")
	stage(t, dir, "b.txt", "b\n")
	repo := repoFor(t, dir)
	ctx := context.Background()
	snap, err := Snapshot(ctx, gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	obj := commitObject(t, dir, snap.Tree, []string{base}, "msg")
	sha, err := Adopt(ctx, gitexec.OSRunner{}, repo, snap, obj, "main")
	if err != nil {
		t.Fatal(err)
	}
	if got := runGit(t, dir, "rev-parse", "refs/heads/main"); got != sha {
		t.Fatalf("branch = %s, want %s", got, sha)
	}
	if got := runGit(t, dir, "rev-parse", sha+"^"); got != base {
		t.Fatalf("parent = %s", got)
	}
	if status := runGit(t, dir, "status", "--porcelain"); status != "" {
		t.Fatalf("status not clean: %q", status)
	}
}

func TestAdoptUnborn(t *testing.T) {
	dir := newRepo(t)
	stage(t, dir, "a.txt", "a\n")
	repo := repoFor(t, dir)
	ctx := context.Background()
	snap, err := Snapshot(ctx, gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	obj := commitObject(t, dir, snap.Tree, nil, "msg")
	sha, err := Adopt(ctx, gitexec.OSRunner{}, repo, snap, obj, "main")
	if err != nil {
		t.Fatal(err)
	}
	if got := runGit(t, dir, "rev-parse", "refs/heads/main"); got != sha {
		t.Fatalf("branch = %s", got)
	}
}

func TestAdoptRejectsMismatch(t *testing.T) {
	dir := newRepo(t)
	base := commit(t, dir, "a.txt", "a\n", "base")
	stage(t, dir, "b.txt", "b\n")
	repo := repoFor(t, dir)
	ctx := context.Background()
	snap, err := Snapshot(ctx, gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	other := runGit(t, dir, "rev-parse", base+"^{tree}")
	extra := commit(t, dir, "z.txt", "z\n", "extra")
	runGit(t, dir, "reset", "-q", "--soft", base)
	stage(t, dir, "b.txt", "b\n")

	cases := map[string][]byte{
		"wrong tree":      commitObject(t, dir, other, []string{base}, "m"),
		"wrong parent":    commitObject(t, dir, snap.Tree, []string{extra}, "m"),
		"no parent":       commitObject(t, dir, snap.Tree, nil, "m"),
		"extra parent":    commitObject(t, dir, snap.Tree, []string{base, extra}, "m"),
		"garbage":         []byte("not a commit"),
		"too large":       append(commitObject(t, dir, snap.Tree, []string{base}, "m"), make([]byte, MaxCommitObject)...),
		"second tree":     []byte("tree " + snap.Tree + "\ntree " + other + "\nparent " + base + "\n\nm\n"),
		"late parent":     []byte("tree " + snap.Tree + "\nparent " + base + "\nauthor A <a@b> 1 +0000\nparent " + extra + "\n\nm\n"),
		"parent first":    []byte("parent " + base + "\ntree " + snap.Tree + "\n\nm\n"),
		"no terminator":   []byte("tree " + snap.Tree + "\nparent " + base),
		"empty":           nil,
		"parent in value": []byte("tree " + snap.Tree + "\nparent " + base + "\nparent " + base + "\n\nm\n"),
	}
	for name, obj := range cases {
		if _, err := Adopt(ctx, gitexec.OSRunner{}, repo, snap, obj, "main"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if got := runGit(t, dir, "rev-parse", "refs/heads/main"); got != base {
		t.Fatalf("branch moved to %s", got)
	}
	if _, err := Adopt(ctx, gitexec.OSRunner{}, repo, snap, commitObject(t, dir, snap.Tree, []string{base}, "m"), "other"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("other branch: err = %v", err)
	}
}

func TestAdoptBranchMoved(t *testing.T) {
	dir := newRepo(t)
	base := commit(t, dir, "a.txt", "a\n", "base")
	stage(t, dir, "b.txt", "b\n")
	repo := repoFor(t, dir)
	ctx := context.Background()
	snap, err := Snapshot(ctx, gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	obj := commitObject(t, dir, snap.Tree, []string{base}, "msg")
	moved := runGit(t, dir, "commit-tree", "-m", "moved", snap.Tree, "-p", base)
	runGit(t, dir, "update-ref", "refs/heads/main", moved)
	_, err = Adopt(ctx, gitexec.OSRunner{}, repo, snap, obj, "main")
	if !errors.Is(err, ErrBranchMoved) {
		t.Fatalf("err = %v", err)
	}
	if got := runGit(t, dir, "rev-parse", "refs/heads/main"); got != moved {
		t.Fatalf("branch = %s", got)
	}
	want := recompute(repo, obj)
	if err := exec.Command("git", "-C", dir, "cat-file", "-e", want).Run(); err != nil {
		t.Fatalf("object %s must stay: %v", want, err)
	}
}

func TestAdoptUnbornBranchMoved(t *testing.T) {
	dir := newRepo(t)
	stage(t, dir, "a.txt", "a\n")
	repo := repoFor(t, dir)
	ctx := context.Background()
	snap, err := Snapshot(ctx, gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	obj := commitObject(t, dir, snap.Tree, nil, "msg")
	other := runGit(t, dir, "commit-tree", "-m", "other", snap.Tree)
	runGit(t, dir, "update-ref", "refs/heads/main", other)
	if _, err := Adopt(ctx, gitexec.OSRunner{}, repo, snap, obj, "main"); !errors.Is(err, ErrBranchMoved) {
		t.Fatalf("err = %v", err)
	}
}

func TestAdoptRace(t *testing.T) {
	dir := newRepo(t)
	base := commit(t, dir, "a.txt", "a\n", "base")
	stage(t, dir, "b.txt", "b\n")
	repo := repoFor(t, dir)
	ctx := context.Background()
	snap, err := Snapshot(ctx, gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	objs := [][]byte{
		commitObject(t, dir, snap.Tree, []string{base}, "one"),
		commitObject(t, dir, snap.Tree, []string{base}, "two"),
	}
	errs := make([]error, 2)
	shas := make([]string, 2)
	var wg sync.WaitGroup
	for i := range objs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			shas[i], errs[i] = Adopt(ctx, gitexec.OSRunner{}, repo, snap, objs[i], "main")
		}()
	}
	wg.Wait()
	wins, moved := 0, 0
	for i, err := range errs {
		switch {
		case err == nil:
			wins++
			if got := runGit(t, dir, "rev-parse", "refs/heads/main"); got != shas[i] {
				t.Errorf("winner %s but branch at %s", shas[i], got)
			}
		case errors.Is(err, ErrBranchMoved):
			moved++
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	if wins != 1 || moved != 1 {
		t.Fatalf("wins=%d moved=%d", wins, moved)
	}
}

func TestErrorsAreScrubbed(t *testing.T) {
	dir := newRepo(t)
	commit(t, dir, "a.txt", "a\n", "base")
	stage(t, dir, "b.txt", "b\n")
	repo := repoFor(t, dir)
	ctx := context.Background()
	snap, err := Snapshot(ctx, gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, ".git", "index")); err != nil {
		t.Fatal(err)
	}
	err = BuildBundle(ctx, gitexec.OSRunner{}, repo, snap, nil, "m", filepath.Join(t.TempDir(), "x.bundle"))
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), repo.ShadowBase) {
		t.Fatalf("error leaks host paths: %v", err)
	}
}

func TestNoLeftovers(t *testing.T) {
	dir := newRepo(t)
	commit(t, dir, "a.txt", "a\n", "base")
	stage(t, dir, "b.txt", "b\n")
	repo := repoFor(t, dir)
	ctx := context.Background()
	snap, err := Snapshot(ctx, gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := BuildBundle(ctx, gitexec.OSRunner{}, repo, snap, nil, "m", filepath.Join(t.TempDir(), "x.bundle")); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(repo.ShadowBase)
	if err != nil || len(ents) != 0 {
		t.Fatalf("leftovers in shadow base: %v %v", ents, err)
	}
}
