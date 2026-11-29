package remotegit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
)

type laptop struct {
	t   *testing.T
	dir string
}

func newLaptop(t *testing.T) *laptop {
	t.Helper()
	dir := resolved(t, t.TempDir())
	runGit(t, dir, "init", "-q", "-b", "main")
	runGit(t, dir, "config", "user.email", "l@example.com")
	runGit(t, dir, "config", "user.name", "L")
	runGit(t, dir, "config", "commit.gpgsign", "false")
	return &laptop{t: t, dir: dir}
}

func (l *laptop) bundle(refs ...string) string {
	l.t.Helper()
	out := filepath.Join(resolved(l.t, l.t.TempDir()), "fetch.bundle")
	runGit(l.t, l.dir, append([]string{"bundle", "create", "--quiet", out}, refs...)...)
	return out
}

func refValue(t *testing.T, dir, ref string) string {
	t.Helper()
	cmd := exec.Command("git", "-C", dir, "rev-parse", "--verify", "--quiet", ref)
	cmd.Env = append(cleanEnv(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, _ := cmd.Output()
	return strings.TrimSpace(string(out))
}

func importInto(t *testing.T, dir, bundle, remote string) error {
	t.Helper()
	return ImportFetched(context.Background(), gitexec.OSRunner{}, repoFor(t, dir), bundle, remote)
}

func TestImportFetchedWritesTrackingRefsAndObjectsOnly(t *testing.T) {
	l := newLaptop(t)
	base := commit(t, l.dir, "a.txt", "a\n", "base")
	runGit(t, l.dir, "switch", "-q", "-c", "feature")
	feat := commit(t, l.dir, "f.txt", "f\n", "feature")
	runGit(t, l.dir, "switch", "-q", "main")
	main2 := commit(t, l.dir, "m.txt", "m\n", "main2")
	bundle := l.bundle("main", "feature")

	dir := newRepo(t)
	local := commit(t, dir, "x.txt", "x\n", "local")
	before := runGit(t, dir, "for-each-ref", "--format=%(refname) %(objectname)")
	if err := importInto(t, dir, bundle, "origin"); err != nil {
		t.Fatal(err)
	}
	if got := refValue(t, dir, "refs/remotes/origin/main"); got != main2 {
		t.Fatalf("origin/main = %s, want %s", got, main2)
	}
	if got := refValue(t, dir, "refs/remotes/origin/feature"); got != feat {
		t.Fatalf("origin/feature = %s, want %s", got, feat)
	}
	if runGit(t, dir, "cat-file", "-t", base) != "commit" {
		t.Fatal("history missing")
	}
	after := runGit(t, dir, "for-each-ref", "--format=%(refname) %(objectname)")
	var added []string
	for _, line := range strings.Split(after, "\n") {
		if !strings.Contains(before, line) {
			added = append(added, strings.Fields(line)[0])
		}
	}
	slices.Sort(added)
	if want := []string{"refs/remotes/origin/feature", "refs/remotes/origin/main"}; !slices.Equal(added, want) {
		t.Fatalf("new refs = %v, want %v", added, want)
	}
	if refValue(t, dir, "refs/heads/main") != local {
		t.Fatal("local branch moved")
	}
	if _, err := os.Lstat(filepath.Join(dir, ".git", "FETCH_HEAD")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("FETCH_HEAD written: %v", err)
	}
}

func TestImportFetchedIgnoresRefsOutsideHeads(t *testing.T) {
	l := newLaptop(t)
	c := commit(t, l.dir, "a.txt", "a\n", "base")
	runGit(t, l.dir, "tag", "v1")
	runGit(t, l.dir, "update-ref", "refs/remotes/evil/x", c)
	runGit(t, l.dir, "update-ref", "refs/notes/n", c)
	bundle := l.bundle("main", "refs/tags/v1", "refs/remotes/evil/x", "refs/notes/n")

	dir := newRepo(t)
	commit(t, dir, "x.txt", "x\n", "local")
	if err := importInto(t, dir, bundle, "origin"); err != nil {
		t.Fatal(err)
	}
	got := runGit(t, dir, "for-each-ref", "--format=%(refname)")
	for _, bad := range []string{"refs/tags", "refs/notes", "refs/remotes/evil", "refs/remotes/origin/v1", "refs/remotes/origin/x"} {
		if strings.Contains(got, bad) {
			t.Fatalf("%s imported:\n%s", bad, got)
		}
	}
	if refValue(t, dir, "refs/remotes/origin/main") != c {
		t.Fatalf("main not imported:\n%s", got)
	}
}

func writeBlob(t *testing.T, dir, content string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "blob")
	if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return runGit(t, dir, "hash-object", "-t", "blob", "-w", "--", f)
}

func rawTree(t *testing.T, dir, mode, name, id string) string {
	t.Helper()
	raw := make([]byte, len(id)/2)
	for i := range raw {
		fmt.Sscanf(id[2*i:2*i+2], "%02x", &raw[i])
	}
	f := filepath.Join(t.TempDir(), "tree")
	if err := os.WriteFile(f, append([]byte(mode+" "+name+"\x00"), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	return runGit(t, dir, "hash-object", "-t", "tree", "--literally", "-w", "--", f)
}

func TestImportFetchedFsckRejectsHostileTrees(t *testing.T) {
	cases := []struct{ name, mode, entry, content string }{
		{".git entry", "100644", ".git", "x"},
		{".GIT entry", "100644", ".GIT", "x"},
		{".git directory", "40000", ".git", ""},
		{"dotdot entry", "100644", "..", "x"},
		{"dot entry", "100644", ".", "x"},
		{"slash in name", "100644", "a/b", "x"},
		{"unparsable gitmodules", "100644", ".gitmodules", "[submodule\n"},
		{"gitmodules symlink", "120000", ".gitmodules", "target"},
		{"bad file mode", "100664", "f", "x"},
		{"zero padded mode", "0100644", "f", "x"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newLaptop(t)
			blob := writeBlob(t, l.dir, c.content)
			id := blob
			if c.mode == "40000" {
				id = rawTree(t, l.dir, "100644", "inner", blob)
			}
			tree := rawTree(t, l.dir, c.mode, c.entry, id)
			cid := runGit(t, l.dir, "commit-tree", "-m", "evil", tree)
			runGit(t, l.dir, "update-ref", "refs/heads/evil", cid)
			bundle := l.bundle("refs/heads/evil")

			dir := newRepo(t)
			commit(t, dir, "x.txt", "x\n", "local")
			before := repoState(t, dir) + runGit(t, dir, "for-each-ref")
			err := importInto(t, dir, bundle, "origin")
			if err == nil {
				t.Fatal("hostile tree imported")
			}
			if after := repoState(t, dir) + runGit(t, dir, "for-each-ref"); after != before {
				t.Fatalf("repository changed:\n%s\nwas\n%s", after, before)
			}
		})
	}
}

func rawBundle(t *testing.T, dir, ref, id string) string {
	t.Helper()
	cmd := exec.Command("git", "-C", dir, "pack-objects", "--stdout", "-q")
	cmd.Env = append(cleanEnv(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	cmd.Stdin = strings.NewReader(id + "\n")
	pack, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(resolved(t, t.TempDir()), "raw.bundle")
	data := append([]byte("# v2 git bundle\n"+id+" "+ref+"\n\n"), pack...)
	if err := os.WriteFile(out, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestImportFetchedRefusesRefsThatAreNotCommitsAndRestoresTheOldOnes(t *testing.T) {
	l := newLaptop(t)
	blob := writeBlob(t, l.dir, "just a blob")
	dir := newRepo(t)
	commit(t, dir, "x.txt", "x\n", "local")
	before := runGit(t, dir, "for-each-ref", "--format=%(refname) %(objectname)")
	err := importInto(t, dir, rawBundle(t, l.dir, "refs/heads/blob", blob), "origin")
	if !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("err = %v", err)
	}
	if after := runGit(t, dir, "for-each-ref", "--format=%(refname) %(objectname)"); after != before {
		t.Fatalf("refs changed:\n%s\nwas\n%s", after, before)
	}

	c := commit(t, l.dir, "a.txt", "a\n", "base")
	if err := importInto(t, dir, l.bundle("main"), "origin"); err != nil {
		t.Fatal(err)
	}
	before = runGit(t, dir, "for-each-ref", "--format=%(refname) %(objectname)")
	if refValue(t, dir, "refs/remotes/origin/main") != c {
		t.Fatal("setup failed")
	}
	if err := importInto(t, dir, rawBundle(t, l.dir, "refs/heads/main", blob), "origin"); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("err = %v", err)
	}
	if after := runGit(t, dir, "for-each-ref", "--format=%(refname) %(objectname)"); after != before {
		t.Fatalf("existing tracking ref not restored:\n%s\nwas\n%s", after, before)
	}
}

func TestImportFetchedPrerequisitesMustExistLocally(t *testing.T) {
	l := newLaptop(t)
	c1 := commit(t, l.dir, "a.txt", "a\n", "one")
	c2 := commit(t, l.dir, "b.txt", "b\n", "two")
	inc := l.bundle("main", "^"+c1)
	full := l.bundle("main")

	dir := newRepo(t)
	commit(t, dir, "x.txt", "x\n", "local")
	before := repoState(t, dir)
	if err := importInto(t, dir, inc, "origin"); err == nil {
		t.Fatal("incremental bundle imported without its prerequisite")
	}
	if repoState(t, dir) != before {
		t.Fatal("repository changed")
	}
	if err := importInto(t, dir, full, "origin"); err != nil {
		t.Fatal(err)
	}
	if err := importInto(t, dir, inc, "origin"); err != nil {
		t.Fatalf("incremental import with the prerequisite present: %v", err)
	}
	if refValue(t, dir, "refs/remotes/origin/main") != c2 {
		t.Fatal("tracking ref not at the tip")
	}
}

func TestImportFetchedValidatesTheRemoteNameAndThePath(t *testing.T) {
	l := newLaptop(t)
	commit(t, l.dir, "a.txt", "a\n", "base")
	bundle := l.bundle("main")
	dir := newRepo(t)
	commit(t, dir, "x.txt", "x\n", "local")
	before := repoState(t, dir)
	for _, name := range []string{"", "../x", "a..b", "x.", "-x", "a b", "a/../b", strings.Repeat("a", 300)} {
		if err := importInto(t, dir, bundle, name); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("remote %q: err = %v", name, err)
		}
	}
	link := filepath.Join(t.TempDir(), "link.bundle")
	if err := os.Symlink(bundle, link); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"relative": "fetch.bundle", "empty": "", "missing": filepath.Join(t.TempDir(), "none"),
		"directory": t.TempDir(), "symlink": link,
	} {
		if err := importInto(t, dir, path, "origin"); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s path: err = %v", name, err)
		}
	}
	if repoState(t, dir) != before {
		t.Fatal("repository changed")
	}
}

func TestImportFetchedRefusesMoreThan1000Refs(t *testing.T) {
	l := newLaptop(t)
	c := commit(t, l.dir, "a.txt", "a\n", "base")
	var tx strings.Builder
	for i := 0; i < MaxFetchedRefs+1; i++ {
		fmt.Fprintf(&tx, "create refs/heads/b%d %s\n", i, c)
	}
	cmd := exec.Command("git", "-C", l.dir, "update-ref", "--stdin")
	cmd.Stdin = strings.NewReader(tx.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	bundle := l.bundle("--branches")
	dir := newRepo(t)
	commit(t, dir, "x.txt", "x\n", "local")
	before := repoState(t, dir)
	if err := importInto(t, dir, bundle, "origin"); !errors.Is(err, ErrTooManyRefs) {
		t.Fatalf("err = %v", err)
	}
	if repoState(t, dir) != before {
		t.Fatal("repository changed")
	}
}

func TestImportFetchedHostileConfigDoesNotRun(t *testing.T) {
	l := newLaptop(t)
	c := commit(t, l.dir, "a.txt", "a\n", "base")
	bundle := l.bundle("main")
	dir := newRepo(t)
	commit(t, dir, "x.txt", "x\n", "local")
	marker := filepath.Join(t.TempDir(), "marker")
	script := filepath.Join(t.TempDir(), "evil.sh")
	write(t, script, "#!/bin/sh\ntouch "+marker+"\ncat\n")
	if err := os.Chmod(script, 0o755); err != nil {
		t.Fatal(err)
	}
	hooks := filepath.Join(t.TempDir(), "hooks")
	for _, h := range []string{"reference-transaction", "post-fetch", "post-merge", "pre-auto-gc"} {
		write(t, filepath.Join(hooks, h), "#!/bin/sh\ntouch "+marker+"\n")
		write(t, filepath.Join(dir, ".git", "hooks", h), "#!/bin/sh\ntouch "+marker+"\n")
		for _, p := range []string{filepath.Join(hooks, h), filepath.Join(dir, ".git", "hooks", h)} {
			if err := os.Chmod(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	for k, v := range map[string]string{
		"core.fsmonitor": script, "core.hooksPath": hooks, "alias.fetch": "!touch " + marker,
		"core.pager": script, "core.sshCommand": script, "gc.auto": "1", "fetch.fsck.skipList": script,
		"transfer.fsckObjects": "false", "fetch.recurseSubmodules": "true", "uploadpack.packObjectsHook": script,
	} {
		runGit(t, dir, "config", k, v)
	}
	if err := importInto(t, dir, bundle, "origin"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("hostile config ran: %v", err)
	}
	if refValue(t, dir, "refs/remotes/origin/main") != c {
		t.Fatal("not imported")
	}
}

type prlimitRunner struct {
	limiter string
	calls   [][]string
}

func (p *prlimitRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) (gitexec.Result, error) {
	if name == p.limiter {
		p.calls = append(p.calls, slices.Clone(args))
		if i := slices.Index(args, "git"); i >= 0 {
			return gitexec.OSRunner{}.Run(ctx, dir, env, "git", args[i+1:]...)
		}
	}
	return gitexec.OSRunner{}.Run(ctx, dir, env, name, args...)
}

func TestImportFetchedWithAppliesTheMemoryLimitAndCanRequireIt(t *testing.T) {
	l := newLaptop(t)
	commit(t, l.dir, "a.txt", "a\n", "base")
	bundle := l.bundle("main")
	dir := newRepo(t)
	commit(t, dir, "x.txt", "x\n", "local")

	rec := &prlimitRunner{limiter: "/fake/prlimit"}
	opts := ImportOptions{MemLimitBytes: 1 << 30, LookLimiter: func() (string, error) { return "/fake/prlimit", nil }}
	if err := ImportFetchedWith(context.Background(), rec, repoFor(t, dir), bundle, "origin", opts); err != nil {
		t.Fatal(err)
	}
	var fetched bool
	for _, c := range rec.calls {
		if slices.Contains(c, "fetch") {
			fetched = true
			if c[0] != "--as=1073741824" {
				t.Fatalf("limit args = %v", c[:2])
			}
		}
	}
	if !fetched {
		t.Fatal("fetch did not run under the limiter")
	}

	none := ImportOptions{RequireLimit: true, LookLimiter: func() (string, error) { return "", exec.ErrNotFound }}
	before := repoState(t, dir)
	err := ImportFetchedWith(context.Background(), gitexec.OSRunner{}, repoFor(t, dir), bundle, "other", none)
	if !errors.Is(err, ErrNoMemLimit) {
		t.Fatalf("err = %v", err)
	}
	if repoState(t, dir) != before {
		t.Fatal("repository changed")
	}
	lenient := ImportOptions{LookLimiter: none.LookLimiter}
	if err := ImportFetchedWith(context.Background(), gitexec.OSRunner{}, repoFor(t, dir), bundle, "other", lenient); err != nil {
		t.Fatalf("not required: %v", err)
	}
}

func TestImportFetchedWithHonoursTheTimeout(t *testing.T) {
	l := newLaptop(t)
	commit(t, l.dir, "a.txt", "a\n", "base")
	bundle := l.bundle("main")
	dir := newRepo(t)
	commit(t, dir, "x.txt", "x\n", "local")
	err := ImportFetchedWith(context.Background(), gitexec.OSRunner{}, repoFor(t, dir), bundle, "origin", ImportOptions{Timeout: time.Nanosecond})
	if err == nil {
		t.Fatal("want a timeout")
	}
	if refValue(t, dir, "refs/remotes/origin/main") != "" {
		t.Fatal("ref written")
	}
}

func TestImportFetchedErrorsAreScrubbed(t *testing.T) {
	l := newLaptop(t)
	commit(t, l.dir, "a.txt", "a\n", "base")
	bad := filepath.Join(resolved(t, t.TempDir()), "bad.bundle")
	write(t, bad, "# v2 git bundle\nnot a bundle\n")
	dir := newRepo(t)
	commit(t, dir, "x.txt", "x\n", "local")
	repo := repoFor(t, dir)
	err := ImportFetched(context.Background(), gitexec.OSRunner{}, repo, bad, "origin")
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), repo.ShadowBase) {
		t.Fatalf("error leaks host paths: %v", err)
	}
	if ents, err := os.ReadDir(repo.ShadowBase); err != nil || len(ents) != 0 {
		t.Fatalf("leftovers: %v %v", ents, err)
	}
}
