package scratch

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func receiver(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "recv")
	g(t, t.TempDir(), nil, "init", "-q", "--template=", "-b", "work", dir)
	return dir
}

func receive(t *testing.T, dir, bundle string) error {
	t.Helper()
	_, err := gitRaw(t, dir, nil, "-c", "transfer.fsckObjects=true", "-c", "fetch.fsck.badFilemode=error",
		"fetch", "--no-tags", "--no-recurse-submodules", "--quiet", bundle, "+refs/heads/*:refs/remotes/fork/*")
	return err
}

func refValue(t *testing.T, dir, ref string) string {
	t.Helper()
	return g(t, dir, nil, "rev-parse", "--verify", "-q", ref)
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func TestFetchedBundleRoundTripsIntoAFreshRepository(t *testing.T) {
	c := newChainEnv(t, 3)
	g(t, c.s.dir, nil, "update-ref", "refs/heads/side", c.tips[1])
	for b, i := range map[string]int{"main": 2, "side": 1, "feature/x": 0} {
		if err := c.repo.SetTracking(ctx(), "fork", b, c.tips[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.repo.SetTracking(ctx(), "other", "main", c.tips[0]); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "fetch.bundle")
	if err := c.repo.FetchedBundle(ctx(), "fork", nil, out, 1<<20); err != nil {
		t.Fatal(err)
	}
	heads := g(t, t.TempDir(), nil, "bundle", "list-heads", out)
	var names []string
	for _, line := range strings.Split(heads, "\n") {
		_, ref, _ := strings.Cut(line, " ")
		names = append(names, ref)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"refs/heads/feature/x", "refs/heads/main", "refs/heads/side"}) {
		t.Fatalf("bundle refs = %v", names)
	}
	dir := receiver(t)
	if err := receive(t, dir, out); err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]string{"main": c.tips[2], "side": c.tips[1], "feature/x": c.tips[0]} {
		if got := refValue(t, dir, "refs/remotes/fork/"+ref); got != want {
			t.Fatalf("%s = %s, want %s", ref, got, want)
		}
	}
	if got := g(t, dir, nil, "for-each-ref", "--format=%(refname)", "refs/remotes/other"); got != "" {
		t.Fatalf("other remote leaked: %q", got)
	}
}

func TestFetchedBundleExcludesWhatTheProxyHas(t *testing.T) {
	c := newChainEnv(t, 4)
	if err := c.repo.SetTracking(ctx(), "fork", "main", c.tips[3]); err != nil {
		t.Fatal(err)
	}
	full := filepath.Join(t.TempDir(), "full.bundle")
	if err := c.repo.FetchedBundle(ctx(), "fork", nil, full, 1<<20); err != nil {
		t.Fatal(err)
	}
	small := filepath.Join(t.TempDir(), "small.bundle")
	if err := c.repo.FetchedBundle(ctx(), "fork", []string{c.tips[2]}, small, 1<<20); err != nil {
		t.Fatal(err)
	}
	fs, ss := fileSize(t, full), fileSize(t, small)
	if ss >= fs {
		t.Fatalf("bundle with have is not smaller: %d >= %d", ss, fs)
	}
	if got := g(t, t.TempDir(), nil, "bundle", "list-heads", small); !strings.Contains(got, "refs/heads/main") {
		t.Fatalf("heads = %q", got)
	}
	g(t, c.s.dir, nil, "update-ref", "refs/heads/first", c.tips[2])
	first := c.s.bundle("have", "first")
	dir := receiver(t)
	if err := receive(t, dir, first); err != nil {
		t.Fatal(err)
	}
	if err := receive(t, dir, small); err != nil {
		t.Fatalf("receiver that has the have commits: %v", err)
	}
	if got := refValue(t, dir, "refs/remotes/fork/main"); got != c.tips[3] {
		t.Fatalf("main = %s", got)
	}
	if err := receive(t, receiver(t), small); err == nil {
		t.Fatal("a bundle with prerequisites imported into a repository without them")
	}
}

func fileSize(t *testing.T, p string) int64 {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}

func TestFetchedBundleNothingNewIsTyped(t *testing.T) {
	c := newChainEnv(t, 2)
	out := filepath.Join(t.TempDir(), "x.bundle")
	if err := c.repo.FetchedBundle(ctx(), "fork", nil, out, 1<<20); !errors.Is(err, ErrNothingToFetch) {
		t.Fatalf("no tracking refs: %v", err)
	}
	if err := c.repo.SetTracking(ctx(), "fork", "main", c.tips[1]); err != nil {
		t.Fatal(err)
	}
	if err := c.repo.FetchedBundle(ctx(), "fork", []string{c.tips[1]}, out, 1<<20); !errors.Is(err, ErrNothingToFetch) {
		t.Fatalf("have covers the tip: %v", err)
	}
	if err := c.repo.FetchedBundle(ctx(), "fork", []string{c.tips[1]}, out, 1<<20); err == nil {
		if _, serr := os.Stat(out); serr == nil {
			t.Fatal("output created")
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("output exists after nothing to fetch")
	}
	if len(dirNames(t, filepath.Dir(out))) != 0 {
		t.Fatalf("leftovers: %v", dirNames(t, filepath.Dir(out)))
	}
}

func TestFetchedBundleSkipsUnknownHaveIDsAndRefusesBadOnes(t *testing.T) {
	c := newChainEnv(t, 2)
	if err := c.repo.SetTracking(ctx(), "fork", "main", c.tips[1]); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "x.bundle")
	if err := c.repo.FetchedBundle(ctx(), "fork", []string{strings.Repeat("b", 40)}, out, 1<<20); err != nil {
		t.Fatalf("unknown have id: %v", err)
	}
	if err := os.Remove(out); err != nil {
		t.Fatal(err)
	}
	var many []string
	for i := range 257 {
		many = append(many, fmt.Sprintf("%040x", i+1))
	}
	bad := [][]string{{""}, {"main"}, {"HEAD"}, {"--all"}, {c.tips[0][:10]}, {strings.ToUpper(c.tips[0])}, {c.tips[0] + "\n"}, {"^" + c.tips[0]}, many}
	for _, h := range bad {
		if err := c.repo.FetchedBundle(ctx(), "fork", h, out, 1<<20); err == nil {
			t.Fatalf("accepted have %q", h[0])
		}
	}
	if err := c.repo.FetchedBundle(ctx(), "a/b", nil, out, 1<<20); err == nil {
		t.Fatal("bad remote accepted")
	}
	if err := c.repo.FetchedBundle(ctx(), "fork", nil, "", 1<<20); err == nil {
		t.Fatal("empty output path accepted")
	}
	if err := c.repo.FetchedBundle(ctx(), "fork", nil, out, 0); err == nil {
		t.Fatal("zero limit accepted")
	}
	if len(dirNames(t, dir)) != 0 {
		t.Fatalf("leftovers: %v", dirNames(t, dir))
	}
}

func TestFetchedBundleOverTheCapIsTooLargeAndLeavesNothing(t *testing.T) {
	c := newChainEnv(t, 3)
	if err := c.repo.SetTracking(ctx(), "fork", "main", c.tips[2]); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "x.bundle")
	err := c.repo.FetchedBundle(ctx(), "fork", nil, out, 100)
	var tl *TooLargeError
	if !errors.As(err, &tl) || !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want TooLargeError", err)
	}
	if tl.Limit != 100 {
		t.Fatalf("limit = %d", tl.Limit)
	}
	if len(dirNames(t, dir)) != 0 {
		t.Fatalf("leftovers: %v", dirNames(t, dir))
	}
}

func TestFetchedBundleStopsWritingOnceOverTheCap(t *testing.T) {
	e := newEnv(t, Config{})
	s := newSrc(t)
	var tip string
	for i := range 3 {
		var p []string
		if tip != "" {
			p = []string{tip}
		}
		blob := g(t, s.dir, []byte(strings.Repeat(string(rune('a'+i))+"0123456789abcdef\n", 200000)), "hash-object", "-w", "--stdin")
		tip = s.commit(s.tree(entry{"100644", "f", blob}), p...)
	}
	if err := e.repo.Import(ctx(), s.bundle("big")); err != nil {
		t.Fatal(err)
	}
	if err := e.repo.SetTracking(ctx(), "fork", "main", tip); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	err := e.repo.FetchedBundle(ctx(), "fork", nil, filepath.Join(dir, "x.bundle"), 1<<10)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if len(dirNames(t, dir)) != 0 {
		t.Fatalf("leftovers: %v", dirNames(t, dir))
	}
}

func TestFetchedBundleIsPrivateAtomicAndLeavesNoRefs(t *testing.T) {
	c := newChainEnv(t, 2)
	if err := c.repo.SetTracking(ctx(), "fork", "main", c.tips[1]); err != nil {
		t.Fatal(err)
	}
	before := c.refs(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "x.bundle")
	if err := os.WriteFile(out, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := c.repo.FetchedBundle(ctx(), "fork", nil, out, 1<<20); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", fi.Mode().Perm())
	}
	if names := dirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftovers: %v", names)
	}
	if after := c.refs(t); !slices.Equal(before, after) {
		t.Fatalf("refs changed: %v -> %v", before, after)
	}
	if err := receive(t, receiver(t), out); err != nil {
		t.Fatal(err)
	}
}

func TestFetchedBundleRefusesAnOutputDirThatIsNotThere(t *testing.T) {
	c := newChainEnv(t, 1)
	if err := c.repo.SetTracking(ctx(), "fork", "main", c.tips[0]); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "missing", "x.bundle")
	if err := c.repo.FetchedBundle(ctx(), "fork", nil, out, 1<<20); err == nil {
		t.Fatal("accepted")
	}
}

func TestFetchedBundleIgnoresAmbientGitEnvironment(t *testing.T) {
	c := newChainEnv(t, 1)
	if err := c.repo.SetTracking(ctx(), "fork", "main", c.tips[0]); err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	t.Setenv("GIT_DIR", other)
	t.Setenv("GIT_NAMESPACE", "elsewhere")
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.hooksPath")
	t.Setenv("GIT_CONFIG_VALUE_0", other)
	out := filepath.Join(t.TempDir(), "x.bundle")
	if err := c.repo.FetchedBundle(ctx(), "fork", nil, out, 1<<20); err != nil {
		t.Fatal(err)
	}
	if got := g(t, t.TempDir(), nil, "bundle", "list-heads", out); !strings.Contains(got, c.tips[0]+" refs/heads/main") {
		t.Fatalf("heads = %q", got)
	}
}

func TestRemoteBranchesListsValidTrackingBranchesSorted(t *testing.T) {
	c := newChainEnv(t, 2)
	for _, b := range []string{"zeta", "alpha", "feat/x"} {
		if err := c.repo.SetTracking(ctx(), "fork", b, c.tips[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.repo.SetTracking(ctx(), "other", "elsewhere", c.tips[1]); err != nil {
		t.Fatal(err)
	}
	got, err := c.repo.RemoteBranches(ctx(), "fork", 1000)
	if err != nil || strings.Join(got, ",") != "alpha,feat/x,zeta" {
		t.Fatalf("branches = %v err = %v", got, err)
	}
	none, err := c.repo.RemoteBranches(ctx(), "nobody", 1000)
	if err != nil || none == nil || len(none) != 0 {
		t.Fatalf("none = %#v err = %v", none, err)
	}
}

func TestRemoteBranchesOverTheCapIsTooLarge(t *testing.T) {
	c := newChainEnv(t, 2)
	for _, b := range []string{"a", "b", "c"} {
		if err := c.repo.SetTracking(ctx(), "fork", b, c.tips[1]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.repo.RemoteBranches(ctx(), "fork", 2); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if _, err := c.repo.RemoteBranches(ctx(), "-bad", 10); err == nil {
		t.Fatal("bad remote name accepted")
	}
}
