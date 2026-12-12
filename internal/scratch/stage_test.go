package scratch

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func lines(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	l := strings.Split(strings.TrimSpace(s), "\n")
	sort.Strings(l)
	return l
}

func (e *env) gitOut(t *testing.T, args ...string) string {
	t.Helper()
	return g(t, e.repo.Dir, nil, append([]string{"--git-dir=" + e.repo.Dir + "/.git", "--work-tree=" + e.repo.Dir}, args...)...)
}

func worktreeFiles(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Name() == ".git" && d.IsDir() {
			return filepath.SkipDir
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			out = append(out, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

func TestStageMatchesDiff(t *testing.T) {
	e := newEnv(t, Config{})
	h := importPair(t, e, nil, nil, func(s *src) ([]entry, []entry) {
		a, b := s.blob("one\n"), s.blob("two\n")
		return []entry{{"100644", "f", a}, {"100644", "gone", a}}, []entry{{"100644", "f", b}, {"100644", "added", b}}
	})
	if err := e.repo.Stage(ctx(), h.base, h.tree); err != nil {
		t.Fatal(err)
	}
	if got := e.gitOut(t, "rev-parse", "HEAD"); got != h.base {
		t.Fatalf("HEAD = %s, want base %s", got, h.base)
	}
	if got := e.gitOut(t, "symbolic-ref", "HEAD"); got != "refs/heads/work" {
		t.Fatalf("HEAD -> %s", got)
	}
	if got := e.gitOut(t, "write-tree"); got != h.tree {
		t.Fatalf("index tree = %s, want %s", got, h.tree)
	}
	if got := e.gitOut(t, "status", "--porcelain=v1", "--untracked-files=all"); strings.Contains(got, "??") || strings.Contains(got, " M") || strings.Contains(got, " D") {
		t.Fatalf("worktree differs from index:\n%s", got)
	}
	cached := lines(e.gitOut(t, "diff", "--cached", "--no-renames", "--name-only"))
	p, err := e.repo.Diff(ctx(), h.base, h.tree)
	if err != nil {
		t.Fatal(err)
	}
	var fromPatch []string
	for l := range strings.SplitSeq(p.Stat, "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[1] == "|" {
			fromPatch = append(fromPatch, f[0])
		}
	}
	sort.Strings(fromPatch)
	if strings.Join(cached, ",") != strings.Join(fromPatch, ",") {
		t.Fatalf("cached files %v != diff files %v", cached, fromPatch)
	}
	stat := e.gitOut(t, "diff", "--cached", "--stat=200", "--no-renames")
	if strings.TrimSpace(stat) != strings.TrimSpace(p.Stat) {
		t.Fatalf("stat differs:\n%s\nvs\n%s", stat, p.Stat)
	}
}

func TestStageUnborn(t *testing.T) {
	e := newEnv(t, Config{})
	s := newSrc(t)
	tree := s.tree(entry{"100644", "f", s.blob("x\n")})
	s.commit(tree)
	if err := e.repo.Import(ctx(), s.bundle("u")); err != nil {
		t.Fatal(err)
	}
	if err := e.repo.Stage(ctx(), "", tree); err != nil {
		t.Fatal(err)
	}
	if _, err := gitRaw(t, e.repo.Dir, nil, "--git-dir="+e.repo.Dir+"/.git", "rev-parse", "--verify", "-q", "HEAD"); err == nil {
		t.Fatal("HEAD must be unborn")
	}
	if got := e.gitOut(t, "write-tree"); got != tree {
		t.Fatalf("index tree = %s", got)
	}
	if got := worktreeFiles(t, e.repo.Dir); len(got) != 1 || got[0] != "f" {
		t.Fatalf("worktree = %v", got)
	}
}

func TestStageRepeatedLeavesNoLeftovers(t *testing.T) {
	e := newEnv(t, Config{})
	s := newSrc(t)
	a, b := s.blob("a\n"), s.blob("b\n")
	t1 := s.tree(entry{"100644", "old1", a}, entry{"100644", "old2", a})
	c1 := s.commit(t1)
	sub := s.tree(entry{"100644", "inner", b})
	t2 := s.tree(entry{"100644", "new", b}, entry{"40000", "sub", sub})
	c2 := s.commit(t2, c1)
	t3 := s.tree(entry{"100644", "only", a})
	s.commit(t3, c2)
	if err := e.repo.Import(ctx(), s.bundle("r")); err != nil {
		t.Fatal(err)
	}
	if err := e.repo.Stage(ctx(), "", t1); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.repo.Dir, "junk"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(e.repo.Dir, "junkdir", "deep"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.repo.Dir, "junkdir", "deep", "x"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.repo.Stage(ctx(), c1, t2); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(worktreeFiles(t, e.repo.Dir), ","); got != "new,sub/inner" {
		t.Fatalf("worktree = %s", got)
	}
	if err := e.repo.Stage(ctx(), c2, t3); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(worktreeFiles(t, e.repo.Dir), ","); got != "only" {
		t.Fatalf("worktree = %s", got)
	}
	if got := e.gitOut(t, "rev-parse", "HEAD"); got != c2 {
		t.Fatalf("HEAD = %s", got)
	}
	if got := e.gitOut(t, "status", "--porcelain=v1", "--ignored", "--untracked-files=all"); strings.Contains(got, "!!") || strings.Contains(got, "??") {
		t.Fatalf("leftovers:\n%s", got)
	}
}

func TestStageNeverFollowsSymlinks(t *testing.T) {
	outside := t.TempDir()
	cases := map[string]func(t *testing.T, e *env) error{
		"dir after symlink in earlier stage": func(t *testing.T, e *env) error {
			s := newSrc(t)
			link := s.blob(outside)
			t1 := s.tree(entry{"120000", "d", link})
			c1 := s.commit(t1)
			sub := s.tree(entry{"100644", "pwned", s.blob("evil\n")})
			t2 := s.tree(entry{"40000", "d", sub})
			s.commit(t2, c1)
			if err := e.repo.Import(ctx(), s.bundle("s")); err != nil {
				t.Fatal(err)
			}
			if err := e.repo.Stage(ctx(), "", t1); err != nil {
				t.Fatal(err)
			}
			return e.repo.Stage(ctx(), c1, t2)
		},
		"symlink and dir with the same name in one tree": func(t *testing.T, e *env) error {
			s := &src{t: t, dir: e.repo.Dir}
			link := s.blob(outside)
			sub := s.tree(entry{"100644", "pwned", s.blob("evil\n")})
			tree := s.rawTree(entry{"120000", "d", link}, entry{"40000", "d", sub})
			return e.repo.Stage(ctx(), "", tree)
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, Config{})
			t.Logf("stage result: %v", run(t, e))
			entries, err := os.ReadDir(outside)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("stage wrote outside the worktree: %v", entries)
			}
		})
	}
}

func TestStageRejectsBadArguments(t *testing.T) {
	e := newEnv(t, Config{})
	missing := strings.Repeat("a", 40)
	for name, args := range map[string][2]string{
		"missing tree": {"", missing},
		"option tree":  {"", "--help"},
		"option base":  {"-x", missing},
	} {
		t.Run(name, func(t *testing.T) {
			if err := e.repo.Stage(ctx(), args[0], args[1]); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestStageCheckoutWritesSymlinksAsPlainFilesWithTargetText(t *testing.T) {
	outside := t.TempDir()
	e := newEnv(t, Config{})
	s := &src{t: t, dir: e.repo.Dir}
	tree := s.tree(entry{"120000", "link", s.blob(outside)}, entry{"100644", "f", s.blob("x\n")})
	if err := e.repo.Stage(ctx(), "", tree); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(e.repo.Dir, "link"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		t.Fatal("symlink created in staging checkout")
	}
	data, err := os.ReadFile(filepath.Join(e.repo.Dir, "link"))
	if err != nil || string(data) != outside {
		t.Fatalf("content %q, %v", data, err)
	}
}

func TestStageIgnoresTreeAttributes(t *testing.T) {
	e := newEnv(t, Config{})
	s := &src{t: t, dir: e.repo.Dir}
	tree := s.tree(
		entry{"100644", ".gitattributes", s.blob("* ident\n* text eol=crlf\n")},
		entry{"100644", "f", s.blob("$Id$\nline\n")},
	)
	if err := e.repo.Stage(ctx(), "", tree); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(e.repo.Dir, "f"))
	if err != nil || string(data) != "$Id$\nline\n" {
		t.Fatalf("content %q, %v", data, err)
	}
}
