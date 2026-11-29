package scratch

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const testRepoID = "0123456789abcdef0123456789abcdef"

func gitEnv() []string {
	return append(os.Environ(),
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
		"GIT_AUTHOR_DATE=1700000000 +0000", "GIT_COMMITTER_DATE=1700000000 +0000",
	)
}

func gitRaw(t *testing.T, dir string, stdin []byte, args ...string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = gitEnv()
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.Bytes(), fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, errb.String())
	}
	return out.Bytes(), nil
}

func g(t *testing.T, dir string, stdin []byte, args ...string) string {
	t.Helper()
	out, err := gitRaw(t, dir, stdin, args...)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

type src struct {
	t   *testing.T
	dir string
}

func newSrc(t *testing.T) *src {
	t.Helper()
	d := filepath.Join(t.TempDir(), "src")
	g(t, t.TempDir(), nil, "init", "-q", "--template=", "-b", "main", d)
	return &src{t: t, dir: d}
}

func (s *src) blob(content string) string {
	return g(s.t, s.dir, []byte(content), "hash-object", "-w", "--stdin")
}

type entry struct {
	mode, name, blob string
}

func (s *src) tree(entries ...entry) string {
	sorted := append([]entry{}, entries...)
	key := func(e entry) string {
		if e.mode == "40000" {
			return e.name + "/"
		}
		return e.name
	}
	sort.SliceStable(sorted, func(i, j int) bool { return key(sorted[i]) < key(sorted[j]) })
	return s.rawTree(sorted...)
}

func (s *src) rawTree(entries ...entry) string {
	var buf bytes.Buffer
	for _, e := range entries {
		raw, err := hex.DecodeString(e.blob)
		if err != nil {
			s.t.Fatal(err)
		}
		fmt.Fprintf(&buf, "%s %s\x00", e.mode, e.name)
		buf.Write(raw)
	}
	return g(s.t, s.dir, buf.Bytes(), "hash-object", "-t", "tree", "-w", "--stdin", "--literally")
}

func (s *src) commit(tree string, parents ...string) string {
	args := []string{"commit-tree", tree, "-m", "x"}
	for _, p := range parents {
		args = append(args, "-p", p)
	}
	c := g(s.t, s.dir, nil, args...)
	g(s.t, s.dir, nil, "update-ref", "refs/heads/main", c)
	return c
}

func (s *src) rawCommit(body string) string {
	c := g(s.t, s.dir, []byte(body), "hash-object", "-t", "commit", "-w", "--stdin", "--literally")
	g(s.t, s.dir, nil, "update-ref", "refs/heads/main", c)
	return c
}

func (s *src) bundle(name string, revs ...string) string {
	out := filepath.Join(s.t.TempDir(), name+".bundle")
	if len(revs) == 0 {
		revs = []string{"main"}
	}
	g(s.t, s.dir, nil, append([]string{"bundle", "create", out}, revs...)...)
	return out
}

func singleFile(t *testing.T, e func(s *src, b string) entry) string {
	t.Helper()
	s := newSrc(t)
	b := s.blob("hi\n")
	s.commit(s.tree(e(s, b)))
	return s.bundle("one")
}

type fixture struct {
	name   string
	build  func(t *testing.T) string
	reject bool
}

func entryFixture(name, ename, mode string, reject bool) fixture {
	return fixture{name: name, reject: reject, build: func(t *testing.T) string {
		return singleFile(t, func(s *src, b string) entry { return entry{mode, ename, b} })
	}}
}

func commitFixture(name, headers string) fixture {
	return fixture{name: name, reject: true, build: func(t *testing.T) string {
		s := newSrc(t)
		b := s.blob("hi\n")
		tree := s.tree(entry{"100644", "f", b})
		s.rawCommit("tree " + tree + "\n" + headers + "msg\n")
		return s.bundle("c")
	}}
}

func fixtures() []fixture {
	return []fixture{
		entryFixture("benign", "file", "100644", false),
		entryFixture("benign-executable", "run.sh", "100755", false),
		entryFixture("benign-dotgitignore", ".gitignore", "100644", false),
		entryFixture("benign-dotgit-prefix", ".github", "100644", false),
		entryFixture("benign-symlink", "link", "120000", false),
		entryFixture("dotgit", ".git", "100644", true),
		entryFixture("dotgit-upper", ".GIT", "100644", true),
		entryFixture("git-tilde", "GIT~1", "100644", true),
		entryFixture("dotgit-space", ".git ", "100644", true),
		entryFixture("dotgit-dots", ".git...", "100644", true),
		entryFixture("dotdot", "..", "100644", true),
		entryFixture("dot", ".", "100644", true),
		entryFixture("slash", "a/b", "100644", true),
		entryFixture("zero-padded-mode", "x", "0100644", true),
		entryFixture("gitmodules-symlink", ".gitmodules", "120000", true),
		entryFixture("bad-filemode", "x", "100666", true),
		entryFixture("gitattributes-symlink", ".gitattributes", "120000", true),
		entryFixture("gitignore-symlink", ".gitignore", "120000", true),
		entryFixture("mailmap-symlink", ".mailmap", "120000", true),
		{name: "unsorted", reject: true, build: func(t *testing.T) string {
			s := newSrc(t)
			b := s.blob("hi\n")
			s.commit(s.rawTree(entry{"100644", "b", b}, entry{"100644", "a", b}))
			return s.bundle("u")
		}},
		{name: "duplicate", reject: true, build: func(t *testing.T) string {
			s := newSrc(t)
			b := s.blob("hi\n")
			s.commit(s.rawTree(entry{"100644", "a", b}, entry{"100644", "a", b}))
			return s.bundle("d")
		}},
		{name: "gitmodules-bad-urls", reject: true, build: func(t *testing.T) string {
			s := newSrc(t)
			b := s.blob("[submodule \"x\"]\n\tpath = ../../evil\n\turl = -u./payload\n[submodule \"../y\"]\n\tpath = y\n\turl = ext::sh -c id\n")
			s.commit(s.tree(entry{"100644", ".gitmodules", b}))
			return s.bundle("m")
		}},
		{name: "gitmodules-unparsable", reject: true, build: func(t *testing.T) string {
			s := newSrc(t)
			b := s.blob("[submodule \"x\"\n\tpath = y\n")
			s.commit(s.tree(entry{"100644", ".gitmodules", b}))
			return s.bundle("m2")
		}},
		commitFixture("no-committer", "author t <t@x> 1700000000 +0000\n\n"),
		commitFixture("author-no-email", "author t 1700000000 +0000\ncommitter t <t@x> 1700000000 +0000\n\n"),
		commitFixture("huge-date", "author t <t@x> 99999999999999999999 +0000\ncommitter t <t@x> 1700000000 +0000\n\n"),
		commitFixture("nul-in-commit", "author t <t@x> 1700000000 +0000\ncommitter t <t@x> 1700000000 +0000\n\nbody\x00more\n"),
		{name: "forged-gpgsig-accepted", build: func(t *testing.T) string {
			s := newSrc(t)
			b := s.blob("hi\n")
			tree := s.tree(entry{"100644", "f", b})
			s.rawCommit("tree " + tree + "\nauthor t <t@x> 1700000000 +0000\ncommitter t <t@x> 1700000000 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n forged\n -----END PGP SIGNATURE-----\nx-evil header\n\nmsg\n")
			return s.bundle("f")
		}},
		{name: "extra-refs-accepted", build: func(t *testing.T) string {
			s := newSrc(t)
			b := s.blob("hi\n")
			c := s.commit(s.tree(entry{"100644", "f", b}))
			g(t, s.dir, nil, "update-ref", "refs/tags/t", c)
			g(t, s.dir, nil, "update-ref", "refs/notes/n", c)
			g(t, s.dir, nil, "update-ref", "refs/remotes/o/x", c)
			g(t, s.dir, nil, "update-ref", "refs/replace/"+b, s.blob("other\n"))
			out := filepath.Join(t.TempDir(), "all.bundle")
			g(t, s.dir, nil, "bundle", "create", out, "--all")
			return out
		}},
		{name: "sha256-bundle", reject: true, build: func(t *testing.T) string {
			d := filepath.Join(t.TempDir(), "s256")
			g(t, t.TempDir(), nil, "init", "-q", "--template=", "--object-format=sha256", "-b", "main", d)
			if err := os.WriteFile(filepath.Join(d, "f"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			g(t, d, nil, "add", "f")
			g(t, d, nil, "commit", "-q", "-m", "x")
			out := filepath.Join(t.TempDir(), "s256.bundle")
			g(t, d, nil, "bundle", "create", out, "main")
			return out
		}},
		{name: "missing-prerequisite", reject: true, build: func(t *testing.T) string {
			s := newSrc(t)
			b1, b2 := s.blob("one\n"), s.blob("two\n")
			c1 := s.commit(s.tree(entry{"100644", "f", b1}))
			s.commit(s.tree(entry{"100644", "f", b2}), c1)
			return s.bundle("p", c1+"..main")
		}},
	}
}

type env struct {
	m      *Manager
	parent string
	repo   *Repo
}

func newEnv(t *testing.T, cfg Config) *env {
	t.Helper()
	parent := t.TempDir()
	cfg.Dir = parent
	m, err := NewManager(filepath.Join(t.TempDir(), "state"), func(host string) (Config, bool) {
		return cfg, host == "example-host"
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	r, err := m.Repo("example-host", testRepoID, "https://example.invalid/example-org/example-repo.git")
	if err != nil {
		t.Fatal(err)
	}
	return &env{m: m, parent: parent, repo: r}
}

func (e *env) refs(t *testing.T) []string {
	t.Helper()
	out := g(t, e.repo.Dir, nil, "--git-dir="+e.repo.Dir+"/.git", "for-each-ref", "--format=%(refname)")
	if out == "" {
		return nil
	}
	return strings.Split(out, "\n")
}

var shaRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

func ctx() context.Context { return context.Background() }
