package scratch

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func mgr(t *testing.T, cfg func(host string) (Config, bool)) *Manager {
	t.Helper()
	m, err := NewManager(filepath.Join(t.TempDir(), "state"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func TestRepoValidation(t *testing.T) {
	parent := t.TempDir()
	m := mgr(t, func(string) (Config, bool) { return Config{Dir: parent}, true })
	url := "https://example.invalid/example-org/example-repo.git"
	cases := map[string][3]string{
		"empty host":      {"", testRepoID, url},
		"upper host":      {"Example", testRepoID, url},
		"dotdot host":     {"..", testRepoID, url},
		"slash host":      {"a/b", testRepoID, url},
		"long host":       {strings.Repeat("a", 33), testRepoID, url},
		"dash first host": {"-a", testRepoID, url},
		"short id":        {"example-host", "abc", url},
		"upper id":        {"example-host", strings.ToUpper(testRepoID), url},
		"dotdot id":       {"example-host", "../../../../../../../../etc/pass", url},
		"bad url":         {"example-host", testRepoID, "-u./x"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := m.Repo(c[0], c[1], c[2]); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	if _, err := m.Repo("a", testRepoID, url); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Repo(strings.Repeat("a", 32), testRepoID, url); err != nil {
		t.Fatal(err)
	}
}

func TestRepoUnknownHost(t *testing.T) {
	m := mgr(t, func(string) (Config, bool) { return Config{}, false })
	_, err := m.Repo("example-host", testRepoID, "https://example.invalid/o/r.git")
	if !errors.Is(err, ErrUnknownHost) {
		t.Fatalf("err = %v", err)
	}
}

func TestRepoParentSelection(t *testing.T) {
	def, special := t.TempDir(), t.TempDir()
	cfg := Config{Dir: def, Rules: []Rule{
		{Match: regexp.MustCompile(`example\.invalid/special-org/.*`), Dir: special},
		{Match: regexp.MustCompile(`example\.invalid/special`), Dir: t.TempDir()},
		{Match: regexp.MustCompile(`example\.invalid/.*`), Dir: def + "/never"},
	}}
	m := mgr(t, func(string) (Config, bool) { return cfg, true })
	cases := []struct{ url, parent string }{
		{"https://example.invalid/special-org/repo.git", special},
		{"https://example.invalid/special-org/repo", special},
		{"ssh://git@example.invalid/special-org/repo.git", special},
		{"https://other.invalid/special-org/repo.git", def},
	}
	for _, c := range cases {
		r, err := m.Repo("example-host", testRepoID, c.url)
		if err != nil {
			t.Fatalf("%s: %v", c.url, err)
		}
		if want := filepath.Join(c.parent, "example-host", testRepoID); r.Dir != want {
			t.Errorf("%s: dir = %s, want %s", c.url, r.Dir, want)
		}
	}
}

func TestRepoRuleWholeMatch(t *testing.T) {
	def, special := t.TempDir(), t.TempDir()
	cfg := Config{Dir: def, Rules: []Rule{{Match: regexp.MustCompile(`^(?:example\.invalid/org)$`), Dir: special}}}
	m := mgr(t, func(string) (Config, bool) { return cfg, true })
	r, err := m.Repo("example-host", testRepoID, "https://example.invalid/org/sub")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(r.Dir, def) {
		t.Fatalf("partial match picked the rule dir: %s", r.Dir)
	}
}

func TestRepoRefusesBadParents(t *testing.T) {
	url := "https://example.invalid/o/r.git"
	for name, dir := range map[string]string{
		"relative": "relative/dir",
		"unclean":  "/tmp/a/../b",
		"trailing": "/tmp/x/",
		"empty":    "",
	} {
		t.Run(name, func(t *testing.T) {
			m := mgr(t, func(string) (Config, bool) { return Config{Dir: dir}, true })
			if _, err := m.Repo("example-host", testRepoID, url); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestRepoRefusesSymlinks(t *testing.T) {
	url := "https://example.invalid/o/r.git"
	t.Run("repo dir is a symlink", func(t *testing.T) {
		parent, elsewhere := t.TempDir(), t.TempDir()
		if err := os.Mkdir(filepath.Join(parent, "example-host"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(elsewhere, filepath.Join(parent, "example-host", testRepoID)); err != nil {
			t.Fatal(err)
		}
		m := mgr(t, func(string) (Config, bool) { return Config{Dir: parent}, true })
		if _, err := m.Repo("example-host", testRepoID, url); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("host dir is a symlink", func(t *testing.T) {
		parent, elsewhere := t.TempDir(), t.TempDir()
		if err := os.Symlink(elsewhere, filepath.Join(parent, "example-host")); err != nil {
			t.Fatal(err)
		}
		m := mgr(t, func(string) (Config, bool) { return Config{Dir: parent}, true })
		if _, err := m.Repo("example-host", testRepoID, url); err == nil {
			t.Fatal("expected error")
		}
		if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
			t.Fatalf("repo created through symlink: %v", entries)
		}
	})
}

func TestRepoLayoutAndHardening(t *testing.T) {
	e := newEnv(t, Config{})
	if want := filepath.Join(e.parent, "example-host", testRepoID); e.repo.Dir != want {
		t.Fatalf("dir = %s, want %s", e.repo.Dir, want)
	}
	hooks, err := os.ReadDir(filepath.Join(e.repo.Dir, ".git", "hooks"))
	if err == nil && len(hooks) != 0 {
		t.Fatalf("hooks: %v", hooks)
	}
	cfg, err := os.ReadFile(filepath.Join(e.repo.Dir, ".git", "config"))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"user", "signingkey", "url", "alias", "include"} {
		if strings.Contains(string(cfg), bad) {
			t.Errorf("config contains %q:\n%s", bad, cfg)
		}
	}
	if got := e.gitOut(t, "rev-parse", "--is-bare-repository"); got != "false" {
		t.Fatalf("bare = %s", got)
	}
	if got := e.gitOut(t, "symbolic-ref", "HEAD"); got != "refs/heads/work" {
		t.Fatalf("HEAD = %s", got)
	}
	again, err := e.m.Repo("example-host", testRepoID, "https://example.invalid/example-org/example-repo.git")
	if err != nil || again.Dir != e.repo.Dir {
		t.Fatalf("second Repo: %v", err)
	}
}

func TestSignedCommits(t *testing.T) {
	e := newEnv(t, Config{})
	sha := strings.Repeat("ab", 20)
	if e.repo.IsSigned(sha, "example-host", testRepoID) {
		t.Fatal("unknown sha is signed")
	}
	at := time.Unix(1700000000, 0)
	if err := e.repo.RecordSigned(sha, "example-host", "session-1", at); err != nil {
		t.Fatal(err)
	}
	if err := e.repo.RecordSigned(sha, "example-host", "session-2", at); err != nil {
		t.Fatalf("duplicate record: %v", err)
	}
	if !e.repo.IsSigned(sha, "example-host", testRepoID) {
		t.Fatal("recorded sha not signed")
	}
	if e.repo.IsSigned(strings.Repeat("cd", 20), "example-host", testRepoID) {
		t.Fatal("other sha signed")
	}
	for _, bad := range []string{"", "xyz", "--all", strings.ToUpper(sha)} {
		if err := e.repo.RecordSigned(bad, "example-host", "s", at); err == nil {
			t.Errorf("RecordSigned(%q) accepted", bad)
		}
	}
}

func TestStateFilePermissions(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	m, err := NewManager(state, func(string) (Config, bool) { return Config{}, false })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	di, err := os.Stat(state)
	if err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %v, %v", di.Mode(), err)
	}
	fi, err := os.Stat(filepath.Join(state, "scratch.db"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("db mode = %v, %v", fi.Mode(), err)
	}
}

func TestSignedPersistsAcrossManagers(t *testing.T) {
	parent, state := t.TempDir(), filepath.Join(t.TempDir(), "state")
	resolve := func(string) (Config, bool) { return Config{Dir: parent}, true }
	url := "https://example.invalid/o/r.git"
	sha := strings.Repeat("ab", 20)
	m1, err := NewManager(state, resolve)
	if err != nil {
		t.Fatal(err)
	}
	r1, err := m1.Repo("example-host", testRepoID, url)
	if err != nil {
		t.Fatal(err)
	}
	if err := r1.RecordSigned(sha, "example-host", "s", time.Now()); err != nil {
		t.Fatal(err)
	}
	_ = m1.Close()
	m2, err := NewManager(state, resolve)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m2.Close() }()
	r2, err := m2.Repo("example-host", testRepoID, url)
	if err != nil {
		t.Fatal(err)
	}
	if !r2.IsSigned(sha, "example-host", testRepoID) {
		t.Fatal("record lost")
	}
}

func TestObjectKindAndCommitObject(t *testing.T) {
	e := newEnv(t, Config{})
	s := newSrc(t)
	b := s.blob("x\n")
	tree := s.tree(entry{"100644", "f", b})
	c := s.commit(tree)
	if err := e.repo.Import(ctx(), s.bundle("k")); err != nil {
		t.Fatal(err)
	}
	for sha, want := range map[string]string{b: "blob", tree: "tree", c: "commit"} {
		got, err := e.repo.ObjectKind(ctx(), sha)
		if err != nil || got != want {
			t.Errorf("ObjectKind(%s) = %q, %v; want %s", sha, got, err, want)
		}
	}
	_, err := e.repo.ObjectKind(ctx(), strings.Repeat("a", 40))
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
	if _, err := e.repo.ObjectKind(ctx(), "--help"); err == nil {
		t.Error("option accepted")
	}
	raw, err := e.repo.CommitObject(ctx(), c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(raw), "tree "+tree+"\n") {
		t.Errorf("raw commit = %q", raw)
	}
	want := g(t, s.dir, nil, "cat-file", "commit", c)
	if strings.TrimSpace(string(raw)) != want {
		t.Errorf("raw commit differs")
	}
	if _, err := e.repo.CommitObject(ctx(), tree); err == nil {
		t.Error("tree returned as commit")
	}
}

func TestRepoEmptyURLUsesTheHostDefaultDir(t *testing.T) {
	def, special := t.TempDir(), t.TempDir()
	cfg := Config{Dir: def, Rules: []Rule{{Match: regexp.MustCompile(`.*`), Dir: special}}}
	m := mgr(t, func(string) (Config, bool) { return cfg, true })
	r, err := m.Repo("example-host", testRepoID, "")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(def, "example-host", testRepoID); r.Dir != want {
		t.Fatalf("dir = %s, want %s", r.Dir, want)
	}
}

func TestRepoCapPerHost(t *testing.T) {
	def, special := t.TempDir(), t.TempDir()
	cfg := Config{Dir: def, MaxRepos: 2, Rules: []Rule{{Match: regexp.MustCompile(`example\.invalid/special/.*`), Dir: special}}}
	m := mgr(t, func(string) (Config, bool) { return cfg, true })
	id := func(c string) string { return strings.Repeat(c, 32) }
	if _, err := m.Repo("example-host", id("a"), "https://example.invalid/o/r.git"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Repo("example-host", id("b"), "https://example.invalid/special/r.git"); err != nil {
		t.Fatal(err)
	}
	_, err := m.Repo("example-host", id("c"), "https://example.invalid/o/r.git")
	if !errors.Is(err, ErrTooManyRepos) {
		t.Fatalf("third repo: %v", err)
	}
	if _, err := m.Repo("example-host", id("a"), "https://example.invalid/o/r.git"); err != nil {
		t.Fatalf("existing repo refused at the cap: %v", err)
	}
	if _, err := m.Repo("other-host", id("a"), "https://example.invalid/o/r.git"); err != nil {
		t.Fatalf("another host shares the cap: %v", err)
	}
}

func TestRepoCapDefault(t *testing.T) {
	if (Config{}).maxRepos() != 256 {
		t.Fatalf("default = %d", (Config{}).maxRepos())
	}
}

func TestRecordSignedAfterCloseIsACleanError(t *testing.T) {
	parent := t.TempDir()
	m, err := NewManager(filepath.Join(t.TempDir(), "state"), func(string) (Config, bool) { return Config{Dir: parent}, true })
	if err != nil {
		t.Fatal(err)
	}
	r, err := m.Repo("example-host", testRepoID, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.RecordSigned(strings.Repeat("a", 40), "example-host", "s1", time.Now()); err == nil {
		t.Fatal("RecordSigned after Close succeeded")
	}
	if r.IsSigned(strings.Repeat("a", 40), "example-host", testRepoID) {
		t.Fatal("IsSigned after Close")
	}
}
