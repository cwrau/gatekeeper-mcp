package scratch

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"database/sql"
)

func chainBundles(t *testing.T, n int) (shas []string, bundles []string) {
	t.Helper()
	s := newSrc(t)
	prev := ""
	for i := 0; i < n; i++ {
		tree := s.tree(entry{"100644", "f", s.blob(fmt.Sprintf("v%d\n", i))})
		var c string
		if prev == "" {
			c = s.commit(tree)
			bundles = append(bundles, s.bundle(fmt.Sprintf("b%d", i)))
		} else {
			c = s.commit(tree, prev)
			bundles = append(bundles, s.bundle(fmt.Sprintf("b%d", i), prev+"..main"))
		}
		shas = append(shas, c)
		prev = c
	}
	return shas, bundles
}

func TestHaveReturnsOnlyIndependentTipsAndPrunesKnownRefs(t *testing.T) {
	e := newEnv(t, Config{})
	shas, bundles := chainBundles(t, 30)
	for _, b := range bundles {
		if err := e.repo.Import(ctx(), b); err != nil {
			t.Fatal(err)
		}
	}
	have, err := e.repo.Have(ctx())
	if err != nil || len(have) != 1 || have[0] != shas[len(shas)-1] {
		t.Fatalf("have = %v, %v", have, err)
	}
	if refs := e.refs(t); len(refs) != 1 {
		t.Fatalf("refs/known not pruned: %v", refs)
	}
}

func TestHaveCapKeepsNewestTips(t *testing.T) {
	old := maxHaveTips
	maxHaveTips = 3
	t.Cleanup(func() { maxHaveTips = old })
	e := newEnv(t, Config{})
	var shas []string
	for i := 0; i < 6; i++ {
		s := newSrc(t)
		tree := s.tree(entry{"100644", "f", s.blob(fmt.Sprintf("v%d\n", i))})
		body := fmt.Sprintf("tree %s\nauthor t <t@x> %d +0000\ncommitter t <t@x> %d +0000\n\nm\n", tree, 1700000000+i*100, 1700000000+i*100)
		shas = append(shas, s.rawCommit(body))
		if err := e.repo.Import(ctx(), s.bundle("i")); err != nil {
			t.Fatal(err)
		}
	}
	have, err := e.repo.Have(ctx())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{shas[5], shas[4], shas[3]}
	if strings.Join(have, ",") != strings.Join(want, ",") {
		t.Fatalf("have = %v, want %v", have, want)
	}
	if refs := e.refs(t); len(refs) != 3 {
		t.Fatalf("refs = %v", refs)
	}
}

func TestImportRejectsBundleWithTooManyRefs(t *testing.T) {
	e := newEnv(t, Config{})
	s := newSrc(t)
	c := s.commit(s.tree(entry{"100644", "f", s.blob("x\n")}))
	for i := 0; i < 100; i++ {
		g(t, s.dir, nil, "update-ref", fmt.Sprintf("refs/heads/b%03d", i), c)
	}
	out := filepath.Join(t.TempDir(), "many.bundle")
	g(t, s.dir, nil, "bundle", "create", out, "--branches")
	err := e.repo.Import(ctx(), out)
	var tm *TooManyRefsError
	if !errors.As(err, &tm) || tm.Count != 101 || tm.Limit != 64 || !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %#v", err)
	}
	if len(e.refs(t)) != 0 {
		t.Fatalf("refs written: %v", e.refs(t))
	}
}

func TestImportAppliesMemoryLimitThroughPrlimit(t *testing.T) {
	if _, err := exec.LookPath("prlimit"); err != nil {
		t.Skip("prlimit missing")
	}
	e := newEnv(t, Config{ImportMemLimitBytes: 1 << 20})
	bundle := fixtures()[0].build(t)
	if err := e.repo.Import(ctx(), bundle); err == nil {
		t.Fatal("import succeeded under a 1 MiB address-space limit")
	}
	e2 := newEnv(t, Config{})
	if err := e2.repo.Import(ctx(), bundle); err != nil {
		t.Fatalf("default limit: %v", err)
	}
}

func TestGitCommandWrapsWithPrlimit(t *testing.T) {
	name, args := gitCommand("/usr/bin/prlimit", 2<<30, []string{"fetch", "x"})
	if name != "/usr/bin/prlimit" || strings.Join(args, " ") != "--as=2147483648 -- git fetch x" {
		t.Fatalf("%s %v", name, args)
	}
	name, args = gitCommand("", 0, []string{"fetch"})
	if name != "git" || strings.Join(args, " ") != "fetch" {
		t.Fatalf("%s %v", name, args)
	}
}

func TestImportFailsClosedWithoutPrlimit(t *testing.T) {
	e := newEnv(t, Config{})
	e.m.lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	bundle := fixtures()[0].build(t)
	if err := e.repo.Import(ctx(), bundle); !errors.Is(err, ErrNoMemLimit) {
		t.Fatalf("err = %v", err)
	}
	e.m.SetRequireMemLimit(false)
	if err := e.repo.Import(ctx(), bundle); err != nil {
		t.Fatalf("optional: %v", err)
	}
}

func TestImportDisablesSubmodulesAndThreads(t *testing.T) {
	if !strings.Contains(strings.Join(importConfigArgs, " "), "pack.threads=1") {
		t.Fatal("pack.threads=1 missing")
	}
	if !strings.Contains(strings.Join(importFetchArgs, " "), "--no-recurse-submodules") {
		t.Fatal("--no-recurse-submodules missing")
	}
}

func TestSignedIsBoundToHostAndRepo(t *testing.T) {
	e := newEnv(t, Config{})
	sha := strings.Repeat("ab", 20)
	if err := e.repo.RecordSigned(sha, "example-host", "s", time.Unix(1700000000, 0)); err != nil {
		t.Fatal(err)
	}
	if !e.repo.IsSigned(sha, "example-host", testRepoID) {
		t.Fatal("not signed")
	}
	if e.repo.IsSigned(sha, "other-host", testRepoID) {
		t.Fatal("signed for other host")
	}
	if e.repo.IsSigned(sha, "example-host", strings.Repeat("f", 32)) {
		t.Fatal("signed for other repo")
	}
}

func TestSignedSameShaForAnotherHostIsRecorded(t *testing.T) {
	e := newEnv(t, Config{})
	sha := strings.Repeat("ab", 20)
	if err := e.repo.RecordSigned(sha, "example-host", "s", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := e.repo.RecordSigned(sha, "other-host", "s", time.Now()); err != nil {
		t.Fatal(err)
	}
	if !e.repo.IsSigned(sha, "other-host", testRepoID) {
		t.Fatal("second host's record lost to the first")
	}
}

func TestSignedMigratesOldTable(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(state, "scratch.db"))
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("ab", 20)
	for _, q := range []string{
		`CREATE TABLE signed_commits (sha TEXT PRIMARY KEY, host TEXT NOT NULL, repo_id TEXT NOT NULL, session TEXT NOT NULL, at INTEGER NOT NULL) WITHOUT ROWID`,
		`INSERT INTO signed_commits VALUES ('` + sha + `', 'example-host', '` + testRepoID + `', 's', 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	parent := t.TempDir()
	for round := 0; round < 2; round++ {
		m, err := NewManager(state, func(string) (Config, bool) { return Config{Dir: parent}, true })
		if err != nil {
			t.Fatal(err)
		}
		r, err := m.Repo("example-host", testRepoID, "https://example.invalid/o/r.git")
		if err != nil {
			t.Fatal(err)
		}
		if !r.IsSigned(sha, "example-host", testRepoID) {
			t.Fatalf("round %d: old record lost", round)
		}
		_ = m.Close()
	}
}
