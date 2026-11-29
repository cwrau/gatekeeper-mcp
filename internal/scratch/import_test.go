package scratch

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestImportFixtures(t *testing.T) {
	for _, f := range fixtures() {
		t.Run(f.name, func(t *testing.T) {
			e := newEnv(t, Config{})
			bundle := f.build(t)
			err := e.repo.Import(ctx(), bundle)
			if f.reject && err == nil {
				t.Fatal("hostile bundle was accepted")
			}
			if !f.reject && err != nil {
				t.Fatalf("benign bundle rejected: %v", err)
			}
			for _, ref := range e.refs(t) {
				if !strings.HasPrefix(ref, "refs/known/") {
					t.Errorf("ref outside refs/known: %s", ref)
				}
			}
			if f.reject && len(e.refs(t)) != 0 {
				t.Errorf("rejected import left refs: %v", e.refs(t))
			}
			hooks, err := os.ReadDir(filepath.Join(e.repo.Dir, ".git", "hooks"))
			if err == nil && len(hooks) != 0 {
				t.Errorf("hooks dir not empty: %v", hooks)
			}
		})
	}
}

func TestImportRecordsTips(t *testing.T) {
	e := newEnv(t, Config{})
	s := newSrc(t)
	b1, b2 := s.blob("one\n"), s.blob("two\n")
	c1 := s.commit(s.tree(entry{"100644", "f", b1}))
	first := s.bundle("first")
	c2 := s.commit(s.tree(entry{"100644", "f", b2}), c1)
	second := s.bundle("second", c1+"..main")

	if err := e.repo.Import(ctx(), first); err != nil {
		t.Fatal(err)
	}
	have, err := e.repo.Have(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if len(have) != 1 || have[0] != c1 {
		t.Fatalf("have = %v, want [%s]", have, c1)
	}
	if err := e.repo.Import(ctx(), second); err != nil {
		t.Fatal(err)
	}
	if err := e.repo.Import(ctx(), second); err != nil {
		t.Fatalf("re-import: %v", err)
	}
	have, _ = e.repo.Have(ctx())
	if len(have) != 1 || have[0] != c2 {
		t.Fatalf("have = %v, want only the independent tip %s", have, c2)
	}
	for _, sha := range have {
		if !shaRe.MatchString(sha) {
			t.Errorf("bad sha %q", sha)
		}
	}
	for _, ref := range e.refs(t) {
		if !strings.HasPrefix(ref, "refs/known/") {
			t.Errorf("ref outside refs/known: %s", ref)
		}
	}
	kind, err := e.repo.ObjectKind(ctx(), c2)
	if err != nil || kind != "commit" {
		t.Fatalf("kind = %q, %v", kind, err)
	}
}

func TestImportFsckOverridesAreNeeded(t *testing.T) {
	for _, name := range []string{"bad-filemode", "gitattributes-symlink"} {
		t.Run(name, func(t *testing.T) {
			var fx fixture
			for _, f := range fixtures() {
				if f.name == name {
					fx = f
				}
			}
			bundle := fx.build(t)

			plain := filepath.Join(t.TempDir(), "plain")
			g(t, t.TempDir(), nil, "init", "-q", "--template=", plain)
			out, err := gitRaw(t, plain, nil, "-c", "transfer.fsckObjects=true", "fetch", "--no-tags", "--no-write-fetch-head", bundle, "+refs/heads/*:refs/incoming/h/*")
			if err != nil {
				t.Fatalf("default fsck severities must only warn for %s, got: %v %s", name, err, out)
			}

			e := newEnv(t, Config{})
			err = e.repo.Import(ctx(), bundle)
			if err == nil {
				t.Fatalf("Import accepted %s despite error overrides", name)
			}
			id := map[string]string{"bad-filemode": "badFilemode", "gitattributes-symlink": "gitattributesSymlink"}[name]
			if !strings.Contains(err.Error(), id) {
				t.Fatalf("rejected for another reason than %s: %v", id, err)
			}
		})
	}
}

func TestImportSizeLimit(t *testing.T) {
	e := newEnv(t, Config{MaxUploadBytes: 10})
	bundle := fixtures()[0].build(t)
	err := e.repo.Import(ctx(), bundle)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	var tl *TooLargeError
	if !errors.As(err, &tl) || tl.Limit != 10 {
		t.Fatalf("err = %#v", err)
	}
	if len(e.refs(t)) != 0 {
		t.Fatal("refs written")
	}
}

func TestImportMissingFile(t *testing.T) {
	e := newEnv(t, Config{})
	if err := e.repo.Import(ctx(), filepath.Join(t.TempDir(), "nope.bundle")); err == nil {
		t.Fatal("expected error")
	}
}

func TestImportConcurrentSameRepo(t *testing.T) {
	e := newEnv(t, Config{})
	var bundles []string
	for _, c := range []string{"a\n", "b\n", "c\n", "d\n"} {
		s := newSrc(t)
		s.commit(s.tree(entry{"100644", "f", s.blob(c)}))
		bundles = append(bundles, s.bundle("c"))
	}
	var wg sync.WaitGroup
	errs := make(chan error, len(bundles))
	for _, b := range bundles {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- e.repo.Import(ctx(), b)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	have, err := e.repo.Have(ctx())
	if err != nil || len(have) != 4 {
		t.Fatalf("have = %v, %v", have, err)
	}
	for _, ref := range e.refs(t) {
		if !strings.HasPrefix(ref, "refs/known/") {
			t.Errorf("ref outside refs/known: %s", ref)
		}
	}
}

func TestImportLockSerializesPerRepo(t *testing.T) {
	e := newEnv(t, Config{})
	other, err := e.m.Repo("example-host", "fedcba9876543210fedcba9876543210", "https://example.invalid/example-org/other.git")
	if err != nil {
		t.Fatal(err)
	}
	if e.repo.mu == other.mu {
		t.Fatal("different repos share a lock")
	}
	same, err := e.m.Repo("example-host", testRepoID, "https://example.invalid/example-org/example-repo.git")
	if err != nil {
		t.Fatal(err)
	}
	if same.mu != e.repo.mu {
		t.Fatal("same repo has different locks")
	}
}
