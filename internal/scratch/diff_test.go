package scratch

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

type history struct {
	base, tree, parentTree string
}

func importPair(t *testing.T, e *env, files1, files2 []entry, mk func(s *src) ([]entry, []entry)) history {
	t.Helper()
	s := newSrc(t)
	var e1, e2 []entry
	if mk != nil {
		e1, e2 = mk(s)
	} else {
		e1, e2 = files1, files2
	}
	t1 := s.tree(e1...)
	c1 := s.commit(t1)
	t2 := s.tree(e2...)
	s.commit(t2, c1)
	if err := e.repo.Import(ctx(), s.bundle("h")); err != nil {
		t.Fatal(err)
	}
	return history{base: c1, tree: t2, parentTree: t1}
}

func TestDiffBasic(t *testing.T) {
	e := newEnv(t, Config{})
	h := importPair(t, e, nil, nil, func(s *src) ([]entry, []entry) {
		a, b, c := s.blob("one\n"), s.blob("two\n"), s.blob("new\n")
		return []entry{{"100644", "f", a}, {"100644", "gone", a}}, []entry{{"100644", "f", b}, {"100644", "added", c}}
	})
	p, err := e.repo.Diff(ctx(), h.base, h.tree)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"diff --git a/f b/f", "-one", "+two", "deleted file mode", "new file mode"} {
		if !bytes.Contains(p.Bytes, []byte(want)) {
			t.Errorf("patch lacks %q:\n%s", want, p.Bytes)
		}
	}
	sum := sha256.Sum256(p.Bytes)
	if p.SHA256 != hex.EncodeToString(sum[:]) {
		t.Error("sha256 mismatch")
	}
	for _, name := range []string{"f", "gone", "added"} {
		if !strings.Contains(p.Stat, name) {
			t.Errorf("stat lacks %s: %s", name, p.Stat)
		}
	}
}

func TestDiffUnbornBase(t *testing.T) {
	e := newEnv(t, Config{})
	s := newSrc(t)
	tree := s.tree(entry{"100644", "f", s.blob("hello\n")})
	s.commit(tree)
	if err := e.repo.Import(ctx(), s.bundle("u")); err != nil {
		t.Fatal(err)
	}
	p, err := e.repo.Diff(ctx(), "", tree)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(p.Bytes, []byte("+hello")) || !bytes.Contains(p.Bytes, []byte("new file mode")) {
		t.Fatalf("patch:\n%s", p.Bytes)
	}
}

func TestDiffBinary(t *testing.T) {
	e := newEnv(t, Config{})
	h := importPair(t, e, nil, nil, func(s *src) ([]entry, []entry) {
		return []entry{{"100644", "bin", s.blob("a\x00b")}}, []entry{{"100644", "bin", s.blob("a\x00c")}}
	})
	p, err := e.repo.Diff(ctx(), h.base, h.tree)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(p.Bytes, []byte("GIT binary patch")) {
		t.Fatalf("patch:\n%s", p.Bytes)
	}
}

func TestDiffTooLargeBeforeRunningDiff(t *testing.T) {
	e := newEnv(t, Config{MaxDiffBytes: 1 << 20})
	s := newSrc(t)
	big := g(t, s.dir, make([]byte, 64<<20), "hash-object", "-w", "--stdin")
	tree := s.tree(entry{"100644", "big", big})
	s.commit(tree)
	if err := e.repo.Import(ctx(), s.bundle("bomb")); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := e.repo.Diff(ctx(), "", tree)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	var tl *TooLargeError
	if !errors.As(err, &tl) || tl.What != "changed blobs" || tl.Size != 64<<20 || tl.Limit != 1<<20 {
		t.Fatalf("err = %#v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("pre-check took %s", d)
	}
}

func TestDiffSumsBothSides(t *testing.T) {
	e := newEnv(t, Config{MaxDiffBytes: 1000})
	h := importPair(t, e, nil, nil, func(s *src) ([]entry, []entry) {
		return []entry{{"100644", "f", s.blob(strings.Repeat("a", 600))}}, []entry{{"100644", "f", s.blob(strings.Repeat("b", 600))}}
	})
	if _, err := e.repo.Diff(ctx(), h.base, h.tree); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge (600+600 > 1000)", err)
	}
}

func TestDiffIgnoresWorktreeAttributes(t *testing.T) {
	e := newEnv(t, Config{})
	h := importPair(t, e, nil, nil, func(s *src) ([]entry, []entry) {
		attrs := s.blob("* -diff\n")
		return []entry{{"100644", ".gitattributes", attrs}, {"100644", "f", s.blob("one\n")}},
			[]entry{{"100644", ".gitattributes", attrs}, {"100644", "f", s.blob("two\n")}}
	})
	if err := e.repo.Stage(ctx(), h.base, h.tree); err != nil {
		t.Fatal(err)
	}
	p, err := e.repo.Diff(ctx(), h.base, h.tree)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(p.Bytes, []byte("+two")) || bytes.Contains(p.Bytes, []byte("Binary files")) {
		t.Fatalf("attributes in the staged worktree influenced the diff:\n%s", p.Bytes)
	}
}

func TestDiffRejectsBadArguments(t *testing.T) {
	e := newEnv(t, Config{})
	s := newSrc(t)
	b := s.blob("x\n")
	tree := s.tree(entry{"100644", "f", b})
	c := s.commit(tree)
	if err := e.repo.Import(ctx(), s.bundle("x")); err != nil {
		t.Fatal(err)
	}
	missing := strings.Repeat("a", 40)
	for name, args := range map[string][2]string{
		"tree not hex":    {"", "--output=/tmp/x"},
		"base not hex":    {"-p", tree},
		"tree is commit":  {"", c},
		"tree is blob":    {"", b},
		"base is tree":    {tree, tree},
		"tree missing":    {"", missing},
		"base missing":    {missing, tree},
		"tree uppercase":  {"", strings.ToUpper(tree)},
		"tree short hash": {"", tree[:10]},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := e.repo.Diff(ctx(), args[0], args[1]); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}
