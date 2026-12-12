package scratch

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const defaultAuthor = "Ada Author <ada@example.com> 1700000000 +0100"

func (s *src) mk(tree, author, msg string, parents ...string) string {
	var b strings.Builder
	b.WriteString("tree " + tree + "\n")
	for _, p := range parents {
		b.WriteString("parent " + p + "\n")
	}
	b.WriteString("author " + author + "\ncommitter t <t@example.invalid> 1700000001 +0000\n\n" + msg)
	return g(s.t, s.dir, []byte(b.String()), "hash-object", "-t", "commit", "-w", "--stdin", "--literally")
}

func (s *src) leafTree(n int) string {
	return s.tree(entry{"100644", "f", s.blob(fmt.Sprint(n))})
}

type planEnv struct {
	*env
	s *src
}

func newPlanEnv(t *testing.T, build func(s *src) []string) (*planEnv, []string) {
	t.Helper()
	e := newEnv(t, Config{})
	s := newSrc(t)
	shas := build(s)
	for i, sha := range shas {
		g(t, s.dir, nil, "update-ref", fmt.Sprintf("refs/heads/h%d", i), sha)
	}
	out := filepath.Join(t.TempDir(), "all.bundle")
	g(t, s.dir, nil, "bundle", "create", out, "--branches")
	if err := e.repo.Import(ctx(), out); err != nil {
		t.Fatal(err)
	}
	return &planEnv{env: e, s: s}, shas
}

func linear(n int) func(s *src) []string {
	return func(s *src) []string {
		var shas []string
		for i := range n {
			var p []string
			if i > 0 {
				p = []string{shas[i-1]}
			}
			shas = append(shas, s.mk(s.leafTree(i), defaultAuthor, fmt.Sprintf("commit %d\n", i), p...))
		}
		return shas
	}
}

func signedSet(shas ...string) func(string) bool {
	return func(sha string) bool { return slices.Contains(shas, sha) }
}

func shaList(p Plan) []string {
	var out []string
	for _, c := range p.Commits {
		out = append(out, c.SHA)
	}
	return out
}

func TestPlanReturnsRangeParentsFirstWithExactFields(t *testing.T) {
	e, shas := newPlanEnv(t, linear(3))
	p, err := e.repo.Plan(ctx(), shas[2], []string{shas[0]}, signedSet(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if got := shaList(p); !slices.Equal(got, shas[1:]) {
		t.Fatalf("commits = %v, want %v", got, shas[1:])
	}
	c := p.Commits[0]
	tree := g(t, e.repo.Dir, nil, "--git-dir="+e.repo.Dir+"/.git", "rev-parse", shas[1]+"^{tree}")
	if c.Tree != tree || !slices.Equal(c.Parents, []string{shas[0]}) {
		t.Fatalf("tree/parents: %+v", c)
	}
	if c.AuthorName != "Ada Author" || c.AuthorEmail != "ada@example.com" || c.AuthorDate != "1700000000 +0100" {
		t.Fatalf("author: %+v", c)
	}
	if string(c.Message) != "commit 1\n" {
		t.Fatalf("message = %q", c.Message)
	}
	if c.Signed || p.Unsigned != 2 {
		t.Fatalf("signed = %v, unsigned = %d", c.Signed, p.Unsigned)
	}
}

func TestPlanTipInKnownIsEmpty(t *testing.T) {
	e, shas := newPlanEnv(t, linear(3))
	p, err := e.repo.Plan(ctx(), shas[1], []string{shas[2]}, signedSet(), 0)
	if err != nil || len(p.Commits) != 0 || p.Unsigned != 0 {
		t.Fatalf("plan = %+v err = %v", p, err)
	}
	p, err = e.repo.Plan(ctx(), shas[2], nil, signedSet(shas...), 0)
	if err != nil || len(p.Commits) != 3 || p.Unsigned != 0 {
		t.Fatalf("all signed: %+v err = %v", p, err)
	}
}

func TestPlanKeepsMessageBytesAndOddAuthors(t *testing.T) {
	msg := "subject\n\nbody with \u202e bidi\ttab\r\nCRLF and no trailing newline"
	authors := []string{
		"Ada Author <ada@example.com> 1700000000 +0100",
		"A <a@b> 1 +0000",
		"No Email <> 1700000000 -0530",
		"Name; With \"quotes\" and äö <x@y.example> 1700000000 +1400",
	}
	e, shas := newPlanEnv(t, func(s *src) []string {
		var out []string
		for i, a := range authors {
			out = append(out, s.mk(s.leafTree(i), a, msg))
		}
		return out
	})
	for i, sha := range shas {
		p, err := e.repo.Plan(ctx(), sha, nil, signedSet(), 10)
		if err != nil {
			t.Fatalf("%q: %v", authors[i], err)
		}
		c := p.Commits[0]
		if !bytes.Equal(c.Message, []byte(msg)) {
			t.Fatalf("message = %q", c.Message)
		}
		got := c.AuthorName + " <" + c.AuthorEmail + "> " + c.AuthorDate
		if got != authors[i] {
			t.Fatalf("author = %q, want %q", got, authors[i])
		}
	}
}

func TestPlanIgnoresSignatureAndExtraHeadersButKeepsMessage(t *testing.T) {
	e, shas := newPlanEnv(t, func(s *src) []string {
		body := "tree " + s.leafTree(1) + "\nauthor " + defaultAuthor + "\ncommitter t <t@x> 1700000001 +0000\n" +
			"gpgsig -----BEGIN SSH SIGNATURE-----\n AAAA\n \n BBBB\n -----END SSH SIGNATURE-----\nx-evil header\n\nreal message\n\nsecond paragraph\n"
		return []string{g(t, s.dir, []byte(body), "hash-object", "-t", "commit", "-w", "--stdin", "--literally")}
	})
	p, err := e.repo.Plan(ctx(), shas[0], nil, signedSet(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if string(p.Commits[0].Message) != "real message\n\nsecond paragraph\n" {
		t.Fatalf("message = %q", p.Commits[0].Message)
	}
}

func TestPlanRootCommitsAndMultipleRoots(t *testing.T) {
	e, shas := newPlanEnv(t, func(s *src) []string {
		a := s.mk(s.leafTree(1), defaultAuthor, "root a\n")
		b := s.mk(s.leafTree(2), defaultAuthor, "root b\n")
		m := s.mk(s.leafTree(3), defaultAuthor, "merge\n", a, b)
		return []string{a, b, m}
	})
	p, err := e.repo.Plan(ctx(), shas[2], nil, signedSet(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Commits) != 3 || p.Commits[2].SHA != shas[2] || len(p.Commits[2].Parents) != 2 {
		t.Fatalf("plan = %+v", p)
	}
	if len(p.Commits[0].Parents) != 0 || len(p.Commits[1].Parents) != 0 {
		t.Fatalf("roots have parents: %+v", p.Commits)
	}
	pos := map[string]int{}
	for i, c := range p.Commits {
		pos[c.SHA] = i
	}
	for _, c := range p.Commits {
		for _, par := range c.Parents {
			if pos[par] >= pos[c.SHA] {
				t.Fatalf("parent %s after child %s", par, c.SHA)
			}
		}
	}
}

func TestPlanMergeIsOrderedAfterBothSides(t *testing.T) {
	e, shas := newPlanEnv(t, func(s *src) []string {
		base := s.mk(s.leafTree(0), defaultAuthor, "base\n")
		l1 := s.mk(s.leafTree(1), defaultAuthor, "l1\n", base)
		l2 := s.mk(s.leafTree(2), defaultAuthor, "l2\n", l1)
		r1 := s.mk(s.leafTree(3), defaultAuthor, "r1\n", base)
		m := s.mk(s.leafTree(4), defaultAuthor, "merge\n", l2, r1)
		return []string{base, l1, l2, r1, m}
	})
	p, err := e.repo.Plan(ctx(), shas[4], []string{shas[0]}, signedSet(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Commits) != 4 || p.Commits[3].SHA != shas[4] || p.Unsigned != 4 {
		t.Fatalf("plan = %+v", p)
	}
}

func recreated(p Plan) []string {
	var out []string
	for _, c := range p.Commits {
		if c.Recreate {
			out = append(out, c.SHA)
		}
	}
	return out
}

func TestPlanRecreatedIsUnsignedOrHasRecreatedParent(t *testing.T) {
	cases := []struct {
		name   string
		signed []int
		want   []int
	}{
		{"all signed stay", []int{1, 2, 3}, nil},
		{"all unsigned recreated", nil, []int{1, 2, 3}},
		{"unsigned first recreates descendants", []int{2, 3}, []int{1, 2, 3}},
		{"unsigned middle recreates the tail only", []int{1, 3}, []int{2, 3}},
		{"unsigned last only", []int{1, 2}, []int{3}},
		{"signed head over unsigned stays signed prefix", []int{1}, []int{2, 3}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, shas := newPlanEnv(t, linear(4))
			var signed []string
			for _, i := range tc.signed {
				signed = append(signed, shas[i])
			}
			p, err := e.repo.Plan(ctx(), shas[3], []string{shas[0]}, signedSet(signed...), 50)
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			for _, i := range tc.want {
				want = append(want, shas[i])
			}
			if got := recreated(p); !slices.Equal(got, want) {
				t.Fatalf("recreated = %v, want %v", got, want)
			}
			if p.Recreated != len(want) {
				t.Fatalf("Recreated = %d, want %d", p.Recreated, len(want))
			}
			if p.Unsigned != 3-len(tc.signed) {
				t.Fatalf("Unsigned = %d", p.Unsigned)
			}
		})
	}
}

func TestPlanMergeRecreatedWhenOneParentIsRecreated(t *testing.T) {
	e, shas := newPlanEnv(t, func(s *src) []string {
		base := s.mk(s.leafTree(0), defaultAuthor, "base\n")
		l := s.mk(s.leafTree(1), defaultAuthor, "l\n", base)
		r := s.mk(s.leafTree(2), defaultAuthor, "r\n", base)
		m := s.mk(s.leafTree(3), defaultAuthor, "merge\n", l, r)
		return []string{base, l, r, m}
	})
	p, err := e.repo.Plan(ctx(), shas[3], []string{shas[0]}, signedSet(shas[1], shas[3]), 50)
	if err != nil {
		t.Fatal(err)
	}
	if got := recreated(p); !slices.Equal(got, []string{shas[2], shas[3]}) {
		t.Fatalf("recreated = %v", got)
	}
}

func TestPlanCapCountsRecreatedCommitsExactly(t *testing.T) {
	e, shas := newPlanEnv(t, linear(5))
	signed := signedSet(shas[2], shas[3], shas[4])
	if _, err := e.repo.Plan(ctx(), shas[4], []string{shas[0]}, signed, 4); err != nil {
		t.Fatalf("max equal to recreated count: %v", err)
	}
	_, err := e.repo.Plan(ctx(), shas[4], []string{shas[0]}, signed, 3)
	if !errors.Is(err, ErrTooManyResign) {
		t.Fatalf("err = %v, want ErrTooManyResign (1 unsigned + 3 signed descendants)", err)
	}
	_, err = e.repo.Plan(ctx(), shas[4], []string{shas[0]}, signedSet(shas[1], shas[2], shas[3], shas[4]), 0)
	if err != nil {
		t.Fatalf("nothing to recreate with max 0: %v", err)
	}
	_, err = e.repo.Plan(ctx(), shas[4], []string{shas[0]}, signedSet(shas[1], shas[2], shas[3]), 0)
	if !errors.Is(err, ErrTooManyResign) {
		t.Fatalf("err = %v, want ErrTooManyResign", err)
	}
}

func TestPlanRefusesMoreThanAThousandCommits(t *testing.T) {
	e := newEnv(t, Config{})
	s := newSrc(t)
	var in strings.Builder
	in.WriteString("blob\nmark :1\ndata 1\nx\n")
	for i := range 1001 {
		fmt.Fprintf(&in, "commit refs/heads/main\nmark :%d\nauthor A <a@b> %d +0000\ncommitter A <a@b> %d +0000\ndata 2\nm\n", i+2, 1700000000+i, 1700000000+i)
		if i > 0 {
			fmt.Fprintf(&in, "from :%d\n", i+1)
		}
		in.WriteString("M 100644 :1 f\n\n")
	}
	g(t, s.dir, []byte(in.String()), "fast-import", "--quiet")
	tip := g(t, s.dir, nil, "rev-parse", "main")
	if err := e.repo.Import(ctx(), s.bundle("long")); err != nil {
		t.Fatal(err)
	}
	_, err := e.repo.Plan(ctx(), tip, nil, signedSet(), 5000)
	if !errors.Is(err, ErrTooManyCommits) {
		t.Fatalf("err = %v, want ErrTooManyCommits", err)
	}
	known := g(t, s.dir, nil, "rev-parse", "main~1000")
	p, err := e.repo.Plan(ctx(), tip, []string{known}, signedSet(), 5000)
	if err != nil || len(p.Commits) != 1000 {
		t.Fatalf("1000 commits: %v %d", err, len(p.Commits))
	}
}

func TestPlanRefusesMissingObjectsAndBadIDs(t *testing.T) {
	e, shas := newPlanEnv(t, linear(2))
	missing := strings.Repeat("a", 40)
	if _, err := e.repo.Plan(ctx(), missing, nil, signedSet(), 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing tip: %v", err)
	}
	if _, err := e.repo.Plan(ctx(), shas[1], []string{missing}, signedSet(), 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing known: %v", err)
	}
	tree := g(t, e.repo.Dir, nil, "--git-dir="+e.repo.Dir+"/.git", "rev-parse", shas[1]+"^{tree}")
	if _, err := e.repo.Plan(ctx(), tree, nil, signedSet(), 10); err == nil {
		t.Fatal("tree accepted as tip")
	}
	for _, bad := range []string{"", "HEAD", "main", shas[1][:12], strings.ToUpper(shas[1]), "--all", shas[1] + "\n"} {
		if _, err := e.repo.Plan(ctx(), bad, nil, signedSet(), 10); err == nil {
			t.Fatalf("tip %q accepted", bad)
		}
		if _, err := e.repo.Plan(ctx(), shas[1], []string{bad}, signedSet(), 10); err == nil {
			t.Fatalf("known %q accepted", bad)
		}
	}
}

func TestPlanRefusesHistoryWithMissingAncestorObjects(t *testing.T) {
	e, shas := newPlanEnv(t, linear(2))
	path := filepath.Join(e.repo.Dir, ".git", "objects", shas[0][:2], shas[0][2:])
	if err := os.Chmod(path, 0o600); err != nil {
		t.Skipf("loose object not found: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Skipf("object not loose: %v", err)
	}
	if _, err := e.repo.Plan(ctx(), shas[1], nil, signedSet(), 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestPlanNilIsSignedMeansNothingSigned(t *testing.T) {
	e, shas := newPlanEnv(t, linear(2))
	p, err := e.repo.Plan(ctx(), shas[1], nil, nil, 10)
	if err != nil || p.Unsigned != 2 || p.Recreated != 2 {
		t.Fatalf("plan = %+v err = %v", p, err)
	}
}

func TestParseCommitRefusesWhatCannotBeReproduced(t *testing.T) {
	tree := strings.Repeat("a", 40)
	ok := "tree " + tree + "\nauthor A <a@b> 1700000000 +0000\ncommitter C <c@d> 1700000000 +0000\n\nm\n"
	if _, err := parseCommit("x", []byte(ok)); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"no brackets":     "tree " + tree + "\nauthor no-brackets 1700000000 +0000\n\nm\n",
		"no tree":         "author A <a@b> 1700000000 +0000\n\nm\n",
		"short tree":      "tree abc\nauthor A <a@b> 1700000000 +0000\n\nm\n",
		"two authors":     "tree " + tree + "\nauthor A <a@b> 1700000000 +0000\nauthor B <b@b> 1700000000 +0000\n\nm\n",
		"no author":       "tree " + tree + "\ncommitter C <c@d> 1700000000 +0000\n\nm\n",
		"bad zone":        "tree " + tree + "\nauthor A <a@b> 1700000000 +00\n\nm\n",
		"bad parent":      "tree " + tree + "\nparent xyz\nauthor A <a@b> 1700000000 +0000\n\nm\n",
		"nested brackets": "tree " + tree + "\nauthor A <a<b> 1700000000 +0000\n\nm\n",
	}
	for name, raw := range bad {
		if _, err := parseCommit("x", []byte(raw)); !errors.Is(err, ErrBadCommit) {
			t.Errorf("%s: err = %v, want ErrBadCommit", name, err)
		}
	}
}

func TestPlanRefusesRecreatedCommitsThatCommitTreeWouldRefuse(t *testing.T) {
	cases := map[string]struct{ author, msg, extra string }{
		"message over 32 KiB":       {defaultAuthor, strings.Repeat("m", 32<<10+1), ""},
		"message not utf-8":         {defaultAuthor, "bad \xff\xfe message\n", ""},
		"author name ends with dot": {"Ada. <ada@example.com> 1700000000 +0100", "m\n", ""},
		"author name starts blank":  {" Ada <ada@example.com> 1700000000 +0100", "m\n", ""},
		"author name empty":         {" <ada@example.com> 1700000000 +0100", "m\n", ""},
		"author zone minus zero":    {"Ada <ada@example.com> 1700000000 -0000", "m\n", ""},
		"encoding header":           {defaultAuthor, "m\n", "encoding ISO-8859-1\n"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var bad string
			e, shas := newPlanEnv(t, func(s *src) []string {
				body := "tree " + s.leafTree(1) + "\nauthor " + tc.author + "\ncommitter t <t@x> 1700000001 +0000\n" + tc.extra + "\n" + tc.msg
				bad = g(t, s.dir, []byte(body), "hash-object", "-t", "commit", "-w", "--stdin", "--literally")
				return []string{bad}
			})
			_, err := e.repo.Plan(ctx(), shas[0], nil, signedSet(), 10)
			var ue *UnsignableError
			if !errors.Is(err, ErrUnsignable) || !errors.As(err, &ue) || ue.SHA != bad {
				t.Fatalf("err = %v", err)
			}
			p, err := e.repo.Plan(ctx(), shas[0], nil, signedSet(bad), 10)
			if err != nil || p.Recreated != 0 {
				t.Fatalf("a signed commit is never recreated: %+v %v", p, err)
			}
		})
	}
}

func TestPlanUnsignableErrorNamesNoContent(t *testing.T) {
	e, shas := newPlanEnv(t, func(s *src) []string {
		return []string{s.mk(s.leafTree(1), "Secret Name. <secret@example.com> 1700000000 +0100", "secret message\n")}
	})
	_, err := e.repo.Plan(ctx(), shas[0], nil, signedSet(), 10)
	if err == nil || strings.Contains(err.Error(), "Secret") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("err = %v", err)
	}
}
