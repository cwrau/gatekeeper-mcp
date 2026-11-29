package scratch

import (
	"errors"
	"strings"
	"testing"
)

type chainEnv struct {
	*env
	s    *src
	tips []string
}

func newChainEnv(t *testing.T, n int) *chainEnv {
	t.Helper()
	e := newEnv(t, Config{})
	s := newSrc(t)
	var tips []string
	for i := range n {
		var parents []string
		if len(tips) > 0 {
			parents = []string{tips[len(tips)-1]}
		}
		b := s.blob(strings.Repeat("x", i+1))
		tips = append(tips, s.commit(s.tree(entry{"100644", "f", b}), parents...))
	}
	if err := e.repo.Import(ctx(), s.bundle("all")); err != nil {
		t.Fatal(err)
	}
	return &chainEnv{env: e, s: s, tips: tips}
}

func TestSetTrackingWritesTheRemoteRef(t *testing.T) {
	c := newChainEnv(t, 2)
	if err := c.repo.SetTracking(ctx(), "fork", "main", c.tips[1]); err != nil {
		t.Fatal(err)
	}
	got := g(t, c.repo.Dir, nil, "--git-dir="+c.repo.Dir+"/.git", "rev-parse", "refs/remotes/fork/main")
	if got != c.tips[1] {
		t.Fatalf("ref = %s, want %s", got, c.tips[1])
	}
	if err := c.repo.SetTracking(ctx(), "fork", "main", c.tips[0]); err != nil {
		t.Fatalf("moving back: %v", err)
	}
	if err := c.repo.SetTracking(ctx(), "fork", "feature/x", c.tips[0]); err != nil {
		t.Fatalf("nested branch: %v", err)
	}
}

func TestSetTrackingRefusesBadInput(t *testing.T) {
	c := newChainEnv(t, 1)
	tree := g(t, c.repo.Dir, nil, "--git-dir="+c.repo.Dir+"/.git", "rev-parse", c.tips[0]+"^{tree}")
	cases := map[string]struct{ remote, branch, sha string }{
		"remote slash":   {"a/b", "main", c.tips[0]},
		"remote dash":    {"-x", "main", c.tips[0]},
		"remote empty":   {"", "main", c.tips[0]},
		"branch dash":    {"fork", "-x", c.tips[0]},
		"branch dotdot":  {"fork", "a..b", c.tips[0]},
		"branch lock":    {"fork", "a.lock", c.tips[0]},
		"branch empty":   {"fork", "", c.tips[0]},
		"branch space":   {"fork", "a b", c.tips[0]},
		"branch refs":    {"fork", "refs/heads/x", c.tips[0]},
		"short sha":      {"fork", "main", c.tips[0][:10]},
		"upper sha":      {"fork", "main", strings.ToUpper(c.tips[0])},
		"missing commit": {"fork", "main", strings.Repeat("a", 40)},
		"a tree":         {"fork", "main", tree},
		"empty sha":      {"fork", "main", ""},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if err := c.repo.SetTracking(ctx(), in.remote, in.branch, in.sha); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	for _, r := range c.refs(t) {
		if strings.HasPrefix(r, "refs/remotes/") {
			t.Fatalf("ref created by refused calls: %s", r)
		}
	}
}

func TestSetTrackingMissingCommitIsNotFound(t *testing.T) {
	c := newChainEnv(t, 1)
	err := c.repo.SetTracking(ctx(), "fork", "main", strings.Repeat("a", 40))
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestTrackingTipsReturnsExistingBranchesInOrder(t *testing.T) {
	c := newChainEnv(t, 3)
	for b, i := range map[string]int{"main": 2, "dev": 1, "feature/x": 0} {
		if err := c.repo.SetTracking(ctx(), "fork", b, c.tips[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.repo.SetTracking(ctx(), "other", "main", c.tips[0]); err != nil {
		t.Fatal(err)
	}
	got, err := c.repo.TrackingTips(ctx(), "fork", []string{"feature/x", "missing", "main"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != c.tips[0] || got[1] != c.tips[2] {
		t.Fatalf("tips = %v", got)
	}
	none, err := c.repo.TrackingTips(ctx(), "fork", []string{"nope"})
	if err != nil || len(none) != 0 {
		t.Fatalf("tips = %v err = %v, want none", none, err)
	}
}

func TestTrackingTipsRefusesBadNames(t *testing.T) {
	c := newChainEnv(t, 1)
	for _, in := range []struct {
		remote   string
		branches []string
	}{
		{"a/b", []string{"main"}},
		{"-x", []string{"main"}},
		{"fork", []string{"-x"}},
		{"fork", []string{"a..b"}},
		{"fork", []string{"a b"}},
		{"fork", []string{""}},
	} {
		if _, err := c.repo.TrackingTips(ctx(), in.remote, in.branches); err == nil {
			t.Fatalf("accepted %+v", in)
		}
	}
}
