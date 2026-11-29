package gitexec

import (
	"errors"
	"testing"
)

func TestFetchPrunedRemovesTrackingRefsOfDeletedBranches(t *testing.T) {
	isolateHome(t, "")
	repo := repoFor(t, initRepo(t, true))
	bare, tips := fbSource(t)
	if res, err := FetchPruned(ctx(t), OSRunner{}, repo, bare, "fork"); err != nil || res.ExitCode != 0 {
		t.Fatalf("FetchPruned: %v %+v", err, res)
	}
	for b, want := range tips {
		if got := runGit(t, repo.WorkTree, "rev-parse", "--verify", "refs/remotes/fork/"+b); got != want {
			t.Fatalf("fork/%s = %q, want %s", b, got, want)
		}
	}
	runGit(t, bare, "update-ref", "-d", "refs/heads/other")
	runGit(t, bare, "update-ref", "-d", "refs/heads/feature/x")
	if res, err := FetchPruned(ctx(t), OSRunner{}, repo, bare, "fork"); err != nil || res.ExitCode != 0 {
		t.Fatalf("second FetchPruned: %v %+v", err, res)
	}
	for _, b := range []string{"other", "feature/x"} {
		if hasRef(t, repo.WorkTree, "refs/remotes/fork/"+b) {
			t.Fatalf("fork/%s survived the prune", b)
		}
	}
	if !hasRef(t, repo.WorkTree, "refs/remotes/fork/main") {
		t.Fatal("fork/main was pruned")
	}
}

func TestFetchPrunedPrunesPackedRefs(t *testing.T) {
	isolateHome(t, "")
	repo := repoFor(t, initRepo(t, true))
	bare, _ := fbSource(t)
	if _, err := FetchPruned(ctx(t), OSRunner{}, repo, bare, "fork"); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo.WorkTree, "pack-refs", "--all")
	runGit(t, bare, "update-ref", "-d", "refs/heads/other")
	if res, err := FetchPruned(ctx(t), OSRunner{}, repo, bare, "fork"); err != nil || res.ExitCode != 0 {
		t.Fatalf("FetchPruned: %v %+v", err, res)
	}
	if hasRef(t, repo.WorkTree, "refs/remotes/fork/other") {
		t.Fatal("a packed tracking ref survived the prune")
	}
}

func TestFetchPrunedLeavesOtherRefsAlone(t *testing.T) {
	isolateHome(t, "")
	repo := repoFor(t, initRepo(t, true))
	bare, _ := fbSource(t)
	tip := commitFile(t, repo.WorkTree, "k", "k", "k")
	runGit(t, repo.WorkTree, "update-ref", "refs/remotes/upstream/keep", tip)
	runGit(t, repo.WorkTree, "update-ref", "refs/heads/local-only", tip)
	runGit(t, repo.WorkTree, "update-ref", "refs/tags/keep", tip)
	if res, err := FetchPruned(ctx(t), OSRunner{}, repo, bare, "fork"); err != nil || res.ExitCode != 0 {
		t.Fatalf("FetchPruned: %v %+v", err, res)
	}
	for _, ref := range []string{"refs/remotes/upstream/keep", "refs/heads/local-only", "refs/tags/keep"} {
		if !hasRef(t, repo.WorkTree, ref) {
			t.Fatalf("%s was removed", ref)
		}
	}
}

func TestFetchPrunedRefusesBadArguments(t *testing.T) {
	isolateHome(t, "")
	repo := repoFor(t, initRepo(t, true))
	bare, _ := fbSource(t)
	cases := map[string]struct{ url, remote string }{
		"remote slash": {bare, "a/b"},
		"remote dash":  {bare, "-f"},
		"remote empty": {bare, ""},
		"url dash":     {"--upload-pack=x", "fork"},
		"url control":  {"https://example.com/\nx", "fork"},
		"url empty":    {"", "fork"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := FetchPruned(ctx(t), OSRunner{}, repo, c.url, c.remote)
			if !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("err = %v (%+v), want ErrInvalidArgument", err, res)
			}
		})
	}
}

func TestFetchPrunedKeepsHardening(t *testing.T) {
	isolateHome(t, "")
	repo := repoFor(t, initRepo(t, true))
	bare, _ := fbSource(t)
	res, err := FetchPruned(ctx(t), OSRunner{}, repo, bare, "fork")
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("FetchPruned: %v %+v", err, res)
	}
	if got := runGit(t, repo.WorkTree, "tag", "-l"); got != "" {
		t.Fatalf("tags fetched: %q", got)
	}
	assertNotExist(t, repo.GitDir+"/FETCH_HEAD")
	assertNoShadows(t, repo.ShadowBase)
}
