package remotegit

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
)

func pruneInto(t *testing.T, dir, remote string, keep []string) error {
	t.Helper()
	return PruneTracking(context.Background(), gitexec.OSRunner{}, repoFor(t, dir), remote, keep)
}

func TestPruneTrackingDeletesOnlyStaleRefsOfThatRemote(t *testing.T) {
	dir := newRepo(t)
	c := commit(t, dir, "a.txt", "a\n", "base")
	for _, ref := range []string{
		"refs/remotes/origin/main", "refs/remotes/origin/feat/gone", "refs/remotes/origin/old",
		"refs/remotes/other/old", "refs/heads/old", "refs/tags/old",
	} {
		runGit(t, dir, "update-ref", ref, c)
	}
	runGit(t, dir, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
	headBefore := runGit(t, dir, "rev-parse", "HEAD")
	if err := pruneInto(t, dir, "origin", []string{"main"}); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"refs/remotes/origin/feat/gone", "refs/remotes/origin/old"} {
		if refValue(t, dir, gone) != "" {
			t.Fatalf("%s survived", gone)
		}
	}
	for _, kept := range []string{"refs/remotes/origin/main", "refs/remotes/origin/HEAD", "refs/remotes/other/old", "refs/heads/old", "refs/tags/old"} {
		if refValue(t, dir, kept) != c {
			t.Fatalf("%s was touched", kept)
		}
	}
	if runGit(t, dir, "rev-parse", "HEAD") != headBefore {
		t.Fatal("HEAD moved")
	}
}

func TestPruneTrackingEmptyListRemovesEverythingUnderTheRemote(t *testing.T) {
	dir := newRepo(t)
	c := commit(t, dir, "a.txt", "a\n", "base")
	runGit(t, dir, "update-ref", "refs/remotes/origin/a", c)
	runGit(t, dir, "update-ref", "refs/remotes/other/a", c)
	if err := pruneInto(t, dir, "origin", nil); err != nil {
		t.Fatal(err)
	}
	if refValue(t, dir, "refs/remotes/origin/a") != "" || refValue(t, dir, "refs/remotes/other/a") != c {
		t.Fatal("wrong refs removed")
	}
}

func TestPruneTrackingNothingToDeleteIsNoop(t *testing.T) {
	dir := newRepo(t)
	c := commit(t, dir, "a.txt", "a\n", "base")
	runGit(t, dir, "update-ref", "refs/remotes/origin/a", c)
	if err := pruneInto(t, dir, "origin", []string{"a", "never-fetched"}); err != nil {
		t.Fatal(err)
	}
	if refValue(t, dir, "refs/remotes/origin/a") != c {
		t.Fatal("a kept ref was removed")
	}
}

func TestPruneTrackingPackedRefs(t *testing.T) {
	dir := newRepo(t)
	c := commit(t, dir, "a.txt", "a\n", "base")
	runGit(t, dir, "update-ref", "refs/remotes/origin/a", c)
	runGit(t, dir, "update-ref", "refs/remotes/origin/b", c)
	runGit(t, dir, "pack-refs", "--all")
	if err := pruneInto(t, dir, "origin", []string{"a"}); err != nil {
		t.Fatal(err)
	}
	if refValue(t, dir, "refs/remotes/origin/b") != "" || refValue(t, dir, "refs/remotes/origin/a") != c {
		t.Fatal("packed refs pruned wrongly")
	}
}

func TestPruneTrackingRefusesHostileListsWithoutDeleting(t *testing.T) {
	dir := newRepo(t)
	c := commit(t, dir, "a.txt", "a\n", "base")
	runGit(t, dir, "update-ref", "refs/remotes/origin/victim", c)
	many := make([]string, MaxBranchNames+1)
	for i := range many {
		many[i] = "b" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676))
	}
	cases := map[string][]string{
		"traversal":    {"../../heads/main"},
		"dotdot":       {"a..b"},
		"heads prefix": {"refs/heads/x"},
		"duplicate":    {"a", "a"},
		"control":      {"a\x01b"},
		"newline":      {"a\nb"},
		"nul":          {"a\x00b"},
		"head":         {"HEAD"},
		"leading dash": {"-d"},
		"empty":        {""},
		"slash end":    {"a/"},
		"too many":     many,
		"one bad":      {"good", "bad name"},
	}
	for name, keep := range cases {
		t.Run(name, func(t *testing.T) {
			err := pruneInto(t, dir, "origin", keep)
			if !errors.Is(err, ErrInvalidBranchList) {
				t.Fatalf("err = %v, want ErrInvalidBranchList", err)
			}
			if refValue(t, dir, "refs/remotes/origin/victim") != c {
				t.Fatal("a ref was deleted by a refused list")
			}
		})
	}
}

func TestPruneTrackingRefusesBadRemoteNames(t *testing.T) {
	dir := newRepo(t)
	c := commit(t, dir, "a.txt", "a\n", "base")
	runGit(t, dir, "update-ref", "refs/remotes/origin/victim", c)
	for _, remote := range []string{"", "a/b", "-x", "..", "origin.", "a b"} {
		err := pruneInto(t, dir, remote, nil)
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("remote %q: err = %v", remote, err)
		}
	}
	if refValue(t, dir, "refs/remotes/origin/victim") != c {
		t.Fatal("a ref was deleted")
	}
}
