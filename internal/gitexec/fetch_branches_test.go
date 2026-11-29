package gitexec

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func fbSource(t *testing.T) (bare string, tips map[string]string) {
	t.Helper()
	bare = initBare(t)
	src := initRepo(t, true)
	tips = map[string]string{"main": commitFile(t, src, "a", "a", "a")}
	runGit(t, src, "switch", "-q", "-c", "feature/x")
	tips["feature/x"] = commitFile(t, src, "b", "b", "b")
	runGit(t, src, "switch", "-q", "-c", "other")
	tips["other"] = commitFile(t, src, "c", "c", "c")
	runGit(t, src, "tag", "v1")
	runGit(t, src, "push", "-q", bare, "main", "feature/x", "other", "v1")
	return bare, tips
}

func hasRef(t *testing.T, dir, ref string) bool {
	t.Helper()
	cmd := exec.Command("git", "-C", dir, "rev-parse", "--verify", "-q", ref)
	cmd.Env = append(cleanEnv(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	return cmd.Run() == nil
}

func TestFetchBranchesFetchesOnlyTheNamedBranches(t *testing.T) {
	isolateHome(t, "")
	repo := repoFor(t, initRepo(t, true))
	bare, tips := fbSource(t)
	res, err := FetchBranches(ctx(t), OSRunner{}, repo, bare, "fork", []string{"main", "feature/x"})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("FetchBranches: %v %+v", err, res)
	}
	for _, b := range []string{"main", "feature/x"} {
		if got := runGit(t, repo.WorkTree, "rev-parse", "--verify", "refs/remotes/fork/"+b); got != tips[b] {
			t.Fatalf("fork/%s = %q, want %s", b, got, tips[b])
		}
	}
	if hasRef(t, repo.WorkTree, "refs/remotes/fork/other") {
		t.Fatal("unrequested branch was fetched")
	}
	if got := runGit(t, repo.WorkTree, "tag", "-l"); got != "" {
		t.Fatalf("tags fetched: %q", got)
	}
	if hasRef(t, repo.WorkTree, tips["other"]+"^{commit}") {
		t.Fatal("objects of an unrequested branch were fetched")
	}
	assertNotExist(t, filepath.Join(repo.GitDir, "FETCH_HEAD"))
	assertNoShadows(t, repo.ShadowBase)
}

func TestFetchBranchesMissingBranchIsTyped(t *testing.T) {
	isolateHome(t, "")
	repo := repoFor(t, initRepo(t, true))
	bare, _ := fbSource(t)
	res, err := FetchBranches(ctx(t), OSRunner{}, repo, bare, "fork", []string{"nope"})
	if !errors.Is(err, ErrNoRemoteBranch) {
		t.Fatalf("err = %v, want ErrNoRemoteBranch", err)
	}
	if res.ExitCode == 0 {
		t.Fatalf("exit code 0 for a missing branch: %+v", res)
	}
	if hasRef(t, repo.WorkTree, "refs/remotes/fork/nope") {
		t.Fatal("ref created for a missing branch")
	}
}

func TestFetchBranchesOtherFailureIsNotNoRemoteBranch(t *testing.T) {
	isolateHome(t, "")
	repo := repoFor(t, initRepo(t, true))
	missing := filepath.Join(t.TempDir(), "none.git")
	res, err := FetchBranches(ctx(t), OSRunner{}, repo, missing, "fork", []string{"main"})
	if errors.Is(err, ErrNoRemoteBranch) {
		t.Fatalf("unreachable remote reported as missing branch: %v %+v", err, res)
	}
	if err == nil && res.ExitCode == 0 {
		t.Fatal("fetch from a missing repository succeeded")
	}
}

func TestFetchBranchesRefusesBadArguments(t *testing.T) {
	isolateHome(t, "")
	repo := repoFor(t, initRepo(t, true))
	bare, _ := fbSource(t)
	nine := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}
	cases := map[string]struct {
		url, remote string
		branches    []string
	}{
		"none":            {bare, "fork", nil},
		"nine":            {bare, "fork", nine},
		"duplicate":       {bare, "fork", []string{"main", "main"}},
		"dash":            {bare, "fork", []string{"-x"}},
		"colon":           {bare, "fork", []string{"a:b"}},
		"glob":            {bare, "fork", []string{"*"}},
		"dotdot":          {bare, "fork", []string{"a..b"}},
		"lock":            {bare, "fork", []string{"a.lock"}},
		"space":           {bare, "fork", []string{"a b"}},
		"empty":           {bare, "fork", []string{""}},
		"refs prefix":     {bare, "fork", []string{"refs/heads/main:refs/heads/x"}},
		"full ref":        {bare, "fork", []string{"refs/heads/main"}},
		"remote slash":    {bare, "a/b", []string{"main"}},
		"remote dash":     {bare, "-f", []string{"main"}},
		"remote empty":    {bare, "", []string{"main"}},
		"url dash":        {"--upload-pack=x", "fork", []string{"main"}},
		"url control":     {"https://example.com/\nx", "fork", []string{"main"}},
		"url empty":       {"", "fork", []string{"main"}},
		"plus in branch":  {bare, "fork", []string{"+main"}},
		"newline":         {bare, "fork", []string{"a\nb"}},
		"unicode":         {bare, "fork", []string{"ä"}},
		"trailing dot":    {bare, "fork", []string{"a."}},
		"component dot":   {bare, "fork", []string{"a/.b"}},
		"double slash":    {bare, "fork", []string{"a//b"}},
		"leading slash":   {bare, "fork", []string{"/a"}},
		"trailing slash":  {bare, "fork", []string{"a/"}},
		"head":            {bare, "fork", []string{"HEAD"}},
		"at brace":        {bare, "fork", []string{"a@{1}"}},
		"caret":           {bare, "fork", []string{"a^"}},
		"tilde":           {bare, "fork", []string{"a~1"}},
		"backslash":       {bare, "fork", []string{"a\\b"}},
		"question":        {bare, "fork", []string{"a?"}},
		"bracket":         {bare, "fork", []string{"a["}},
		"nul":             {bare, "fork", []string{"a\x00b"}},
		"overlong branch": {bare, "fork", []string{strings.Repeat("a", 300)}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := FetchBranches(ctx(t), OSRunner{}, repo, c.url, c.remote, c.branches)
			if !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("err = %v (%+v), want ErrInvalidArgument", err, res)
			}
		})
	}
	if _, err := os.Stat(filepath.Join(repo.CommonDir, "refs", "remotes")); err == nil {
		entries, _ := os.ReadDir(filepath.Join(repo.CommonDir, "refs", "remotes"))
		if len(entries) != 0 {
			t.Fatalf("refs created by refused calls: %v", entries)
		}
	}
}

func TestFetchBranchesGitRefusesExtAndFdTransports(t *testing.T) {
	isolateHome(t, "")
	repo := repoFor(t, initRepo(t, true))
	for _, u := range []string{"ext::sh -c id", "fd::3"} {
		res, err := FetchBranches(ctx(t), OSRunner{}, repo, u, "fork", []string{"main"})
		if err == nil && (res.ExitCode == 0 || !strings.Contains(res.Stderr, "not allowed")) {
			t.Fatalf("%s: %v %+v", u, err, res)
		}
	}
}

func TestFetchBranchesAcceptsEightBranches(t *testing.T) {
	isolateHome(t, "")
	repo := repoFor(t, initRepo(t, true))
	bare := initBare(t)
	src := initRepo(t, true)
	commitFile(t, src, "a", "a", "a")
	var names []string
	for _, n := range []string{"b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8"} {
		runGit(t, src, "branch", n)
		names = append(names, n)
	}
	runGit(t, src, "push", "-q", bare, "b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8")
	if res, err := FetchBranches(ctx(t), OSRunner{}, repo, bare, "fork", names); err != nil || res.ExitCode != 0 {
		t.Fatalf("FetchBranches: %v %+v", err, res)
	}
	for _, n := range names {
		if !hasRef(t, repo.WorkTree, "refs/remotes/fork/"+n) {
			t.Fatalf("missing %s", n)
		}
	}
}

func TestFetchBranchesRefusesFileTransportWithoutTestSwitch(t *testing.T) {
	isolateHome(t, "")
	productionProtocols(t)
	repo := repoFor(t, initRepo(t, true))
	bare, _ := fbSource(t)
	res, err := FetchBranches(ctx(t), OSRunner{}, repo, bare, "fork", []string{"main"})
	if err == nil && res.ExitCode == 0 {
		t.Fatal("file transport accepted")
	}
	if hasRef(t, repo.WorkTree, "refs/remotes/fork/main") {
		t.Fatal("ref created over a refused transport")
	}
}

func TestFetchBranchesHostileRepoIsInert(t *testing.T) {
	isolateHome(t, "")
	repo := repoFor(t, initRepo(t, true))
	bare := initBare(t)
	src := initRepo(t, true)
	marker := filepath.Join(t.TempDir(), "ran")
	mustWrite(t, filepath.Join(src, ".gitattributes"), "* filter=evil\n", 0o644)
	commitFile(t, src, "a", "a", "a")
	runGit(t, src, "push", "-q", bare, "main")
	mustWrite(t, filepath.Join(bare, "hooks", "upload-pack"), "#!/bin/sh\ntouch "+marker+"\n", 0o755)
	mustWrite(t, filepath.Join(bare, "config"), "[core]\n\trepositoryformatversion = 0\n\tbare = true\n[uploadpack]\n\tpackObjectsHook = "+marker+"\n", 0o644)
	if res, err := FetchBranches(ctx(t), OSRunner{}, repo, bare, "fork", []string{"main"}); err != nil || res.ExitCode != 0 {
		t.Fatalf("FetchBranches: %v %+v", err, res)
	}
	assertNotExist(t, marker)
}
