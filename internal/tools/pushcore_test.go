package tools

import (
	"slices"
	"testing"
)

func TestLocalPushFactKeysAreExactlyTheLocalOnes(t *testing.T) {
	f := newFixture(t)
	f.stageFile(t, "a")
	if _, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: a"}); err != nil {
		t.Fatal(err)
	}
	sh(t, f.hostDir, "switch", "-q", "-c", "feat/x")
	if _, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"}); err != nil {
		t.Fatal(err)
	}
	r := f.lastRecord(t, "git_push")
	var keys []string
	for k := range r.Facts {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	want := []string{"branch", "commit", "force", "policy.fact.own_fork", "policy.fact.protected", "policy.fact.repo", "policy.rule", "policy.tier", "remote", "repo", "url"}
	if !slices.Equal(keys, want) {
		t.Fatalf("keys = %v, want %v", keys, want)
	}
	if r.Facts["force"] != "false" || r.Facts["remote"] != "fork" || r.Facts["branch"] != "feat/x" {
		t.Fatalf("facts = %v", r.Facts)
	}
}
