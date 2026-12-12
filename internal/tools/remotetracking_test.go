package tools

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const otherURL = "https://example.test/up/proj.git"

func (p *pushFx) fetchFrom(t *testing.T, url string) {
	t.Helper()
	ctx, _ := p.fetchCtx(t, 1<<20)
	a := p.fargs()
	a.RepoURL = url
	if _, err := p.deps.RemoteFetch(ctx, p.rsess, a); err != nil {
		t.Fatal(err)
	}
}

func resignedOlds(res PushResult) []string {
	var out []string
	for _, r := range res.Resigned {
		out = append(out, r.Old)
	}
	return out
}

func TestRemotePushDoesNotShrinkThePlanWithRefsFetchedFromAnotherURL(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: one", map[string]string{"a.txt": "1\n"})
	c2 := p.commit(t, "feat: two", map[string]string{"b.txt": "2\n"})
	sh(t, p.src, "push", "-q", p.upBare, "main")
	p.fetchFrom(t, otherURL)
	if got := sh(t, p.repo.Dir, "rev-parse", "refs/remotes/fork/main"); got != c2 {
		t.Fatalf("fixture: tracking ref %q", got)
	}
	c3 := p.commit(t, "feat: three", map[string]string{"c.txt": "3\n"})
	p.upload(t)

	res := p.mustPush(t, c3)
	want := []string{c1, c2, c3}
	if got := resignedOlds(res); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("re-signed %v, want %v", got, want)
	}
	rec := p.toolRecords(t, "git_push")[0]
	if rec.Facts["resign_count"] != "3" || rec.Facts["new_commits"] != "3" || !strings.Contains(rec.Facts["commits"], c1[:7]) {
		t.Fatalf("facts %+v", rec.Facts)
	}
}

func TestRemotePushDoesNotKeepTheTrackingRefOfABranchTheRemoteLostMeanwhile(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: one", map[string]string{"a.txt": "1\n"})
	sh(t, p.src, "push", "-q", p.bare, "main")
	p.fetchFrom(t, pushURL)
	sh(t, p.bare, "update-ref", "-d", "refs/heads/main")
	c2 := p.commit(t, "feat: two", map[string]string{"b.txt": "2\n"})
	p.upload(t)

	res := p.mustPush(t, c2)
	if got := resignedOlds(res); strings.Join(got, ",") != c1+","+c2 {
		t.Fatalf("re-signed %v, want both commits", got)
	}
}

func TestRemoteFetchOfAnotherURLUnderTheSameRemoteNameDropsTheOldRefs(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: one", map[string]string{"a.txt": "1\n"})
	sh(t, p.src, "push", "-q", p.bare, "main")
	p.fetchFrom(t, pushURL)
	sh(t, p.src, "switch", "-q", "-c", "other")
	p.commit(t, "feat: other", map[string]string{"o.txt": "1\n"})
	sh(t, p.src, "push", "-q", p.upBare, "other")
	p.fetchFrom(t, otherURL)
	if got := execGit(p.repo.Dir, "rev-parse", "--verify", "-q", "refs/remotes/fork/main"); got != "" {
		t.Fatalf("ref of the previous URL survived: %q (was %s)", got, c1)
	}
	if got := execGit(p.repo.Dir, "rev-parse", "--verify", "-q", "refs/remotes/fork/other"); got == "" {
		t.Fatal("ref of the new URL missing")
	}
}

func TestRemotePushRefusesBeforeApprovalWhatCommitTreeWouldRefuse(t *testing.T) {
	p := newPushFx(t, 0)
	secret := "very-secret-subject-" + strings.Repeat("m", 33<<10)
	c1 := p.commit(t, secret, map[string]string{"a.txt": "1\n"})
	p.upload(t)
	_, err := p.push(t, c1)
	want := "rejected: " + msgUnsignable + " (" + c1[:7] + ")"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %s", err, want)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatal("content in the error")
	}
	if len(p.notif.byKind("approval")) != 0 || slices.Contains(p.subs(), "commit-tree") || slices.Contains(p.subs(), "push") {
		t.Fatalf("work was done: %v", p.subs())
	}
	if r := p.lastRecord(t, "git_push"); r.Decision != "denied" {
		t.Fatalf("%+v", r)
	}
}

func TestRemotePushNewBranchWithoutKnownDefaultBranchAsksTheRemote(t *testing.T) {
	p := newPushFx(t, 0)
	rf := p.facts.repos[forkRepo]
	rf.DefaultBranch = ""
	p.facts.repos[forkRepo] = rf
	base := p.commit(t, "chore: base", map[string]string{"a.txt": "base\n"})
	sh(t, p.src, "push", "-q", p.bare, "main")
	c1 := p.commit(t, "feat: one", map[string]string{"b.txt": "1\n"})
	p.upload(t)
	res := p.mustPush(t, c1)
	if got := resignedOlds(res); len(got) != 1 || got[0] != c1 {
		t.Fatalf("re-signed %v, want only %s (base %s)", got, c1, base)
	}
}

func (p *pushFx) commitAs(t *testing.T, name, mail, msg string, files map[string]string) string {
	t.Helper()
	for f, body := range files {
		mustWrite(t, filepath.Join(p.src, f), body, 0o644)
	}
	sh(t, p.src, "add", "-A")
	cmd := exec.Command("git", "-C", p.src, "commit", "-q", "--allow-empty", "-m", msg)
	cmd.Env = append(gitEnv(), "GIT_AUTHOR_NAME="+name, "GIT_AUTHOR_EMAIL="+mail, "GIT_AUTHOR_DATE="+aliceDate, "GIT_COMMITTER_DATE="+aliceDate)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("commit: %v\n%s", err, out)
	}
	return sh(t, p.src, "rev-parse", "HEAD")
}

func TestRemotePushFactsListTheDistinctAuthorsSanitised(t *testing.T) {
	p := newPushFx(t, 0)
	p.commitAs(t, "Alice", "alice@example.org", "feat: a", map[string]string{"a": "1\n"})
	p.commitAs(t, "Eve \u202eRTL", "eve@example.org", "feat: b", map[string]string{"b": "1\n"})
	tip := p.commitAs(t, "Alice", "alice@example.org", "feat: c", map[string]string{"c": "1\n"})
	p.upload(t)
	p.mustPush(t, tip)
	rec := p.toolRecords(t, "git_push")[0]
	lines := strings.Split(rec.Facts["authors"], "\n")
	if len(lines) != 2 || lines[0] != "Alice <alice@example.org>" || lines[1] != "Eve ?RTL <eve@example.org>" {
		t.Fatalf("authors fact %q", rec.Facts["authors"])
	}
}

func TestRemotePushAuthorsFactIsBounded(t *testing.T) {
	p := newPushFx(t, 0)
	var tip string
	for i := range 13 {
		tip = p.commitAs(t, fmt.Sprintf("Author %02d", i), "a@example.org", "feat: x", map[string]string{"f": strings.Repeat("x", i+1)})
	}
	p.upload(t)
	p.mustPush(t, tip)
	lines := strings.Split(p.toolRecords(t, "git_push")[0].Facts["authors"], "\n")
	if len(lines) != 11 || lines[10] != "... and 3 more" || lines[0] != "Author 00 <a@example.org>" {
		t.Fatalf("authors fact %q", lines)
	}
}

func TestRemotePushAuthorsFactCoversOnlyReSignedCommits(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commitAs(t, "Signed Before", "s@example.org", "feat: s", map[string]string{"s": "1\n"})
	tip := p.commitAs(t, "Fresh", "f@example.org", "feat: f", map[string]string{"f": "1\n"})
	p.upload(t)
	if err := p.repo.RecordSigned(c1, "example-host", "h1", time.Now()); err != nil {
		t.Fatal(err)
	}
	p.mustPush(t, tip)
	if got := p.toolRecords(t, "git_push")[0].Facts["authors"]; got != "Fresh <f@example.org>" {
		t.Fatalf("authors fact %q", got)
	}
}
