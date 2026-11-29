package e2e

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRemoteP3RebaseScenario(t *testing.T) {
	cfg, marker := newP3Config(t, "")
	w := newP3(t, p3Opts{rcfg: cfg})
	w.switchBranch(t, "feat/rebase")
	orig := w.plainN(t, 3, "r")
	localTip := orig[2].sha

	text := w.mustPush(t, "feat/rebase")
	if !strings.Contains(text, "re-signed 3 commit(s)") {
		t.Fatalf("output = %q, want the re-sign line", text)
	}
	w.scanNoLaptopPaths(t, "push output", text)

	newShas := w.bareRange(t, "feat/rebase")
	w.assertResigned(t, orig, newShas)
	if got := sh(t, w.forkBare, "rev-parse", "feat/rebase"); got != newShas[2] {
		t.Fatalf("remote branch = %s, want %s", got, newShas[2])
	}
	if got := sh(t, w.repo, "rev-parse", "refs/heads/feat/rebase"); got != newShas[2] {
		t.Fatalf("local branch = %s, want the re-signed tip %s (was %s)", got, newShas[2], localTip)
	}
	for _, s := range newShas {
		if got := sh(t, w.repo, "cat-file", "-t", s); got != "commit" {
			t.Fatalf("re-signed commit %s is missing locally: %s", s, got)
		}
		w.goodSignature(t, w.repo, s)
	}
	if rows := w.signedRows(t, hostA); rows != 3 {
		t.Fatalf("signed_commits rows = %d, want 3", rows)
	}

	var decision, result *int
	recs := w.pushRecords(t)
	for i, r := range recs {
		switch {
		case r.Phase == "decision" && decision == nil:
			decision = &i
			if r.Facts["session_host"] != hostA {
				t.Fatalf("decision facts lack session_host: %+v", r.Facts)
			}
		case r.Phase == "result" && result == nil:
			result = &i
			if r.Facts["session_host"] != hostA {
				t.Fatalf("result facts lack session_host: %+v", r.Facts)
			}
			for _, o := range orig {
				if !strings.Contains(r.Facts["resigned"], o.sha[:7]) {
					t.Fatalf("resigned fact %q lacks %s", r.Facts["resigned"], o.sha[:7])
				}
			}
			if r.Facts["new_tip"] != newShas[2] {
				t.Fatalf("new_tip fact = %q", r.Facts["new_tip"])
			}
		}
	}
	if decision == nil || result == nil || *decision >= *result {
		t.Fatalf("audit order: %+v", recs)
	}

	patches := filesUnder(t, w.stateDirDiffs())
	if len(patches) != 3 {
		t.Fatalf("diff store holds %d patches, want 3: %v", len(patches), patches)
	}
	var stored strings.Builder
	for _, p := range patches {
		stored.WriteString(readGzip(t, p))
	}
	for i := range 3 {
		if !strings.Contains(stored.String(), fmt.Sprintf("+r %d", i)) {
			t.Fatalf("the stored diffs lack the change of commit %d:\n%s", i, stored.String())
		}
	}

	b, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("the pre-push host hook did not run: %v", err)
	}
	hook := string(b)
	if !strings.Contains(hook, "refs/remotes/origin/main "+w.baseSHA) {
		t.Fatalf("the pre-push hook did not see the tracking ref of main:\n%s", hook)
	}
	if !strings.Contains(hook, newShas[2]+" "+newShas[2]+" refs/heads/feat/rebase") {
		t.Fatalf("the pre-push hook did not see the pushed ref:\n%s", hook)
	}
	if got := w.scratchWorktreeFiles(t); len(got) != 0 {
		t.Fatalf("scratch work tree holds files after the push: %v", got)
	}
	if !slices.Equal(w.bareRange(t, "feat/rebase"), newShas) {
		t.Fatal("remote history changed")
	}
}

func TestRemoteP3CommitThenPush(t *testing.T) {
	w := newP3(t, p3Opts{})
	w.switchBranch(t, "feat/signed")
	stageFile(t, w.repo, "a.txt", "signed by main\n")
	res := commitIn(t, w.cs, "/workspace", "feat: signed by main")
	if res.IsError {
		t.Fatalf("git_commit: %s", textOf(res))
	}
	tip := sh(t, w.repo, "rev-parse", "HEAD")
	uploadsBefore := w.uploads()
	state := w.fullState(t)

	text := w.mustPush(t, "feat/signed")
	if strings.Contains(text, "re-signed") {
		t.Fatalf("a push of gatekeeper-signed commits re-signed something: %q", text)
	}
	if got := w.uploads(); got != uploadsBefore {
		t.Fatalf("uploads = %d after the push, want %d: nothing had to be sent", got, uploadsBefore)
	}
	if got := sh(t, w.forkBare, "rev-parse", "feat/signed"); got != tip {
		t.Fatalf("remote branch = %s, want exactly the signed commit %s", got, tip)
	}
	if got := w.bareRange(t, "feat/signed"); len(got) != 1 || got[0] != tip {
		t.Fatalf("remote got %v, want only %s", got, tip)
	}
	w.goodSignature(t, w.forkBare, tip)
	if got := w.fullState(t); got != state {
		t.Fatalf("local repository changed:\nbefore %s\nafter  %s", state, got)
	}
	if rows := w.signedRows(t, hostA); rows != 1 {
		t.Fatalf("signed_commits rows = %d, want 1", rows)
	}
	if got := w.toolCount("git_push"); got != 1 {
		t.Fatalf("git_push calls = %d", got)
	}
}

func TestRemoteP3MixedHistory(t *testing.T) {
	t.Run("signed then unsigned", func(t *testing.T) {
		w := newP3(t, p3Opts{})
		w.switchBranch(t, "feat/mixed")
		stageFile(t, w.repo, "s.txt", "signed\n")
		if res := commitIn(t, w.cs, "/workspace", "feat: signed first"); res.IsError {
			t.Fatalf("git_commit: %s", textOf(res))
		}
		signed := sh(t, w.repo, "rev-parse", "HEAD")
		u := w.plain(t, "u.txt", "unsigned\n", "feat: unsigned on top", p3AgentName, p3AgentEmail, "2024-04-01T09:00:00+02:00")

		text := w.mustPush(t, "feat/mixed")
		if !strings.Contains(text, "re-signed 1 commit(s)") {
			t.Fatalf("output = %q", text)
		}
		rng := w.bareRange(t, "feat/mixed")
		if len(rng) != 2 || rng[0] != signed {
			t.Fatalf("remote range = %v, want the signed commit %s first", rng, signed)
		}
		n := w.describe(t, w.forkBare, rng[1])
		if n.sha == u.sha || n.tree != u.tree || n.name != p3AgentName || n.date != u.date {
			t.Fatalf("re-signed commit %+v vs original %+v", n, u)
		}
		w.goodSignature(t, w.forkBare, rng[1])
		if parents := sh(t, w.forkBare, "rev-list", "--parents", "-n1", rng[1]); parents != rng[1]+" "+signed {
			t.Fatalf("parents = %q", parents)
		}
		if got := sh(t, w.repo, "rev-parse", "refs/heads/feat/mixed"); got != rng[1] {
			t.Fatalf("local branch = %s, want %s", got, rng[1])
		}
		if rows := w.signedRows(t, hostA); rows != 2 {
			t.Fatalf("signed_commits rows = %d, want 2", rows)
		}
	})

	t.Run("merge of two unsigned branches", func(t *testing.T) {
		w := newP3(t, p3Opts{})
		w.switchBranch(t, "side")
		b1 := w.plain(t, "b1.txt", "b1\n", "feat: b1", "Side Author", "side@example.com", "2024-05-01T10:00:00+00:00")
		b2 := w.plain(t, "b2.txt", "b2\n", "feat: b2", "Side Author", "side@example.com", "2024-05-02T10:00:00+00:00")
		w.switchBranch(t, "feat/merge")
		a1 := w.plain(t, "a1.txt", "a1\n", "feat: a1", p3AgentName, p3AgentEmail, "2024-05-03T10:00:00+00:00")
		a2 := w.plain(t, "a2.txt", "a2\n", "feat: a2", p3AgentName, p3AgentEmail, "2024-05-04T10:00:00+00:00")
		sh(t, w.repo, "merge", "-q", "--no-ff", "--no-gpg-sign", "-m", "merge: side into feat", "side")
		merge := w.describe(t, w.repo, "HEAD")

		text := w.mustPush(t, "feat/merge")
		if !strings.Contains(text, "re-signed 5 commit(s)") {
			t.Fatalf("output = %q", text)
		}
		newTip := sh(t, w.forkBare, "rev-parse", "feat/merge")
		parents := strings.Fields(sh(t, w.forkBare, "rev-list", "--parents", "-n1", newTip))[1:]
		if len(parents) != 2 {
			t.Fatalf("merge parents = %v", parents)
		}
		for i, want := range []plainCommit{a2, b2} {
			p := w.describe(t, w.forkBare, parents[i])
			if p.sha == want.sha || p.tree != want.tree || p.msg != want.msg || p.name != want.name {
				t.Fatalf("merge parent %d = %+v, want the re-signed %+v", i, p, want)
			}
			w.goodSignature(t, w.forkBare, p.sha)
		}
		m := w.describe(t, w.forkBare, newTip)
		if m.tree != merge.tree || m.msg != merge.msg {
			t.Fatalf("merge commit %+v vs original %+v", m, merge)
		}
		w.goodSignature(t, w.forkBare, newTip)
		for _, o := range []plainCommit{a1, b1} {
			if got := sh(t, w.forkBare, "log", "--format=%an|%s", "--all", "--grep", "^"+o.msg+"$"); !strings.Contains(got, o.name+"|"+o.msg) {
				t.Fatalf("commit %q missing on the remote", o.msg)
			}
		}
		if n := strings.Count(sh(t, w.forkBare, "rev-list", w.baseSHA+".."+newTip), "\n") + 1; n != 5 {
			t.Fatalf("remote got %d new commits, want 5", n)
		}
		if got := sh(t, w.repo, "rev-parse", "refs/heads/feat/merge"); got != newTip {
			t.Fatalf("local branch = %s, want %s", got, newTip)
		}
	})

	t.Run("new branch off the default branch", func(t *testing.T) {
		w := newP3(t, p3Opts{})
		w.switchBranch(t, "feat/new")
		orig := w.plainN(t, 2, "n")
		mainBefore := sh(t, w.forkBare, "rev-parse", "main")
		w.mustPush(t, "feat/new")
		w.assertResigned(t, orig, w.bareRange(t, "feat/new"))
		if got := sh(t, w.forkBare, "rev-parse", "main"); got != mainBefore {
			t.Fatalf("remote main moved to %s", got)
		}
		if got := sh(t, w.forkBare, "rev-parse", "feat/new~2"); got != w.baseSHA {
			t.Fatalf("the base was re-signed: %s, want %s", got, w.baseSHA)
		}
	})

	t.Run("root commit", func(t *testing.T) {
		w := newP3(t, p3Opts{})
		sh(t, w.repo, "switch", "-q", "--orphan", "orphan")
		mustWrite(t, filepath.Join(w.repo, "root.txt"), "root\n", 0o644)
		sh(t, w.repo, "add", "root.txt")
		sh(t, w.repo, "commit", "-q", "--no-gpg-sign", "-m", "chore: root", "--author", p3AgentName+" <"+p3AgentEmail+">", "--date", "2023-01-02T03:04:05+00:00")
		orig := w.describe(t, w.repo, "HEAD")
		text := w.mustPush(t, "orphan")
		if !strings.Contains(text, "re-signed 1 commit(s)") {
			t.Fatalf("output = %q", text)
		}
		newTip := sh(t, w.forkBare, "rev-parse", "orphan")
		if got := sh(t, w.forkBare, "rev-list", "--parents", "-n1", newTip); got != newTip {
			t.Fatalf("root commit has parents: %q", got)
		}
		n := w.describe(t, w.forkBare, newTip)
		if n.sha == orig.sha || n.tree != orig.tree || n.date != orig.date || n.name != orig.name {
			t.Fatalf("root commit %+v vs original %+v", n, orig)
		}
		w.goodSignature(t, w.forkBare, newTip)
	})
}

func (w *p3w) approvalPage(t *testing.T, id string) string {
	t.Helper()
	n := w.notif.forApproval(t, id)
	code, body := httpDo(t, "GET", w.s.pageURL(t, n.URL), "", "")
	if code != 200 {
		t.Fatalf("approval page = %d", code)
	}
	return body
}

func TestRemoteP3Policy(t *testing.T) {
	t.Run("unknown repository is denied before any work", func(t *testing.T) {
		w := newP3(t, p3Opts{})
		sh(t, w.repo, "remote", "set-url", "origin", "https://github.com/example-org/unlisted.git")
		w.switchBranch(t, "feat/denied")
		w.plainN(t, 2, "d")
		state := w.fullState(t)
		refs := w.bareRefs(t)

		res := w.push(t, "feat/denied")
		text := w.failedContaining(t, res, "denied")
		t.Logf("deny text: %q", text)
		if got := w.fullState(t); got != state {
			t.Fatal("the local repository changed after a denied push")
		}
		if got := w.bareRefs(t); got != refs {
			t.Fatalf("remote changed:\n%s\n%s", refs, got)
		}
		recs := w.pushRecords(t)
		if len(recs) == 0 {
			t.Fatal("no audit record of the denied push")
		}
		for _, r := range recs {
			if r.Facts["session_host"] != hostA {
				t.Fatalf("record lacks session_host: %+v", r)
			}
			if r.Facts["resign_diffs_sha256"] != "" || r.Facts["diff_stat"] != "" || r.Facts["commits"] != "" {
				t.Fatalf("a denied push computed plan or diff facts: %+v", r.Facts)
			}
		}
		dec := recs[0]
		if dec.Phase != "decision" || dec.Decision != "denied" || dec.Rule != "default" || dec.Facts["repo_url"] == "" || len(dec.PolicyUnknown) == 0 {
			t.Fatalf("decision record = %+v", dec)
		}
		if files := filesUnder(t, w.stateDirDiffs()); len(files) != 0 {
			t.Fatalf("diff store written for a denied push: %v", files)
		}
		if rows := w.signedRows(t, hostA); rows != 0 {
			t.Fatalf("signed_commits rows = %d", rows)
		}
		for _, id := range scratchRepoDirs(t, w.hostScratchDir(hostA)) {
			dir := filepath.Join(w.hostScratchDir(hostA), id)
			if got := sh(t, dir, "for-each-ref", "refs/remotes"); got != "" {
				t.Fatalf("a denied push fetched the remote: %s", got)
			}
		}
	})

	t.Run("protected branch needs tier 2", func(t *testing.T) {
		w := newP3(t, p3Opts{})
		orig := w.plainN(t, 1, "p")
		localTip := orig[0].sha
		mainBefore := sh(t, w.forkBare, "rev-parse", "main")

		ch := w.pushAsync("main", false)
		pv := w.s.pendingOne(t)
		if pv.Tool != "git_push" || pv.Tier != 2 || pv.Facts["session_host"] != hostA || pv.Facts["branch"] != "main" {
			t.Fatalf("pending = %+v", pv)
		}
		if !strings.Contains(pv.Facts["commits"], orig[0].sha[:7]) || pv.Facts["resign_count"] != "1" {
			t.Fatalf("pending facts lack the commit list: %+v", pv.Facts)
		}
		if got := sh(t, w.forkBare, "rev-parse", "main"); got != mainBefore {
			t.Fatal("remote moved before the approval")
		}
		if err := w.s.admin.Decide(pv.ID, false); err != nil {
			t.Fatal(err)
		}
		res := toolAwait(t, ch)
		w.failedContaining(t, res, "denied")
		if got := sh(t, w.forkBare, "rev-parse", "main"); got != mainBefore {
			t.Fatalf("a denied push moved the remote to %s", got)
		}
		if got := sh(t, w.repo, "rev-parse", "refs/heads/main"); got != localTip {
			t.Fatalf("a denied push moved the local branch to %s", got)
		}
		if rows := w.signedRows(t, hostA); rows != 0 {
			t.Fatalf("signed_commits rows = %d after a denied push", rows)
		}

		ch = w.pushAsync("main", false)
		pv = w.s.pendingOne(t)
		if err := w.s.admin.Decide(pv.ID, true); err != nil {
			t.Fatal(err)
		}
		res = toolAwait(t, ch)
		if res.IsError || !strings.Contains(textOf(res), "re-signed 1 commit(s)") {
			t.Fatalf("approved push: %v %q", res.IsError, textOf(res))
		}
		w.assertResigned(t, orig, w.bareRange(t, "main"))
	})

	t.Run("force push uses the lease", func(t *testing.T) {
		w := newP3(t, p3Opts{})
		w.switchBranch(t, "feat/force")
		first := w.plainN(t, 1, "f")
		w.mustPush(t, "feat/force")
		pushed := sh(t, w.forkBare, "rev-parse", "feat/force")
		sh(t, w.repo, "reset", "-q", "--hard", w.baseSHA)
		second := w.plain(t, "g.txt", "g\n", "feat: rewritten", p3AgentName, p3AgentEmail, "2024-06-01T10:00:00+00:00")
		_ = first

		ch := w.pushAsync("feat/force", true)
		pv := w.s.pendingOne(t)
		if pv.Facts["force"] != "true" || pv.Tier != 2 {
			t.Fatalf("pending = %+v", pv)
		}
		tree := sh(t, w.forkBare, "rev-parse", w.baseSHA+"^{tree}")
		other := sh(t, w.forkBare, "-c", "user.name=Other", "-c", "user.email=o@example.com", "commit-tree", tree, "-p", pushed, "-m", "someone else was here")
		sh(t, w.forkBare, "update-ref", "refs/heads/feat/force", other)
		if err := w.s.admin.Decide(pv.ID, true); err != nil {
			t.Fatal(err)
		}
		res := toolAwait(t, ch)
		text := w.failedContaining(t, res, "state changed since approval was granted")
		t.Logf("lease text: %q", text)
		if got := sh(t, w.forkBare, "rev-parse", "feat/force"); got != other {
			t.Fatalf("remote = %s, want the concurrent commit %s: the lease did not hold", got, other)
		}
		if got := sh(t, w.repo, "rev-parse", "refs/heads/feat/force"); got != second.sha {
			t.Fatalf("local branch moved to %s", got)
		}

		sh(t, w.repo, "fetch", "-q", w.forkBare, "feat/force")
		ch = w.pushAsync("feat/force", true)
		pv = w.s.pendingOne(t)
		if err := w.s.admin.Decide(pv.ID, true); err != nil {
			t.Fatal(err)
		}
		res = toolAwait(t, ch)
		if res.IsError {
			t.Fatalf("force push without interference failed: %s", textOf(res))
		}
		n := w.bareRange(t, "feat/force")
		if len(n) != 1 || w.describe(t, w.forkBare, n[0]).tree != second.tree {
			t.Fatalf("remote range after the force push = %v", n)
		}
		w.goodSignature(t, w.forkBare, n[0])
	})
}

func TestRemoteP3RateAndPendingLimits(t *testing.T) {
	t.Run("per host call rate", func(t *testing.T) {
		w := newP3(t, p3Opts{over: []cfgOverride{withHost(hostA, map[string]any{"calls_per_minute": 3})}})
		w.switchBranch(t, "feat/rate")
		w.plainN(t, 1, "r")
		w.mustFetch(t)
		w.mustPush(t, "feat/rate")
		w.mustFetch(t)
		before := w.bareRefs(t)
		w.switchBranch(t, "feat/rate2")
		w.plainN(t, 1, "s")
		res := w.push(t, "feat/rate2")
		w.failedContaining(t, res, hostRateText)
		if got := w.bareRefs(t); got != before {
			t.Fatal("a rate limited push reached the remote")
		}
		res = w.fetch(t)
		w.failedContaining(t, res, hostRateText)
	})

	t.Run("per session call rate", func(t *testing.T) {
		w := newP3(t, p3Opts{over: []cfgOverride{func(m map[string]any) {
			m["limits"] = map[string]any{"tool_calls_per_minute": 2, "tier2_requests_per_minute": 1}
		}}})
		w.switchBranch(t, "feat/sess")
		w.plainN(t, 1, "q")
		w.mustFetch(t)
		w.mustPush(t, "feat/sess")
		before := w.bareRefs(t)
		w.switchBranch(t, "feat/sess2")
		w.plainN(t, 1, "z")
		w.failedContaining(t, w.push(t, "feat/sess2"), "rate limit exceeded")
		if got := w.bareRefs(t); got != before {
			t.Fatal("a rate limited push reached the remote")
		}
	})

	t.Run("per host pending cap", func(t *testing.T) {
		w := newP3(t, p3Opts{over: []cfgOverride{withHost(hostA, map[string]any{"tier2_per_minute": 60, "max_pending": 1})}})
		repo2 := w.rworld.newRepo(t, "proj2", forkURL)
		sh(t, repo2, "fetch", "-q", w.forkBare, "main")
		sh(t, repo2, "reset", "-q", "--hard", w.baseSHA)
		tok2, _ := w.p.register(t, "lab2", repo2)
		cs2 := w.p.connect(t, tok2)

		w.plainN(t, 1, "a")
		sh(t, repo2, "-c", "user.name=A", "-c", "user.email=a@example.com", "commit", "-q", "--allow-empty", "--no-gpg-sign", "-m", "feat: second repo")
		ch1 := w.pushAsync("main", false)
		waitPending(t, w.s, 1)
		before := w.bareRefs(t)
		res := toolDo(t, cs2, "git_push", map[string]any{"repo_path": "/workspace", "remote": "origin", "branch": "main"})
		text := w.failedContaining(t, res, "for this host")
		t.Logf("pending cap text: %q", text)
		if got := w.bareRefs(t); got != before {
			t.Fatal("a refused push reached the remote")
		}
		pv := w.s.pendingOne(t)
		if err := w.s.admin.Decide(pv.ID, false); err != nil {
			t.Fatal(err)
		}
		if r := toolAwait(t, ch1); !r.IsError {
			t.Fatal("denied push succeeded")
		}
	})
}

func TestRemoteP3ResignCaps(t *testing.T) {
	t.Run("51 refused and 50 pass", func(t *testing.T) {
		w := newP3(t, p3Opts{})
		w.switchBranch(t, "feat/cap")
		orig := w.plainN(t, 51, "c")
		state := w.fullState(t)
		refs := w.bareRefs(t)
		res := w.push(t, "feat/cap")
		w.failedExact(t, res, p3ResignCapText)
		if got := w.bareRefs(t); got != refs {
			t.Fatalf("a refused push changed the remote:\n%s\n%s", refs, got)
		}
		if got := w.fullState(t); got != state {
			t.Fatal("a refused push changed the local repository")
		}
		if rows := w.signedRows(t, hostA); rows != 0 {
			t.Fatalf("signed_commits rows = %d after a refused push", rows)
		}

		sh(t, w.repo, "update-ref", "refs/heads/feat/cap", orig[49].sha)
		text := w.mustPush(t, "feat/cap")
		if !strings.Contains(text, "re-signed 50 commit(s)") {
			t.Fatalf("output = %q", text)
		}
		w.assertResigned(t, orig[:50], w.bareRange(t, "feat/cap"))
	})

	t.Run("configured max_resign", func(t *testing.T) {
		w := newP3(t, p3Opts{over: []cfgOverride{withHost(hostA, map[string]any{"max_resign": 3})}})
		w.switchBranch(t, "feat/small")
		orig := w.plainN(t, 4, "m")
		refs := w.bareRefs(t)
		w.failedExact(t, w.push(t, "feat/small"), p3ResignCapText)
		if got := w.bareRefs(t); got != refs {
			t.Fatal("remote changed")
		}
		sh(t, w.repo, "update-ref", "refs/heads/feat/small", orig[2].sha)
		if text := w.mustPush(t, "feat/small"); !strings.Contains(text, "re-signed 3 commit(s)") {
			t.Fatalf("output = %q", text)
		}
	})

	t.Run("huge diff", func(t *testing.T) {
		w := newP3(t, p3Opts{rcfg: rcfg{maxDiffKiB: 64}})
		w.switchBranch(t, "feat/huge")
		w.plain(t, "big.txt", randomText(11, 200<<10), "feat: huge", p3AgentName, p3AgentEmail, "2024-07-01T10:00:00+00:00")
		state := w.fullState(t)
		refs := w.bareRefs(t)
		w.failedExact(t, w.push(t, "feat/huge"), p3DiffTooLarge)
		if got := w.bareRefs(t); got != refs {
			t.Fatal("remote changed")
		}
		if got := w.fullState(t); got != state {
			t.Fatal("local repository changed")
		}
		if rows := w.signedRows(t, hostA); rows != 0 {
			t.Fatalf("signed_commits rows = %d", rows)
		}
		if files := filesUnder(t, w.stateDirDiffs()); len(files) != 0 {
			t.Fatalf("diff store holds %v for a refused push", files)
		}
	})
}

func readGzip(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
