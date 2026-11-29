package e2e

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/cli"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remoteproxy"
)

func repoState(t *testing.T, repo string) string {
	t.Helper()
	return sh(t, repo, "ls-files", "-s") + "\n--\n" + sh(t, repo, "diff", "--stat") + "\n--\n" + sh(t, repo, "status", "--porcelain=v2", "--branch")
}

func (rw *rworld) sessionRecords(t *testing.T, sessionID string) []audit.Record {
	t.Helper()
	var out []audit.Record
	for _, r := range rw.records(t) {
		if r.SessionID == sessionID {
			out = append(out, r)
		}
	}
	return out
}

func TestRemoteHappyPath(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	p := rw.newProxy(t, h)
	repo := rw.newRepo(t, "proj", "")
	token, remoteID := p.register(t, "lab", repo)

	oldHead := sh(t, repo, "rev-parse", "HEAD")
	msg := "feat: remote commit\n\nbody line with umlaut ä and a second line"
	stageFile(t, repo, "a.txt", "from the sandbox\n")
	stagedTree := sh(t, repo, "write-tree")
	before := repoState(t, repo)
	mustWrite(t, filepath.Join(repo, "unstaged.txt"), "stays unstaged\n", 0o644)

	text := p.mustCommit(t, token, msg)
	newHead := sh(t, repo, "rev-parse", "HEAD")
	if newHead == oldHead {
		t.Fatalf("branch did not move: %s", text)
	}
	if !strings.HasPrefix(text, "[main "+newHead[:12]+"] feat: remote commit") {
		t.Fatalf("summary = %q", text)
	}
	rw.verify(t, repo, newHead, workName, workEmail)
	if tree := sh(t, repo, "rev-parse", newHead+"^{tree}"); tree != stagedTree {
		t.Fatalf("tree = %s, want the staged tree %s", tree, stagedTree)
	}
	if parents := sh(t, repo, "rev-list", "--parents", "-n1", newHead); parents != newHead+" "+oldHead {
		t.Fatalf("parents = %q, want exactly %s", parents, oldHead)
	}
	if got := sh(t, repo, "log", "-1", "--format=%B", newHead); strings.TrimSpace(got) != msg {
		t.Fatalf("message = %q, want %q", got, msg)
	}
	if after := repoState(t, repo); after != strings.Replace(before, oldHead, newHead, 1) && !strings.Contains(after, "a.txt") {
		t.Fatalf("remote repo state changed:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if got := sh(t, repo, "ls-files", "-s"); !strings.Contains(got, "a.txt") {
		t.Fatalf("index lost the staged file: %s", got)
	}
	if b, err := os.ReadFile(filepath.Join(repo, "unstaged.txt")); err != nil || string(b) != "stays unstaged\n" {
		t.Fatalf("working tree file changed: %q %v", b, err)
	}
	if got := sh(t, repo, "status", "--porcelain"); got != "?? unstaged.txt" {
		t.Fatalf("status after commit = %q", got)
	}

	sid := remoteID
	var decisionIdx, resultIdx = -1, -1
	var diffSHA string
	for i, r := range rw.sessionRecords(t, sid) {
		if r.Tool != "git_commit" {
			continue
		}
		if r.Phase == "decision" && r.Facts["diff_sha256"] != "" && decisionIdx < 0 {
			decisionIdx, diffSHA = i, r.Facts["diff_sha256"]
			if r.Facts["session_host"] != hostA {
				t.Fatalf("decision record lacks session_host: %+v", r.Facts)
			}
		}
		if r.Phase == "result" && resultIdx < 0 {
			resultIdx = i
		}
	}
	if decisionIdx < 0 || resultIdx < 0 || decisionIdx >= resultIdx {
		t.Fatalf("audit order: decision at %d, result at %d: %+v", decisionIdx, resultIdx, rw.sessionRecords(t, sid))
	}
	if d := rw.diffFile(t, diffSHA); !strings.Contains(d, "+from the sandbox") || !strings.Contains(d, "a.txt") {
		t.Fatalf("stored diff lacks the change:\n%s", d)
	}
	if got := dirEntries(t, p.tmpDir()); len(got) != 0 {
		t.Fatalf("proxy temp files left behind: %v", got)
	}
	if got := dirEntries(t, filepath.Join(rw.remoteRoot, ".gatekeeper-shadow")); len(got) != 0 {
		t.Fatalf("proxy shadow dirs left behind: %v", got)
	}
}

func TestRemoteIdentityFollowsScratchLocation(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	p := rw.newProxy(t, h)
	repo := rw.newRepo(t, "proj", elsewhereURL)
	token, _ := p.register(t, "lab", repo)

	stageFile(t, repo, "a.txt", "x\n")
	p.mustCommit(t, token, "feat: elsewhere")
	rw.verify(t, repo, sh(t, repo, "rev-parse", "HEAD"), otherName, otherEmail)
	if _, err := os.Stat(filepath.Join(rw.elseDir, "scratch", hostA)); err != nil {
		t.Fatalf("scratch rule dir not used: %v", err)
	}
	if _, err := os.Stat(filepath.Join(rw.workDir, "scratch", hostA)); err == nil {
		t.Fatal("repository also created under the work tree")
	}
}

func TestRemoteSecondCommitIsIncremental(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	p := rw.newProxy(t, h)
	repo := rw.newRepo(t, "proj", "")
	token, _ := p.register(t, "lab", repo)
	base := sh(t, repo, "rev-parse", "HEAD")

	stageFile(t, repo, "a.txt", "one\n")
	p.mustCommit(t, token, "feat: first")
	first := sh(t, repo, "rev-parse", "HEAD")
	stageFile(t, repo, "b.txt", "two\n")
	p.mustCommit(t, token, "feat: second")
	second := sh(t, repo, "rev-parse", "HEAD")

	haves, uploads := p.link.snapshot()
	if len(haves) != 2 || len(uploads) != 2 {
		t.Fatalf("haves = %v, uploads = %v", haves, uploads)
	}
	if len(haves[0]) != 0 {
		t.Fatalf("first have = %v, want none", haves[0])
	}
	if len(haves[1]) == 0 {
		t.Fatal("second have is empty: nothing negotiated")
	}
	if uploads[1]*4 >= uploads[0] {
		t.Fatalf("second bundle %d bytes is not much smaller than the first %d: not incremental", uploads[1], uploads[0])
	}
	if parents := sh(t, repo, "rev-list", "--parents", "-n1", second); parents != second+" "+first {
		t.Fatalf("second parents = %q", parents)
	}
	if parents := sh(t, repo, "rev-list", "--parents", "-n1", first); parents != first+" "+base {
		t.Fatalf("first parents = %q", parents)
	}
	rw.verify(t, repo, first, workName, workEmail)
	rw.verify(t, repo, second, workName, workEmail)
}

func TestRemotePolicyFactEndToEnd(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: []any{tier2Rule(hostA)}})
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	p := rw.newProxy(t, h)
	repo := rw.newRepo(t, "proj", "")
	token, _ := p.register(t, "lab", repo)
	cs := p.connect(t, token)
	head := sh(t, repo, "rev-parse", "HEAD")

	stageFile(t, repo, "a.txt", "approve me\n")
	ch := remoteCallAsync(cs, "feat: needs approval")
	pv := s.pendingOne(t)
	if pv.Tool != "git_commit" || pv.Tier != 2 || pv.Rule != "remote commits need a human" || pv.Facts["session_host"] != hostA || pv.Facts["diff_sha256"] == "" {
		t.Fatalf("pending = %+v", pv)
	}
	if got := sh(t, repo, "rev-parse", "HEAD"); got != head {
		t.Fatal("branch moved before the approval")
	}
	if err := s.admin.Decide(pv.ID, true); err != nil {
		t.Fatal(err)
	}
	res := remoteAwait(t, ch)
	if res.IsError {
		t.Fatalf("approved commit failed: %s", textOf(res))
	}
	approved := sh(t, repo, "rev-parse", "HEAD")
	if approved == head {
		t.Fatal("approved commit did not move the branch")
	}
	rw.verify(t, repo, approved, workName, workEmail)
	r := rw.lastRecord(t, "git_commit")
	if r.Phase != "result" {
		t.Fatalf("last record = %+v", r)
	}

	stageFile(t, repo, "b.txt", "deny me\n")
	ch = remoteCallAsync(cs, "feat: denied")
	pv = s.pendingOne(t)
	if err := s.admin.Decide(pv.ID, false); err != nil {
		t.Fatal(err)
	}
	res = remoteAwait(t, ch)
	if !res.IsError || !strings.Contains(textOf(res), "denied") {
		t.Fatalf("denied commit result = %v %q", res.IsError, textOf(res))
	}
	rw.assertPathFree(t, textOf(res))
	if got := sh(t, repo, "rev-parse", "HEAD"); got != approved {
		t.Fatalf("denied commit moved the branch to %s", got)
	}

	local := connect(t, s, rw.register(t, s, "local-agent").Token)
	sh(t, rw.proj, "switch", "-q", "-c", "feat/local")
	rw.stage(t, "l.txt", "local\n")
	mustSucceed(t, call(t, local, "git_commit", commitArgs("feat: local")))
	if pend, err := s.admin.Pending(); err != nil || len(pend) != 0 {
		t.Fatalf("local commit left pending approvals: %+v %v", pend, err)
	}
	var localRule string
	for _, r := range rw.records(t) {
		if r.Tool == "git_commit" && r.SessionLabel == "local-agent" && r.Phase == "decision" {
			localRule = r.Rule
		}
	}
	if localRule != "local commits" {
		t.Fatalf("local session matched rule %q, want the local commits rule", localRule)
	}
}

func TestRemoteHostHook(t *testing.T) {
	hookDir := t.TempDir()
	hookDir, _ = filepath.EvalSymlinks(hookDir)
	script := func(name, body string) string {
		p := filepath.Join(hookDir, name)
		mustWrite(t, p, "#!/bin/sh\n"+body, 0o755)
		return p
	}

	run := func(t *testing.T, gitHooks, hookPath string) (rw *rworld, repo, token string, p *proxy) {
		extra := ""
		if hookPath != "" {
			extra = "[hook \"e2e\"]\n\tevent = pre-commit\n\tcommand = " + hookPath
		}
		rw = newRWorld(t, rcfg{gitHooks: gitHooks, repoAllow: []string{"pushrules.*"}, hostGit: extra})
		s := rw.startHosts(t)
		h := rw.enroll(t, s, hostA)
		p = rw.newProxy(t, h, "pushrules.*")
		repo = rw.newRepo(t, "proj", "")
		sh(t, repo, "config", "pushrules.x", "allowlisted-value")
		token, _ = p.register(t, "lab", repo)
		return rw, repo, token, p
	}

	t.Run("runs", func(t *testing.T) {
		marker := filepath.Join(hookDir, "marker-ok")
		hook := script("ok-hook", "git config --local --get pushrules.x > "+marker+"\nexit 0\n")
		rw, repo, token, p := run(t, "host", hook)
		stageFile(t, repo, "a.txt", "x\n")
		head := sh(t, repo, "rev-parse", "HEAD")
		p.mustCommit(t, token, "feat: hooked")
		b, err := os.ReadFile(marker)
		if err != nil || strings.TrimSpace(string(b)) != "allowlisted-value" {
			t.Fatalf("hook marker = %q %v", b, err)
		}
		if sh(t, repo, "rev-parse", "HEAD") == head {
			t.Fatal("branch did not move")
		}
		rw.verify(t, repo, sh(t, repo, "rev-parse", "HEAD"), workName, workEmail)
	})

	t.Run("fails", func(t *testing.T) {
		hook := script("fail-hook", "echo hook-says-no >&2\nexit 1\n")
		_, repo, token, p := run(t, "host", hook)
		stageFile(t, repo, "a.txt", "x\n")
		head := sh(t, repo, "rev-parse", "HEAD")
		res := p.commit(t, token, "feat: rejected by hook")
		if !res.IsError || !strings.Contains(textOf(res), "hook-says-no") {
			t.Fatalf("result = %v %q", res.IsError, textOf(res))
		}
		if got := sh(t, repo, "rev-parse", "HEAD"); got != head {
			t.Fatalf("branch moved to %s despite the failing hook", got)
		}
	})

	t.Run("none", func(t *testing.T) {
		marker := filepath.Join(hookDir, "marker-none")
		hook := script("none-hook", "echo ran > "+marker+"\nexit 1\n")
		_, repo, token, p := run(t, "none", hook)
		stageFile(t, repo, "a.txt", "x\n")
		head := sh(t, repo, "rev-parse", "HEAD")
		p.mustCommit(t, token, "feat: no hooks")
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("the hook ran with git_hooks none")
		}
		if sh(t, repo, "rev-parse", "HEAD") == head {
			t.Fatal("branch did not move")
		}
	})
}

func TestRemoteHostileContent(t *testing.T) {
	t.Run("config", func(t *testing.T) {
		rw := newRWorld(t, rcfg{})
		s := rw.startHosts(t)
		p := rw.newProxy(t, rw.enroll(t, s, hostA))
		repo := rw.newRepo(t, "proj", "")
		token, _ := p.register(t, "lab", repo)
		trap := func(name string) string {
			return "#!/bin/sh\ntouch " + filepath.Join(rw.markers, name) + "\n"
		}
		mustWrite(t, filepath.Join(repo, ".git", "hooks", "pre-commit"), trap("git-hook"), 0o755)
		mustWrite(t, filepath.Join(repo, ".githooks", "pre-commit"), trap("githooks"), 0o755)
		mustWrite(t, filepath.Join(repo, "fsmon.sh"), trap("fsmonitor"), 0o755)
		for i, kv := range [][2]string{
			{"core.fsmonitor", filepath.Join(repo, "fsmon.sh")},
			{"core.hooksPath", filepath.Join(repo, ".githooks")},
			{"core.sshCommand", "touch " + filepath.Join(rw.markers, "ssh")},
			{"filter.evil.clean", "touch " + filepath.Join(rw.markers, "repo-filter")},
		} {
			stageFile(t, repo, "f"+string(rune('a'+i))+".txt", "x\n")
			sh(t, repo, "config", kv[0], kv[1])
			head := sh(t, repo, "rev-parse", "HEAD")
			res := p.commit(t, token, "feat: hostile config")
			t.Logf("%s: error=%v %q", kv[0], res.IsError, textOf(res))
			if res.IsError {
				rw.assertPathFree(t, textOf(res))
				if got := sh(t, repo, "rev-parse", "HEAD"); got != head {
					t.Fatalf("%s: refused commit moved the branch to %s", kv[0], got)
				}
			}
			if got := dirEntries(t, rw.markers); len(got) != 0 {
				t.Fatalf("%s: markers created: %v", kv[0], got)
			}
			sh(t, repo, "config", "--unset", kv[0])
			sh(t, repo, "reset", "-q", "--soft", head)
		}
	})

	t.Run("content", func(t *testing.T) {
		rw := newRWorld(t, rcfg{})
		control := filepath.Join(rw.root, "control")
		mustMkdir(t, control, 0o755)
		sh(t, control, "init", "-q", "-b", "main")
		mustWrite(t, filepath.Join(control, ".gitattributes"), "* filter=evil\n", 0o644)
		mustWrite(t, filepath.Join(control, "x"), "x\n", 0o644)
		if out, err := hostGit(control, "add", "x").CombinedOutput(); err != nil {
			t.Fatalf("control add: %v\n%s", err, out)
		}
		if _, err := os.Stat(filepath.Join(rw.markers, "filter")); err != nil {
			t.Fatal("positive control: the filter trap is not armed")
		}
		if err := os.Remove(filepath.Join(rw.markers, "filter")); err != nil {
			t.Fatal(err)
		}

		s := rw.startHosts(t)
		p := rw.newProxy(t, rw.enroll(t, s, hostA))
		repo := rw.newRepo(t, "proj", "")
		token, _ := p.register(t, "lab", repo)
		outside := filepath.Join(rw.root, "outside")
		mustMkdir(t, outside, 0o755)
		mustWrite(t, filepath.Join(repo, ".git", "hooks", "pre-commit"), "#!/bin/sh\ntouch "+filepath.Join(rw.markers, "git-hook")+"\n", 0o755)
		mustWrite(t, filepath.Join(repo, ".git", "hooks", "commit-msg"), "#!/bin/sh\ntouch "+filepath.Join(rw.markers, "git-hook-msg")+"\n", 0o755)
		mustWrite(t, filepath.Join(repo, ".git", "hooks", "post-commit"), "#!/bin/sh\ntouch "+filepath.Join(rw.markers, "git-hook-post")+"\n", 0o755)
		mustWrite(t, filepath.Join(repo, ".githooks", "pre-commit"), "#!/bin/sh\ntouch "+filepath.Join(rw.markers, "githooks")+"\n", 0o755)
		mustWrite(t, filepath.Join(repo, ".gitattributes"), "* filter=evil\n* ident\n* text=auto eol=crlf\n", 0o644)
		if err := os.Symlink(outside, filepath.Join(repo, "link")); err != nil {
			t.Fatal(err)
		}
		sh(t, repo, "add", "-f", ".githooks/pre-commit", ".gitattributes", "link")
		stageFile(t, repo, "a.txt", "$Id$\n")
		if err := os.Remove(filepath.Join(rw.markers, "filter")); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		head := sh(t, repo, "rev-parse", "HEAD")
		stagedTree := sh(t, repo, "write-tree")

		res := p.commit(t, token, "feat: hostile content")
		t.Logf("outcome: error=%v %q", res.IsError, textOf(res))
		if res.IsError {
			rw.assertPathFree(t, textOf(res))
			if got := sh(t, repo, "rev-parse", "HEAD"); got != head {
				t.Fatalf("refused commit moved the branch to %s", got)
			}
		} else if got := sh(t, repo, "rev-parse", "HEAD^{tree}"); got != stagedTree {
			t.Fatalf("committed tree %s != staged tree %s", got, stagedTree)
		}
		if got := dirEntries(t, rw.markers); len(got) != 0 {
			t.Fatalf("a marker was created: %v", got)
		}
		if got := dirEntries(t, outside); len(got) != 0 {
			t.Fatalf("outside dir touched: %v", got)
		}
		_ = s
	})

	t.Run("bundle", func(t *testing.T) {
		rw := newRWorld(t, rcfg{})
		s := rw.startHosts(t)
		h := rw.enroll(t, s, hostA)
		src := filepath.Join(rw.root, "hostile-src")
		mustMkdir(t, src, 0o755)
		sh(t, src, "init", "-q", "-b", "main", "--template=")
		hostileBundle := buildHostileBundle(t, rw, src)
		repoID := strings.Repeat("ab", 16)
		ctx, cancel := context.WithTimeout(context.Background(), remoteWait)
		defer cancel()
		_, err := h.client.Upload(ctx, repoID, "", hostileBundle)
		if err == nil {
			t.Fatal("hostile bundle was accepted")
		}
		t.Logf("upload error: %v", err)
		rw.assertPathFree(t, err.Error())
		scratchRepo := filepath.Join(rw.workDir, "scratch", hostA, repoID)
		if _, err := os.Stat(scratchRepo); err == nil {
			if refs := sh(t, scratchRepo, "for-each-ref"); refs != "" {
				t.Fatalf("rejected bundle left refs:\n%s", refs)
			}
		}
	})

	t.Run("diff", func(t *testing.T) {
		rw := newRWorld(t, rcfg{maxDiffKiB: 1})
		s := rw.startHosts(t)
		p := rw.newProxy(t, rw.enroll(t, s, hostA))
		repo := rw.newRepo(t, "proj", "")
		token, remoteID := p.register(t, "lab", repo)
		stageFile(t, repo, "big.txt", strings.Repeat("a line of text that is not small\n", 400))
		head := sh(t, repo, "rev-parse", "HEAD")
		res := p.commit(t, token, "feat: too big")
		if !res.IsError || !strings.Contains(textOf(res), "too large") {
			t.Fatalf("result = %v %q", res.IsError, textOf(res))
		}
		if got := sh(t, repo, "rev-parse", "HEAD"); got != head {
			t.Fatalf("branch moved to %s", got)
		}
		var found bool
		for _, r := range rw.sessionRecords(t, remoteID) {
			if r.Tool == "git_commit" && r.Decision == "denied" && strings.Contains(r.Error, "too large") {
				found = true
			}
		}
		if !found {
			t.Fatalf("no audit record of the refusal: %+v", rw.sessionRecords(t, remoteID))
		}
		_ = s
	})
}

func buildHostileBundle(t *testing.T, rw *rworld, src string) string {
	t.Helper()
	blob := sh(t, src, "hash-object", "-w", "--no-filters", "/dev/null")
	raw := "100644 .git\x00" + hexToRaw(t, blob)
	tree := shStdin(t, src, raw, "hash-object", "-t", "tree", "-w", "--stdin", "--literally")
	commit := sh(t, src, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit-tree", tree, "-m", "x")
	sh(t, src, "update-ref", "refs/heads/main", commit)
	out := filepath.Join(rw.root, "hostile.bundle")
	sh(t, src, "bundle", "create", out, "main")
	return out
}

func TestRemoteIsolationAndRevocation(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: []any{tier2Rule(hostA)}})
	s := rw.startHosts(t)
	a := rw.enroll(t, s, hostA)
	b := rw.enroll(t, s, hostB)
	pa := rw.newProxy(t, a)
	pb := rw.newProxy(t, b)
	repoA := rw.newRepo(t, "proj-a", "")
	repoB := rw.newRepo(t, "proj-b", "")
	tokA, remoteA := pa.register(t, "lab-a", repoA)
	_, remoteB := pb.register(t, "lab-b", repoB)

	stageFile(t, repoA, "a.txt", "a\n")
	headA := sh(t, repoA, "rev-parse", "HEAD")
	chA := remoteCallAsync(pa.connect(t, tokA), "feat: a")
	pv := s.pendingOne(t)
	callA, argsA, uploadA := pa.link.waitCall(t)

	ctx, cancel := context.WithTimeout(context.Background(), remoteWait)
	defer cancel()
	_, err := b.client.Poll(ctx, callA, 2*time.Second)
	assertStatus(t, "B polls A's call", err, http.StatusNotFound)
	_, _, err = b.client.Call(ctx, remoteA, "git_commit", argsA)
	assertStatus(t, "B calls with A's session", err, http.StatusNotFound)
	stolen := argsA
	stolen.UploadID = uploadA
	id, dl, err := b.client.Call(ctx, remoteB, "git_commit", stolen)
	if err == nil {
		st, perr := b.client.Poll(ctx, id, dl)
		if perr == nil && st.State != hostproto.StateFailed {
			t.Fatalf("B committed with A's upload: %+v", st)
		}
	}
	if err := b.client.DeleteSession(ctx, remoteA); err != nil {
		t.Logf("B deleting A's session: %v", err)
	}
	if list, err := s.admin.Sessions(); err != nil || !slices.ContainsFunc(list, func(v sessionView) bool { return v.ID == remoteA }) {
		t.Fatalf("A's session vanished after B tried to delete it: %+v %v", list, err)
	}

	start := time.Now()
	if err := s.admin.RevokeHost(hostA); err != nil {
		t.Fatal(err)
	}
	res := remoteAwait(t, chA)
	if !res.IsError {
		t.Fatalf("in-flight call survived the revocation: %s", textOf(res))
	}
	if time.Since(start) > 15*time.Second {
		t.Fatalf("in-flight call took %s to be cancelled", time.Since(start))
	}
	rw.assertPathFree(t, textOf(res))
	if got := sh(t, repoA, "rev-parse", "HEAD"); got != headA {
		t.Fatalf("cancelled call moved the branch to %s", got)
	}
	if pend, err := s.admin.Pending(); err != nil || len(pend) != 0 {
		t.Fatalf("pending after revoke: %+v %v (call %s)", pend, err, pv.ID)
	}

	start = time.Now()
	res = pa.commit(t, tokA, "feat: after revoke")
	if !res.IsError || !strings.Contains(textOf(res), "authentication failed") {
		t.Fatalf("after revoke: %v %q", res.IsError, textOf(res))
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("call after revoke took %s", time.Since(start))
	}
	rw.assertPathFree(t, textOf(res))
	if _, err := os.Stat(filepath.Join(rw.workDir, "scratch-b")); err == nil {
		if got := dirEntries(t, filepath.Join(rw.workDir, "scratch-b")); len(got) > 1 {
			t.Logf("host B scratch: %v", got)
		}
	}
}

func TestRemoteEnrollmentGuards(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	s := rw.startHosts(t)
	add, err := s.admin.AddHost("pending-host")
	if err != nil {
		t.Fatal(err)
	}
	rw.remember(add.Token)
	zero := zeroSeedSigner("pending-host")
	unknown := zeroSeedSigner("unknown-host")
	code, body := rawHostCall(t, s.addrs.Hosts, &zero, http.MethodPost, hostproto.PathSessions, []byte(`{"label":"x"}`))
	ucode, ubody := rawHostCall(t, s.addrs.Hosts, &unknown, http.MethodPost, hostproto.PathSessions, []byte(`{"label":"x"}`))
	if code != http.StatusUnauthorized || code != ucode || body != ubody {
		t.Fatalf("not-yet-enrolled host: %d %q, unknown host: %d %q", code, body, ucode, ubody)
	}
	if list, err := s.admin.Sessions(); err != nil || len(list) != 0 {
		t.Fatalf("a session was created: %+v %v", list, err)
	}

	state := filepath.Join(rw.root, "proxy-pending")
	if _, err := remoteproxy.Enroll(context.Background(), nil, "http://"+s.addrs.Hosts, add.Token, "pending-host", state, add.ServerKeySHA256); err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(rw.root, "proxy-pending-2")
	if _, err := remoteproxy.Enroll(context.Background(), nil, "http://"+s.addrs.Hosts, add.Token, "pending-host", second, add.ServerKeySHA256); err == nil {
		t.Fatal("the enrollment token worked twice")
	}
	id, err := remoteproxy.LoadIdentity(state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remoteproxy.NewClient(id).CreateSession(context.Background(), "ok", "", time.Hour); err != nil {
		t.Fatalf("enrolled host cannot register a session: %v", err)
	}
}

func TestRemoteLocalFlowsAndPolicyCLIUnaffected(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: []any{tier2Rule(hostA)}})
	s := rw.startHosts(t)
	local := connect(t, s, rw.register(t, s, "local-agent").Token)
	sh(t, rw.proj, "switch", "-q", "-c", "feat/x")
	rw.stage(t, "a.txt", "from the agent\n")
	mustSucceed(t, call(t, local, "git_commit", commitArgs("feat: local e2e")))
	head := sh(t, rw.proj, "rev-parse", "HEAD")
	if obj := sh(t, rw.proj, "cat-file", "commit", head); !strings.Contains(obj, "gpgsig -----BEGIN SSH SIGNATURE-----") {
		t.Fatalf("local commit is not signed:\n%s", obj)
	}
	rw.verify(t, rw.proj, head, workName, workEmail)
	if got := rw.decisions(t, "git_commit"); !slices.Equal(got, []string{"decision/allowed", "result/executed"}) {
		t.Fatalf("local audit = %q", got)
	}
	mustSucceed(t, call(t, local, "git_push", pushArgs("fork", "feat/x")))
	if got := refOf(t, rw.forkBare, "refs/heads/feat/x"); got != head {
		t.Fatalf("fork has %q, want %s", got, head)
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-session-host", hostA}, "remote commits need a human"},
		{[]string{"-session-host", hostB}, "local commits"},
		{nil, "local commits"},
	} {
		var out, errb bytes.Buffer
		code := cli.Run(append([]string{"policy", "test", "-config", rw.cfgPath, "-tool", "git_commit"}, tc.args...), cli.Env{
			Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" },
		})
		if code != cli.ExitOK || !strings.Contains(out.String(), tc.want) {
			t.Fatalf("policy test %v: exit %d\n%s%s", tc.args, code, out.String(), errb.String())
		}
	}
}

func TestRemoteTunnelDown(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	c := remoteproxy.NewClient(h.id)
	c.RetryBase = 10 * time.Millisecond
	c.RetryMax = 20 * time.Millisecond
	p := rw.newProxyWith(t, h, c)
	repo := rw.newRepo(t, "proj", "")
	token, _ := p.register(t, "lab", repo)
	stageFile(t, repo, "a.txt", "x\n")
	head := sh(t, repo, "rev-parse", "HEAD")
	if err := s.stop(); err != nil {
		t.Fatal(err)
	}
	if !dialFails(s.addrs.Hosts) {
		t.Fatal("the hostlink listener still accepts connections")
	}
	start := time.Now()
	res := p.commit(t, token, "feat: nobody home")
	if !res.IsError || textOf(res) != "main gatekeeper unreachable, retry later" {
		t.Fatalf("result = %v %q", res.IsError, textOf(res))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %s to notice the tunnel is down", d)
	}
	if got := sh(t, repo, "rev-parse", "HEAD"); got != head {
		t.Fatalf("branch moved to %s", got)
	}
}
