package e2e

import (
	"errors"
	"net/http"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func TestExampleRulesAreWhatTheE2ERuns(t *testing.T) {
	w := newWorld(t)
	ex, err := policy.Load(examplePath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := policy.Load(w.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ex.Rules, got.Rules) || !reflect.DeepEqual(ex.Default, got.Default) ||
		!reflect.DeepEqual(ex.MCPDefault, got.MCPDefault) || !reflect.DeepEqual(ex.FourEyes, got.FourEyes) ||
		!reflect.DeepEqual(ex.ProtectedFallback, got.ProtectedFallback) || !reflect.DeepEqual(ex.RepoConfigAllow, got.RepoConfigAllow) {
		t.Fatal("the e2e config's policy differs from examples/gatekeeper.yaml")
	}
	if got.AuditPath != w.auditPath || got.SessionsPath != w.sessionsPath || got.Listen.AdminSocket != w.socket {
		t.Fatalf("paths not overridden: %+v", got)
	}
	var tools []string
	for _, tool := range []string{"git_commit", "git_fetch", "git_push", "pr_comment", "pr_create", "pr_merge"} {
		for _, r := range got.Rules {
			for pat := range r.Match.Tools {
				if p, err := policy.CompilePattern(pat); err == nil && p.Match(tool) && !slices.Contains(tools, tool) {
					tools = append(tools, tool)
				}
			}
		}
	}
	if want := []string{"git_commit", "git_fetch", "git_push", "pr_comment", "pr_create", "pr_merge"}; !slices.Equal(tools, want) {
		t.Fatalf("example rules cover %q, want %q", tools, want)
	}
}

func TestHappyPathCommitAndTier1Push(t *testing.T) {
	w := newWorld(t)
	s := w.start(t)
	reg := w.register(t, s, "agent-1")
	cs := connect(t, s, reg.Token)

	sh(t, w.proj, "switch", "-q", "-c", "feat/x")
	w.stage(t, "a.txt", "from the agent\n")
	mustSucceed(t, call(t, cs, "git_commit", commitArgs("feat: e2e commit")))
	head := sh(t, w.proj, "rev-parse", "HEAD")
	if subj := sh(t, w.proj, "log", "-1", "--format=%s"); subj != "feat: e2e commit" {
		t.Fatalf("HEAD subject = %q", subj)
	}
	// Sign is wired on: the host's ssh signing key signed it.
	if obj := sh(t, w.proj, "cat-file", "commit", head); !strings.Contains(obj, "gpgsig -----BEGIN SSH SIGNATURE-----") {
		t.Fatalf("commit is not signed:\n%s", obj)
	}
	// The repo-local identity (Agent) is ignored: the host identity signs as itself.
	if who := sh(t, w.proj, "log", "-1", "--format=%an <%ae>|%cn <%ce>"); who != "Host User <host@example.com>|Host User <host@example.com>" {
		t.Fatalf("author|committer = %q", who)
	}

	mustSucceed(t, call(t, cs, "git_push", pushArgs("fork", "feat/x")))
	if got := refOf(t, w.forkBare, "refs/heads/feat/x"); got != head {
		t.Fatalf("fork has %q, want %s", got, head)
	}
	if got := refOf(t, w.upBare, "refs/heads/feat/x"); got != "" {
		t.Fatalf("upstream received %s", got)
	}

	if got := w.decisions(t, "git_commit"); !slices.Equal(got, []string{"decision/allowed", "result/executed"}) {
		t.Fatalf("git_commit audit = %q", got)
	}
	if got := w.decisions(t, "git_push"); !slices.Equal(got, []string{"decision/allowed", "result/executed"}) {
		t.Fatalf("git_push audit = %q", got)
	}
	r := w.lastRecord(t, "git_push")
	if r.Tier != "1" || r.SessionID != reg.ID || r.SessionLabel != "agent-1" || r.Facts["commit"] != head || r.Facts["branch"] != "feat/x" || r.Facts["repo"] != w.proj {
		t.Fatalf("push result record = %+v", r)
	}
	info := w.notif.wait(t, "info", 1)
	if len(info) != 1 || info[0].Tier != 1 || info[0].URL != "" || !strings.Contains(info[0].Summary, "git_push") || !strings.HasSuffix(info[0].Summary, "-> executed") {
		t.Fatalf("info notifications = %+v", info)
	}
	if n := w.notif.byKind("approval"); len(n) != 0 {
		t.Fatalf("approval notifications for tier 0/1: %+v", n)
	}
}

func TestTier2PushApprovedOnThePage(t *testing.T) {
	w := newWorld(t)
	s := w.start(t)
	reg := w.register(t, s, "agent-1")
	cs := connect(t, s, reg.Token)
	head := sh(t, w.proj, "rev-parse", "HEAD")

	ch := callAsync(cs, "git_push", pushArgs("fork", "main"))
	n := w.notif.wait(t, "approval", 1)[0]
	if n.Tier != 2 || !strings.Contains(n.Summary, "git_push") {
		t.Fatalf("approval notification = %+v", n)
	}
	pv := s.pendingOne(t)
	if pv.ID != n.ID || pv.SessionID != reg.ID || pv.Facts["commit"] != head || pv.Facts["policy.fact.protected"] != "true" || pv.Facts["branch"] != "main" ||
		pv.Facts["policy.rule"] != "protected branches need a human" {
		t.Fatalf("pending = %+v", pv)
	}
	if got := refOf(t, w.forkBare, "refs/heads/main"); got != "" {
		t.Fatal("pushed before approval")
	}
	code, page := httpDo(t, http.MethodGet, s.pageURL(t, n.URL), "", "")
	for _, want := range []string{"git_push", head, "github.com/cwrau/proj", "main", reg.ID} {
		if code != http.StatusOK || !strings.Contains(page, want) {
			t.Fatalf("page (%d) lacks %q:\n%s", code, want, page)
		}
	}
	s.decidePage(t, n.URL, "approve")
	mustSucceed(t, await(t, ch).res)
	if got := refOf(t, w.forkBare, "refs/heads/main"); got != head {
		t.Fatalf("fork main = %q, want %s", got, head)
	}
	want := []string{"decision/pending-approval", "decision/approved", "result/executed"}
	if got := w.decisions(t, "git_push"); !slices.Equal(got, want) {
		t.Fatalf("audit = %q, want %q", got, want)
	}
	for _, r := range w.records(t) {
		if r.Decision == "approved" && (r.Channel != "approval-page" || r.ApprovalID != n.ID) {
			t.Fatalf("approved record = %+v", r)
		}
	}
	// Used URL and a never-issued one are the same 404.
	usedCode, usedBody := httpDo(t, http.MethodGet, s.pageURL(t, n.URL), "", "")
	unknownCode, unknownBody := httpDo(t, http.MethodGet, "http://"+s.addrs.Approval+"/a/00000000-0000-4000-8000-000000000000", "", "")
	if usedCode != http.StatusNotFound || usedCode != unknownCode || usedBody != unknownBody {
		t.Fatalf("used URL: %d %q, unknown: %d %q", usedCode, usedBody, unknownCode, unknownBody)
	}
}

func TestTier2ApproveViaAdminAndDenyViaPage(t *testing.T) {
	w := newWorld(t)
	s := w.start(t)
	cs := connect(t, s, w.register(t, s, "agent-1").Token)
	first := sh(t, w.proj, "rev-parse", "HEAD")

	ch := callAsync(cs, "git_push", pushArgs("fork", "main"))
	pv := s.pendingOne(t)
	if err := s.admin.Decide(pv.ID, true); err != nil {
		t.Fatal(err)
	}
	mustSucceed(t, await(t, ch).res)
	if got := refOf(t, w.forkBare, "refs/heads/main"); got != first {
		t.Fatalf("fork main = %q", got)
	}
	approved := w.records(t)
	if r := approved[len(approved)-2]; r.Decision != "approved" || r.Channel != "admin-cli" || r.ApprovalID != pv.ID {
		t.Fatalf("approved record = %+v", r)
	}

	second := w.commit(t, "b")
	ch = callAsync(cs, "git_push", pushArgs("fork", "main"))
	n := w.notif.wait(t, "approval", 2)[1]
	s.decidePage(t, n.URL, "deny")
	w.mustFail(t, await(t, ch).res, "approval denied")
	if got := refOf(t, w.forkBare, "refs/heads/main"); got != first {
		t.Fatalf("denied push landed: fork main = %q (denied commit %s)", got, second)
	}
	want := []string{
		"decision/pending-approval", "decision/approved", "result/executed",
		"decision/pending-approval", "decision/approval-denied",
	}
	if got := w.decisions(t, "git_push"); !slices.Equal(got, want) {
		t.Fatalf("audit = %q, want %q", got, want)
	}
}

func TestTier2Timeout(t *testing.T) {
	w := newWorld(t)
	w.writeConfig(t, withTimeout("1s"))
	s := w.start(t)
	cs := connect(t, s, w.register(t, s, "agent-1").Token)
	ch := callAsync(cs, "git_push", pushArgs("fork", "main"))
	n := w.notif.wait(t, "approval", 1)[0]
	w.mustFail(t, await(t, ch).res, "approval timed out")
	if got := refOf(t, w.forkBare, "refs/heads/main"); got != "" {
		t.Fatalf("timed-out push landed: %s", got)
	}
	if got := w.decisions(t, "git_push"); !slices.Equal(got, []string{"decision/pending-approval", "decision/approval-timeout"}) {
		t.Fatalf("audit = %q", got)
	}
	if code, _ := httpDo(t, http.MethodGet, s.pageURL(t, n.URL), "", ""); code != http.StatusNotFound {
		t.Fatalf("expired URL = %d", code)
	}
	if l, err := s.admin.Pending(); err != nil || len(l) != 0 {
		t.Fatalf("pending after timeout = %+v, %v", l, err)
	}
}

func TestPRMergeFourEyesApprovalAndMovedHead(t *testing.T) {
	w := newWorld(t)
	s := w.start(t)
	cs := connect(t, s, w.register(t, s, "agent-1").Token)

	// No reviewer: rejected before any approval is requested.
	w.mustFail(t, call(t, cs, "pr_merge", mergeArgs(7)), "four-eyes check failed")
	if r := w.lastRecord(t, "pr_merge"); r.Decision != "denied" || !strings.Contains(r.Error, "four-eyes") {
		t.Fatalf("audit = %+v", r)
	}
	// The author approving their own PR does not count either.
	w.gh.set(func(r *forge.Review) { r.Approvers = []string{"alice", "me"} })
	w.mustFail(t, call(t, cs, "pr_merge", mergeArgs(7)), "four-eyes check failed")
	if n := w.notif.byKind("approval"); len(n) != 0 || len(w.gh.mergedList()) != 0 {
		t.Fatalf("approval requested or merged without four eyes: %+v %q", n, w.gh.mergedList())
	}

	// A different reviewer: tier 2, merged with the pinned head after approval.
	w.gh.set(func(r *forge.Review) { r.Approvers = []string{"bob"} })
	ch := callAsync(cs, "pr_merge", mergeArgs(7))
	n := w.notif.wait(t, "approval", 1)[0]
	code, page := httpDo(t, http.MethodGet, s.pageURL(t, n.URL), "", "")
	for _, want := range []string{headA, "alice", "bob", "squash"} {
		if code != http.StatusOK || !strings.Contains(page, want) {
			t.Fatalf("page lacks %q: %s", want, page)
		}
	}
	s.decidePage(t, n.URL, "approve")
	mustSucceed(t, await(t, ch).res)
	if got := w.gh.mergedList(); !slices.Equal(got, []string{headA + " squash"}) {
		t.Fatalf("merged = %q", got)
	}

	// The head moves after the request was approved: the re-check refuses.
	ch = callAsync(cs, "pr_merge", mergeArgs(7))
	pv := s.pendingOne(t)
	w.gh.set(func(r *forge.Review) { r.HeadSHA = headB })
	if err := s.admin.Decide(pv.ID, true); err != nil {
		t.Fatal(err)
	}
	w.mustFail(t, await(t, ch).res, "state changed since approval was granted")
	if got := w.gh.mergedList(); len(got) != 1 {
		t.Fatalf("merged after the head moved: %q", got)
	}
	if r := w.lastRecord(t, "pr_merge"); r.Decision != "state-changed" {
		t.Fatalf("audit = %+v", r)
	}
}

func TestHostileRepoContent(t *testing.T) {
	w := newWorld(t)
	s := w.start(t)
	cs := connect(t, s, w.register(t, s, "agent-1").Token)
	head := sh(t, w.proj, "rev-parse", "HEAD")

	t.Run("core.sshCommand is refused", func(t *testing.T) {
		sh(t, w.proj, "config", "core.sshCommand", "touch "+w.markers+"/ssh")
		defer sh(t, w.proj, "config", "--unset", "core.sshCommand")
		w.stage(t, "x", "x\n")
		w.mustFail(t, call(t, cs, "git_commit", commitArgs("feat: x")), `disallowed keys: "core.sshcommand"`)
		if got := sh(t, w.proj, "rev-parse", "HEAD"); got != head {
			t.Fatal("committed despite a hostile config")
		}
	})

	t.Run("swapped remote URL is denied", func(t *testing.T) {
		sh(t, w.proj, "remote", "set-url", "fork", "https://evil.example/cwrau/proj.git")
		defer sh(t, w.proj, "remote", "set-url", "fork", forkURL)
		w.mustFail(t, call(t, cs, "git_push", pushArgs("fork", "main")), "no policy rule matches git_push; default")
		if r := w.lastRecord(t, "git_push"); r.Decision != "denied" || r.Facts["policy.rule"] != "default" {
			t.Fatalf("audit = %+v", r)
		}
	})

	t.Run("hooks and info/attributes never run", func(t *testing.T) {
		sh(t, w.proj, "switch", "-q", "-c", "feat/y")
		for _, hook := range []string{"pre-commit", "prepare-commit-msg", "commit-msg", "post-commit", "pre-push", "reference-transaction", "post-index-change"} {
			mustWrite(t, w.proj+"/.git/hooks/"+hook, "#!/bin/sh\ntouch "+w.markers+"/"+hook+"\n", 0o755)
		}
		mustWrite(t, w.proj+"/.git/info/attributes", "* filter=e2e\n", 0o644)
		w.stage(t, "y", "y\n")
		// Positive control: plain host git committing a copy of the repo runs both traps.
		ctl := w.root + "/control"
		if out, err := exec.Command("cp", "-a", w.proj, ctl).CombinedOutput(); err != nil {
			t.Fatalf("cp: %v\n%s", err, out)
		}
		touch(t, ctl+"/y")
		if out, err := hostGit(ctl, "commit", "-q", "-m", "feat: control").CombinedOutput(); err != nil {
			t.Fatalf("control commit: %v\n%s", err, out)
		}
		for _, m := range []string{"pre-commit", "commit-msg", "post-commit", "filter"} {
			if !exists(t, w.markers+"/"+m) {
				t.Fatalf("positive control: marker %s missing (have %q), the trap is not armed", m, listDir(t, w.markers))
			}
		}
		clearDir(t, w.markers)
		touch(t, w.proj+"/y")

		mustSucceed(t, call(t, cs, "git_commit", commitArgs("feat: y")))
		mustSucceed(t, call(t, cs, "git_push", pushArgs("fork", "feat/y")))
		if got := refOf(t, w.forkBare, "refs/heads/feat/y"); got != sh(t, w.proj, "rev-parse", "HEAD") {
			t.Fatalf("push did not land: %q", got)
		}
		if names := listDir(t, w.markers); len(names) != 0 {
			t.Fatalf("hooks or filters ran on the host: %q", names)
		}
	})

	t.Run("path traversal is rejected", func(t *testing.T) {
		for _, p := range []string{"/workspace/../../etc", "/workspace/..", "/elsewhere", "relative"} {
			res := call(t, cs, "git_commit", map[string]any{"repo_path": p, "message": "feat: z"})
			w.mustFail(t, res, "")
			if !strings.Contains(textOf(res), "outside the mapped roots") && !strings.Contains(textOf(res), "absolute") {
				t.Fatalf("%s: %q", p, textOf(res))
			}
		}
	})
}

func TestTwoSessionsAreIsolated(t *testing.T) {
	w := newWorld(t)
	s := w.start(t)
	projB := w.root + "/work/projB"
	mustMkdir(t, projB, 0o755)
	sh(t, projB, "init", "-q", "-b", "main")
	sh(t, projB, "config", "user.name", "B")
	sh(t, projB, "config", "user.email", "b@example.com")
	mustWrite(t, projB+"/b.txt", "b\n", 0o644)
	sh(t, projB, "add", "b.txt")

	a := connect(t, s, w.register(t, s, "agent-a").Token)
	b := connect(t, s, w.register(t, s, "agent-b", sessionPair("/workspace", projB)).Token)
	headA := sh(t, w.proj, "rev-parse", "HEAD")
	mustSucceed(t, call(t, b, "git_commit", commitArgs("feat: from b")))
	if got := sh(t, projB, "log", "-1", "--format=%s"); got != "feat: from b" {
		t.Fatalf("B's commit landed elsewhere: %q", got)
	}
	if got := sh(t, w.proj, "rev-parse", "HEAD"); got != headA {
		t.Fatal("B's commit touched A's repo")
	}
	// A's mapping does not reach B's repo, whatever the path.
	w.mustFail(t, call(t, a, "git_commit", map[string]any{"repo_path": "/workspace/../projB", "message": "feat: x"}), "outside the mapped roots")
	if r := w.lastRecord(t, "git_commit"); r.SessionLabel != "agent-a" || r.Decision != "denied" {
		t.Fatalf("audit = %+v", r)
	}
}

var touches int

// touch moves path's mtime into the future (a later one on every call), so
// git must re-read the file and run its clean filter.
func touch(t *testing.T, path string) {
	t.Helper()
	touches++
	ts := time.Now().Add(time.Duration(touches) * time.Hour)
	if err := os.Chtimes(path, ts, ts); err != nil {
		t.Fatal(err)
	}
}

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	return true
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func clearDir(t *testing.T, dir string) {
	t.Helper()
	for _, n := range listDir(t, dir) {
		if err := os.Remove(dir + "/" + n); err != nil {
			t.Fatal(err)
		}
	}
}

func sessionPair(container, host string) session.PathPair {
	return session.PathPair{Container: container, Host: host}
}
