package tools

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const remoteURL = "https://example.test/up/proj.git"

func remoteHostSession() session.Session {
	return session.Session{ID: "h1", Label: "example-host/lab", Host: "example-host"}
}

func createArgs() hostproto.PRCreateArgs {
	return hostproto.PRCreateArgs{RepoURL: remoteURL, RepoPath: "/home/dev/proj", Remote: "origin",
		Title: "t", Body: "b", Base: "main", Head: "me:feat/x"}
}

func TestRemotePRCreateAndComment(t *testing.T) {
	f := newFixture(t)
	rs := remoteHostSession()
	out, err := f.deps.RemotePRCreate(bg(), rs, createArgs())
	if err != nil || out.Stdout != "https://x/pr/1" {
		t.Fatalf("%v %+v", err, out)
	}
	_, created, _, _ := f.forge.state()
	if len(created) != 1 || created[0] != "example.test/up/proj main me:feat/x t" {
		t.Fatalf("created = %v", created)
	}
	r := f.lastRecord(t, "pr_create")
	if r.Decision != "executed" || r.Tier != "1" || r.SessionID != rs.ID || r.Facts["repo"] != "/home/dev/proj" ||
		r.Facts["session_host"] != "example-host" || r.Facts["url"] != "example.test/up/proj" || r.Facts["title"] != "t" {
		t.Fatalf("audit = %+v", r)
	}
	if _, err := f.deps.RemotePRComment(bg(), rs, hostproto.PRCommentArgs{RepoURL: remoteURL, RepoPath: "/home/dev/proj", Remote: "origin", Number: 3, Body: "hi"}); err != nil {
		t.Fatal(err)
	}
	if _, _, commented, _ := f.forge.state(); len(commented) != 1 || commented[0] != "hi" {
		t.Fatalf("commented = %v", commented)
	}
	if r := f.lastRecord(t, "pr_comment"); r.Decision != "executed" || r.Facts["number"] != "3" || r.Facts["session_host"] != "example-host" {
		t.Fatalf("audit = %+v", r)
	}
	if f.runner.n.Load() != 0 {
		t.Fatal("git ran for a remote PR call")
	}
}

func TestRemotePRMergeApprovedFlowPinsHead(t *testing.T) {
	f := newFixture(t)
	f.forge.review.Approvers = []string{"zed", "bob"}
	done := make(chan error, 1)
	go func() {
		_, err := f.deps.RemotePRMerge(bg(), remoteHostSession(), hostproto.PRMergeArgs{RepoURL: remoteURL, RepoPath: "/home/dev/proj", Remote: "origin", Number: 7, Method: "squash"})
		done <- err
	}()
	id := f.approvalID(t)
	v := f.mgr.PendingViews()
	if len(v) != 1 || v[0].Desc.Facts["head_sha"] != headA || v[0].Desc.Facts["approvers"] != "bob,zed" ||
		v[0].Desc.Facts["four_eyes"] != "true" || v[0].Desc.Facts["session_host"] != "example-host" ||
		v[0].Desc.Facts["repo"] != "/home/dev/proj" || v[0].Desc.Facts["url"] != "example.test/up/proj" {
		t.Fatalf("pending = %+v", v)
	}
	if err := f.mgr.DecideID(id, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	merged, _, _, calls := f.forge.state()
	if len(merged) != 1 || merged[0] != headA+" squash" || calls != 2 {
		t.Fatalf("merged = %v, approvals calls = %d", merged, calls)
	}
}

func TestRemotePRMergeRequiresFourEyes(t *testing.T) {
	f := newFixture(t)
	f.forge.review.Approvers = nil
	_, err := f.deps.RemotePRMerge(bg(), remoteHostSession(), hostproto.PRMergeArgs{RepoURL: remoteURL, Number: 7, Method: "squash"})
	if !errors.Is(err, gate.ErrRejected) || !strings.Contains(err.Error(), "four-eyes") {
		t.Fatalf("err = %v", err)
	}
	if merged, _, _, _ := f.forge.state(); len(merged) != 0 {
		t.Fatal("merged without approval")
	}
}

func TestRemotePRToolsNeedAHostSession(t *testing.T) {
	f := newFixture(t)
	if _, err := f.deps.RemotePRCreate(bg(), f.sess, createArgs()); err == nil {
		t.Fatal("a local session was accepted")
	}
	if _, created, _, _ := f.forge.state(); len(created) != 0 {
		t.Fatal("forge reached")
	}
}

func TestRemotePRToolsRefuseBadURLs(t *testing.T) {
	bad := map[string]string{
		"empty":         "",
		"option":        "-oProxyCommand=x",
		"local path":    "/srv/git/proj.git",
		"relative":      "../proj",
		"file scheme":   "file:///srv/proj.git",
		"http scheme":   "http://example.test/up/proj",
		"ext transport": "ext::sh -c id",
		"control":       "https://example.test/up/pr\x1boj",
		"newline":       "https://example.test/up/proj\nx",
		"non utf8":      "https://example.test/up/\xff",
		"percent":       "https://example.test/up/%2e%2e",
		"query":         "https://example.test/up/proj?x=1",
		"long":          "https://example.test/" + strings.Repeat("a", 5000) + "/proj",
		"no repo":       "https://example.test/proj",
	}
	for name, u := range bad {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rs := remoteHostSession()
			a := createArgs()
			a.RepoURL = u
			c := hostproto.PRCommentArgs{RepoURL: u, Number: 1, Body: "x"}
			m := hostproto.PRMergeArgs{RepoURL: u, Number: 1, Method: "merge"}
			for tool, run := range map[string]func() error{
				"pr_create":  func() error { _, err := f.deps.RemotePRCreate(bg(), rs, a); return err },
				"pr_comment": func() error { _, err := f.deps.RemotePRComment(bg(), rs, c); return err },
				"pr_merge":   func() error { _, err := f.deps.RemotePRMerge(bg(), rs, m); return err },
			} {
				if err := run(); err == nil {
					t.Fatalf("%s accepted %q", tool, u)
				}
				if r := f.lastRecord(t, tool); r.Decision != "denied" {
					t.Fatalf("%s not audited as denied: %+v", tool, r)
				}
			}
			if merged, created, commented, calls := f.forge.state(); len(merged)+len(created)+len(commented)+calls != 0 {
				t.Fatal("forge reached")
			}
			if f.runner.n.Load() != 0 {
				t.Fatal("git ran")
			}
		})
	}
}

func TestRemotePRToolsApplyTheLocalInputChecks(t *testing.T) {
	long := strings.Repeat("a", 20<<10)
	create := map[string]func(*hostproto.PRCreateArgs){
		"empty title":    func(a *hostproto.PRCreateArgs) { a.Title = " " },
		"control title":  func(a *hostproto.PRCreateArgs) { a.Title = "a\x1bb" },
		"long title":     func(a *hostproto.PRCreateArgs) { a.Title = strings.Repeat("a", 300) },
		"long body":      func(a *hostproto.PRCreateArgs) { a.Body = long },
		"nul body":       func(a *hostproto.PRCreateArgs) { a.Body = "a\x00b" },
		"bad base":       func(a *hostproto.PRCreateArgs) { a.Base = "-x" },
		"dotdot base":    func(a *hostproto.PRCreateArgs) { a.Base = "a..b" },
		"bad head":       func(a *hostproto.PRCreateArgs) { a.Head = "a b" },
		"control path":   func(a *hostproto.PRCreateArgs) { a.RepoPath = "/home/\x1b[31mdev" },
		"long path":      func(a *hostproto.PRCreateArgs) { a.RepoPath = "/" + strings.Repeat("a", 5000) },
		"bad remote":     func(a *hostproto.PRCreateArgs) { a.Remote = "-x" },
		"long remote":    func(a *hostproto.PRCreateArgs) { a.Remote = strings.Repeat("a", 300) },
		"newline remote": func(a *hostproto.PRCreateArgs) { a.Remote = "o\nrigin" },
	}
	for name, mutate := range create {
		t.Run("create "+name, func(t *testing.T) {
			f := newFixture(t)
			a := createArgs()
			mutate(&a)
			if _, err := f.deps.RemotePRCreate(bg(), remoteHostSession(), a); !errors.Is(err, errInput) {
				t.Fatalf("err = %v", err)
			}
			if _, created, _, _ := f.forge.state(); len(created) != 0 {
				t.Fatal("forge reached")
			}
		})
	}
	f := newFixture(t)
	rs := remoteHostSession()
	for name, a := range map[string]hostproto.PRCommentArgs{
		"zero number": {RepoURL: remoteURL, Number: 0, Body: "x"},
		"neg number":  {RepoURL: remoteURL, Number: -1, Body: "x"},
		"blank body":  {RepoURL: remoteURL, Number: 1, Body: " \n"},
		"long body":   {RepoURL: remoteURL, Number: 1, Body: long},
	} {
		if _, err := f.deps.RemotePRComment(bg(), rs, a); !errors.Is(err, errInput) {
			t.Fatalf("comment %s: %v", name, err)
		}
	}
	for name, a := range map[string]hostproto.PRMergeArgs{
		"zero number": {RepoURL: remoteURL, Number: 0, Method: "merge"},
		"bad method":  {RepoURL: remoteURL, Number: 1, Method: "ff"},
		"no method":   {RepoURL: remoteURL, Number: 1},
	} {
		if _, err := f.deps.RemotePRMerge(bg(), rs, a); !errors.Is(err, errInput) {
			t.Fatalf("merge %s: %v", name, err)
		}
	}
	if merged, created, commented, calls := f.forge.state(); len(merged)+len(created)+len(commented)+calls != 0 {
		t.Fatal("forge reached")
	}
}

func TestRemotePRSessionHostReachesThePolicyAndDeniedCallsNeverAskTheForge(t *testing.T) {
	f := newFixture(t)
	f.prependRules(t, "  - name: that host\n    tier: deny\n    match:\n      tools:\n        'pr_.*':\n          facts:\n            session_host: example-host\n")
	rs := remoteHostSession()
	if _, err := f.deps.RemotePRCreate(bg(), rs, createArgs()); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("create: %v", err)
	}
	if _, err := f.deps.RemotePRComment(bg(), rs, hostproto.PRCommentArgs{RepoURL: remoteURL, Number: 1, Body: "x"}); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("comment: %v", err)
	}
	if _, err := f.deps.RemotePRMerge(bg(), rs, hostproto.PRMergeArgs{RepoURL: remoteURL, Number: 1, Method: "merge"}); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("merge: %v", err)
	}
	if merged, created, commented, calls := f.forge.state(); len(merged)+len(created)+len(commented)+calls != 0 {
		t.Fatal("forge reached")
	}
	other := rs
	other.Host = "another"
	if _, err := f.deps.RemotePRCreate(bg(), other, createArgs()); err != nil {
		t.Fatalf("another host: %v", err)
	}
}

func TestLocalPRFactsStayFreeOfSessionHost(t *testing.T) {
	f := newFixture(t)
	if _, err := f.deps.PRCreate(bg(), f.sess, PRCreateInput{RepoPath: "/workspace", Remote: "origin", Title: "t", Body: "b", Base: "main", Head: "me:feat/x"}); err != nil {
		t.Fatal(err)
	}
	r := f.lastRecord(t, "pr_create")
	if _, ok := r.Facts["session_host"]; ok || r.Facts["repo"] != f.hostDir {
		t.Fatalf("facts = %+v", r.Facts)
	}
}

func TestRemotePRCallsCountAgainstTheSessionToolLimit(t *testing.T) {
	f := newFixture(t)
	rs := remoteHostSession()
	for range 3 {
		_, _ = f.deps.RemotePRComment(bg(), rs, hostproto.PRCommentArgs{RepoURL: remoteURL, Number: 0, Body: "x"})
	}
	recs := f.toolRecords(t, "pr_comment")
	if len(recs) != 3 {
		t.Fatalf("rejected calls are not audited: %d", len(recs))
	}
}

func recordsText(t *testing.T, f *fixture) string {
	t.Helper()
	var b strings.Builder
	for _, r := range f.records(t) {
		b.WriteString(r.Tool + " " + r.Decision + " " + r.Error + " ")
		for k, v := range r.Facts {
			b.WriteString(k + "=" + v + " ")
		}
	}
	return b.String()
}

func TestRemotePRCallsRefuseCredentialsAndNeverAuditThem(t *testing.T) {
	f := newFixture(t)
	rs := remoteHostSession()
	for _, u := range []string{
		"https://user:s3cret@example.test/up/proj.git", "https://s3cret@example.test/up/proj.git",
		"ssh://git:s3cret@example.test/up/proj.git",
	} {
		ca := createArgs()
		ca.RepoURL = u
		_, e1 := f.deps.RemotePRCreate(bg(), rs, ca)
		_, e2 := f.deps.RemotePRComment(bg(), rs, hostproto.PRCommentArgs{RepoURL: u, RepoPath: "/home/dev/proj", Remote: "origin", Number: 3, Body: "hi"})
		_, e3 := f.deps.RemotePRMerge(bg(), rs, hostproto.PRMergeArgs{RepoURL: u, RepoPath: "/home/dev/proj", Remote: "origin", Number: 7, Method: "squash"})
		for i, err := range []error{e1, e2, e3} {
			if err == nil || !strings.Contains(err.Error(), "credentials") {
				t.Fatalf("%q call %d: err = %v", u, i, err)
			}
		}
	}
	if text := recordsText(t, f); strings.Contains(text, "s3cret") {
		t.Fatalf("a secret reached the audit log: %s", text)
	}
	created, _, _, _ := f.forge.state()
	if len(created) != 0 {
		t.Fatalf("a PR was created: %v", created)
	}
}

func TestRemotePRAuditRecordsTheURLWithoutItsUserName(t *testing.T) {
	f := newFixture(t)
	if _, err := f.deps.RemotePRComment(bg(), remoteHostSession(), hostproto.PRCommentArgs{RepoURL: "ssh://git@example.test/up/proj.git", Number: 0, Body: "x"}); err == nil {
		t.Fatal("a call with number 0 was accepted")
	}
	r := f.lastRecord(t, "pr_comment")
	if got := r.Facts["repo_url"]; got != "ssh://example.test/up/proj.git" {
		t.Fatalf("repo_url fact = %q", got)
	}
}

func hostileRepoURLs() []string {
	bs := strings.NewReplacer("~", `\`)
	return []string{
		"HTTPS://glpat-s3cret@gitlab.com/o/r", bs.Replace("https:/~u:s3cret@host/o/r"), "https://u:s3%40cret@host/o/r",
		bs.Replace("https://u:s3~cret@host/o/r"), "https://u:s3cret@host/o/r with space", "https://u:s3cret@host/o/r\ttab",
		"s3cret:x@example.test:up/pro@j.git", "x:s3cret@host:o/@r", "Https://s3cret@host/o/r", "ssh://u:s3cret@host/o/r?a=b",
		"s3cret@host:o/r#frag", "git@host:o/r s3cret@x",
	}
}

func TestRemotePRCallsRefuseHostileURLsBeforeAnythingIsAudited(t *testing.T) {
	f := newFixture(t)
	rs := remoteHostSession()
	for _, u := range hostileRepoURLs() {
		ca := createArgs()
		ca.RepoURL = u
		_, e1 := f.deps.RemotePRCreate(bg(), rs, ca)
		_, e2 := f.deps.RemotePRComment(bg(), rs, hostproto.PRCommentArgs{RepoURL: u, RepoPath: "/home/dev/proj", Remote: "origin", Number: 3, Body: "hi"})
		_, e3 := f.deps.RemotePRMerge(bg(), rs, hostproto.PRMergeArgs{RepoURL: u, RepoPath: "/home/dev/proj", Remote: "origin", Number: 7, Method: "squash"})
		for i, err := range []error{e1, e2, e3} {
			if err == nil || strings.Contains(err.Error(), "s3cret") {
				t.Fatalf("%q call %d: err = %v", u, i, err)
			}
		}
	}
	if text := recordsText(t, f); strings.Contains(text, "s3cret") {
		t.Fatalf("a secret reached the audit log: %s", text)
	}
	if raw, err := os.ReadFile(f.auditP); err != nil || strings.Contains(string(raw), "s3cret") {
		t.Fatalf("a secret reached the audit file (%v)", err)
	}
}
