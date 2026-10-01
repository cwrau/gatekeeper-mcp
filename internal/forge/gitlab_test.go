package forge

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

var glRepo = remote.Info{Host: "gitlab.example.com", Path: "example-group/example-project"}

const glURLWant = "https://gitlab.example.com/example-group/example-project"

type glSpec struct {
	author, sha, state string
	approved           bool
	left               int
	approvers          []string
	reset              bool
	me                 string
}

func validSpec() glSpec {
	return glSpec{author: "alice", sha: head1, state: "opened", approved: true, approvers: []string{"bob"}, reset: true, me: "me"}
}

func glFake(t *testing.T, repo remote.Info, s glSpec) *fakeRunner {
	t.Helper()
	proj := "projects/" + strings.ReplaceAll(repo.Path, "/", "%2F")
	approvedBy := []map[string]any{}
	for _, a := range s.approvers {
		approvedBy = append(approvedBy, map[string]any{"user": map[string]any{"username": a}})
	}
	host := "--hostname=" + repo.Host
	return newFake(t, map[string]string{
		host + " " + proj + "/merge_requests/7":           mustJSON(t, map[string]any{"author": map[string]any{"username": s.author}, "sha": s.sha, "state": s.state}),
		host + " " + proj + "/merge_requests/7/approvals": mustJSON(t, map[string]any{"approved": s.approved, "approvals_left": s.left, "approved_by": approvedBy}),
		host + " " + proj + "/approvals":                  mustJSON(t, map[string]any{"reset_approvals_on_push": s.reset}),
		host + " user":                                    mustJSON(t, map[string]any{"username": s.me}),
	})
}

func TestGitLabApprovals(t *testing.T) {
	with := func(f func(*glSpec)) glSpec {
		s := validSpec()
		f(&s)
		return s
	}
	cases := []struct {
		name      string
		spec      glSpec
		approvers []string
		problem   string
	}{
		{"valid", validSpec(), []string{"bob"}, ""},
		{"approvals left", with(func(s *glSpec) { s.approved, s.left = false, 1 }), nil, ""},
		{"approvals left but flagged approved", with(func(s *glSpec) { s.left = 1 }), nil, ""},
		{"approved flag false with none left", with(func(s *glSpec) { s.approved = false }), nil, ""},
		{"author only", with(func(s *glSpec) { s.approvers = []string{"alice"} }), nil, ""},
		{"author with different case", with(func(s *glSpec) { s.approvers = []string{"ALICE"} }), nil, ""},
		{"author in upper case", with(func(s *glSpec) { s.author, s.approvers = "Alice", []string{"alice"} }), nil, ""},
		{"own account only", with(func(s *glSpec) { s.approvers = []string{"me"} }), nil, ""},
		{"own account with different case", with(func(s *glSpec) { s.approvers = []string{"Me"} }), nil, ""},
		{"author and self plus real", with(func(s *glSpec) { s.approvers = []string{"alice", "me", "bob"} }), []string{"bob"}, ""},
		{"duplicate approvers", with(func(s *glSpec) { s.approvers = []string{"bob", "BOB", "carol"} }), []string{"bob", "carol"}, ""},
		{"empty approver", with(func(s *glSpec) { s.approvers = []string{""} }), nil, ""},
		{"no approvers", with(func(s *glSpec) { s.approvers = nil }), nil, ""},
		{"no reset on push", with(func(s *glSpec) { s.reset = false }), []string{"bob"}, "reset"},
		{"empty sha", with(func(s *glSpec) { s.sha = "" }), []string{"bob"}, "head"},
		{"empty author", with(func(s *glSpec) { s.author = "" }), []string{"bob"}, "author"},
		{"empty self", with(func(s *glSpec) { s.me = "" }), []string{"bob"}, "host user"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := glFake(t, glRepo, tc.spec)
			got, err := GitLab{R: f}.Approvals(context.Background(), glRepo, 7)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Join(got.Approvers, ",") != strings.Join(tc.approvers, ",") {
				t.Fatalf("approvers = %v, want %v", got.Approvers, tc.approvers)
			}
			if tc.problem == "" && got.Problem != "" || tc.problem != "" && !strings.Contains(got.Problem, tc.problem) {
				t.Fatalf("problem = %q, want containing %q", got.Problem, tc.problem)
			}
			if tc.problem != "" && CheckFourEyes(got) == nil {
				t.Fatalf("four-eyes passed with problem: %+v", got)
			}
			if tc.spec.sha != "" && got.HeadSHA != tc.spec.sha || got.Author != tc.spec.author || got.Self != tc.spec.me {
				t.Fatalf("review = %+v", got)
			}
			if len(f.calls) != 4 {
				t.Fatalf("calls = %v", f.calls)
			}
			h := "--hostname=gitlab.example.com"
			assertArgv(t, f.argv(0), []string{"glab", "api", h, "projects/example-group%2Fexample-project/merge_requests/7"})
			assertArgv(t, f.argv(1), []string{"glab", "api", h, "projects/example-group%2Fexample-project/merge_requests/7/approvals"})
			assertArgv(t, f.argv(2), []string{"glab", "api", h, "projects/example-group%2Fexample-project/approvals"})
			assertArgv(t, f.argv(3), []string{"glab", "api", h, "user"})
		})
	}
}

func TestGitLabApprovalsPortAndNestedPath(t *testing.T) {
	r := remote.Info{Host: "git.example.com:8443", Path: "a/b/c.d"}
	f := glFake(t, r, validSpec())
	got, err := GitLab{R: f}.Approvals(context.Background(), r, 7)
	if err != nil || strings.Join(got.Approvers, ",") != "bob" {
		t.Fatalf("%+v %v", got, err)
	}
	assertArgv(t, f.argv(0), []string{"glab", "api", "--hostname=git.example.com:8443", "projects/a%2Fb%2Fc.d/merge_requests/7"})
	assertArgv(t, f.argv(3), []string{"glab", "api", "--hostname=git.example.com:8443", "user"})
}

func TestGitLabApprovalsErrors(t *testing.T) {
	mrOK := `{"author":{"username":"alice"},"sha":"` + head1 + `","state":"opened"}`
	apprOK := `{"approved":true,"approvals_left":0,"approved_by":[{"user":{"username":"bob"}}]}`
	setOK := `{"reset_approvals_on_push":true}`
	const (
		mrKey   = "projects/example-group%2Fexample-project/merge_requests/7"
		apprKey = mrKey + "/approvals"
		setKey  = "projects/example-group%2Fexample-project/approvals"
		userKey = "gitlab.example.com user"
	)
	cases := []struct{ name, key, value string }{
		{"merged", mrKey, `{"author":{"username":"alice"},"sha":"` + head1 + `","state":"merged"}`},
		{"closed", mrKey, `{"author":{"username":"alice"},"sha":"` + head1 + `","state":"closed"}`},
		{"empty state", mrKey, `{"author":{"username":"alice"},"sha":"` + head1 + `"}`},
		{"mr garbled", mrKey, `{"author":`},
		{"mr empty", mrKey, ``},
		{"mr duplicate state", mrKey, `{"author":{"username":"alice"},"sha":"` + head1 + `","state":"merged","state":"opened"}`},
		{"mr duplicate case", mrKey, `{"author":{"username":"alice"},"sha":"` + head1 + `","State":"merged","state":"opened"}`},
		{"approvals garbled", apprKey, `{"approved":true,"approvals_left":0,"approved_by":[{"user"`},
		{"approvals empty", apprKey, ``},
		{"approvals_left missing", apprKey, `{"approved":true,"approved_by":[{"user":{"username":"bob"}}]}`},
		{"approvals_left null", apprKey, `{"approved":true,"approvals_left":null,"approved_by":[{"user":{"username":"bob"}}]}`},
		{"approved missing", apprKey, `{"approvals_left":0,"approved_by":[{"user":{"username":"bob"}}]}`},
		{"approved_by missing", apprKey, `{"approved":true,"approvals_left":0}`},
		{"approvals duplicate left", apprKey, `{"approved":true,"approvals_left":1,"approvals_left":0,"approved_by":[{"user":{"username":"bob"}}]}`},
		{"approvals trailing", apprKey, apprOK + apprOK},
		{"settings garbled", setKey, `{"reset_approvals_on_push":`},
		{"settings missing key", setKey, `{}`},
		{"settings null", setKey, `{"reset_approvals_on_push":null}`},
		{"settings duplicate", setKey, `{"reset_approvals_on_push":false,"reset_approvals_on_push":true}`},
		{"user garbled", userKey, `{"username":`},
		{"user empty", userKey, ``},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, map[string]string{
				"--hostname=gitlab.example.com " + mrKey:   mrOK,
				"--hostname=gitlab.example.com " + apprKey: apprOK,
				"--hostname=gitlab.example.com " + setKey:  setOK,
				userKey: `{"username":"me"}`,
			})
			key := tc.key
			if key != userKey {
				key = "--hostname=gitlab.example.com " + key
			}
			f.responses[key] = tc.value
			got, err := GitLab{R: f}.Approvals(context.Background(), glRepo, 7)
			if err == nil {
				t.Fatalf("accepted: %+v", got)
			}
			if len(got.Approvers) != 0 {
				t.Fatalf("approvers on error: %+v", got)
			}
		})
	}
	for _, key := range []string{mrKey, apprKey, setKey, userKey} {
		t.Run("runner error "+key, func(t *testing.T) {
			f := glFake(t, glRepo, validSpec())
			boom := errors.New("boom")
			full := "--hostname=gitlab.example.com " + key
			if key == userKey {
				full = "--hostname=gitlab.example.com user"
			}
			f.errs[full] = boom
			if _, err := (GitLab{R: f}).Approvals(context.Background(), glRepo, 7); !errors.Is(err, boom) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestGitLabRejectsBeforeRunning(t *testing.T) {
	for _, n := range []int{0, -1} {
		f := newFake(t, map[string]string{})
		g := GitLab{R: f}
		ctx := context.Background()
		if _, err := g.Approvals(ctx, glRepo, n); err == nil {
			t.Errorf("Approvals(%d) accepted", n)
		}
		if _, err := g.Merge(ctx, glRepo, n, head1, "squash"); err == nil {
			t.Errorf("Merge(%d) accepted", n)
		}
		if err := g.Comment(ctx, glRepo, n, "hi"); err == nil {
			t.Errorf("Comment(%d) accepted", n)
		}
		if len(f.calls) != 0 {
			t.Errorf("runner called: %v", f.calls)
		}
	}
	for _, bad := range badRepos {
		f := newFake(t, map[string]string{})
		g := GitLab{R: f}
		ctx := context.Background()
		if _, err := g.Approvals(ctx, bad, 7); err == nil {
			t.Errorf("Approvals(%+v) accepted", bad)
		}
		if _, err := g.Merge(ctx, bad, 7, head1, "squash"); err == nil {
			t.Errorf("Merge(%+v) accepted", bad)
		}
		if _, err := g.Create(ctx, bad, "t", "b", "main", "x", false); err == nil {
			t.Errorf("Create(%+v) accepted", bad)
		}
		if err := g.Comment(ctx, bad, 7, "hi"); err == nil {
			t.Errorf("Comment(%+v) accepted", bad)
		}
		if len(f.calls) != 0 {
			t.Errorf("runner called for %+v: %v", bad, f.calls)
		}
	}
}

func TestGitLabMergeArgv(t *testing.T) {
	for _, method := range []string{"merge", "squash", "rebase"} {
		t.Run(method, func(t *testing.T) {
			f := newFake(t, map[string]string{"mr merge": "ok\n", "projects/example-group%2Fexample-project/merge_requests/7": `{"state":"merged"}`})
			out, err := GitLab{R: f}.Merge(context.Background(), glRepo, 7, head1, method)
			if err != nil || out != "ok" {
				t.Fatalf("%q %v", out, err)
			}
			want := []string{"glab", "mr", "merge", "7", "--repo=" + glURLWant, "--sha=" + head1, "--yes", "--auto-merge=false"}
			if method != "merge" {
				want = append(want, "--"+method)
			}
			if len(f.calls) != 2 {
				t.Fatalf("calls = %v", f.calls)
			}
			assertArgv(t, f.argv(0), want)
			assertArgv(t, f.argv(1), []string{"glab", "api", "--hostname=gitlab.example.com", "projects/example-group%2Fexample-project/merge_requests/7"})
		})
	}
	f := newFake(t, map[string]string{"mr merge": "ok", "merge_requests/7": `{"state":"merged"}`})
	port := remote.Info{Host: "git.example.com:8443", Path: "a/b"}
	if _, err := (GitLab{R: f}).Merge(context.Background(), port, 7, head1, "squash"); err != nil {
		t.Fatal(err)
	}
	assertArgv(t, f.argv(0), []string{"glab", "mr", "merge", "7", "--repo=https://git.example.com:8443/a/b", "--sha=" + head1, "--yes", "--auto-merge=false", "--squash"})
	assertArgv(t, f.argv(1), []string{"glab", "api", "--hostname=git.example.com:8443", "projects/a%2Fb/merge_requests/7"})
	sha256 := strings.Repeat("0123456789abcdef", 4)
	if _, err := (GitLab{R: f}).Merge(context.Background(), glRepo, 7, sha256, "merge"); err != nil {
		t.Fatalf("sha256 oid rejected: %v", err)
	}
}

func TestGitLabMergeRejectsBadInput(t *testing.T) {
	badSHAs := []string{"", "h1", strings.Repeat("a", 39), strings.Repeat("a", 41), strings.Repeat("A", 40), "--squash", head1 + "\n", " " + head1}
	for _, sha := range badSHAs {
		f := newFake(t, map[string]string{})
		if _, err := (GitLab{R: f}).Merge(context.Background(), glRepo, 7, sha, "squash"); err == nil {
			t.Errorf("sha %q accepted", sha)
		}
		if len(f.calls) != 0 {
			t.Errorf("runner called for sha %q", sha)
		}
	}
	for _, method := range []string{"", "Merge", "squash ", "ff", "--squash", "auto"} {
		f := newFake(t, map[string]string{})
		if _, err := (GitLab{R: f}).Merge(context.Background(), glRepo, 7, head1, method); err == nil {
			t.Errorf("method %q accepted", method)
		}
		if len(f.calls) != 0 {
			t.Errorf("runner called for method %q", method)
		}
	}
}

func TestGitLabCreateRejectsCrossProjectHead(t *testing.T) {
	for _, head := range []string{"other:feat", ":feat", "feat:", "a/b:feat", strings.Repeat("x", 100) + ":y"} {
		f := newFake(t, map[string]string{})
		if _, err := (GitLab{R: f}).Create(context.Background(), glRepo, "t", "b", "main", head, false); err == nil {
			t.Errorf("head %q accepted", head)
		}
		if len(f.calls) != 0 {
			t.Errorf("runner called for head %q", head)
		}
	}
}

func TestGitLabCreateArgvIsInjectionSafe(t *testing.T) {
	const out = "https://gitlab.example.com/example-group/example-project/-/merge_requests/3\n"
	for name, v := range hostile {
		for _, draft := range []bool{false, true} {
			t.Run(name+"/draft="+strconv.FormatBool(draft), func(t *testing.T) {
				f := newFake(t, map[string]string{"mr create": "Creating merge request\n" + out})
				url, err := GitLab{R: f}.Create(context.Background(), glRepo, v, v, v, v, draft)
				if v == "-" {
					if err == nil || len(f.calls) != 0 {
						t.Fatalf("editor-triggering description accepted: %v %v", url, err)
					}
					return
				}
				if err != nil || url != strings.TrimSpace(out) {
					t.Fatalf("%q %v", url, err)
				}
				want := []string{"glab", "mr", "create", "--repo=" + glURLWant, "--source-branch=" + v, "--target-branch=" + v, "--title=" + v, "--description=" + v, "--yes"}
				if draft {
					want = append(want, "--draft")
				}
				assertArgv(t, f.argv(-1), want)
			})
		}
	}
	f := newFake(t, map[string]string{"mr create": out})
	if _, err := (GitLab{R: f}).Create(context.Background(), glRepo, "t", "b", "main", "feat/x", false); err != nil {
		t.Fatal(err)
	}
	assertArgv(t, f.argv(-1), []string{"glab", "mr", "create", "--repo=" + glURLWant, "--source-branch=feat/x", "--target-branch=main", "--title=t", "--description=b", "--yes"})
}

func TestGitLabCreateOutput(t *testing.T) {
	f := newFake(t, map[string]string{"mr create": "\n"})
	if _, err := (GitLab{R: f}).Create(context.Background(), glRepo, "t", "b", "main", "x", false); err == nil {
		t.Fatal("empty output accepted")
	}
	f = newFake(t, map[string]string{})
	f.errs["mr create"] = errors.New("boom")
	if url, err := (GitLab{R: f}).Create(context.Background(), glRepo, "t", "b", "main", "x", false); err == nil || url != "" {
		t.Fatalf("%q %v", url, err)
	}
}

func TestGitLabCommentArgvIsInjectionSafe(t *testing.T) {
	for name, v := range hostile {
		t.Run(name, func(t *testing.T) {
			f := newFake(t, map[string]string{"mr note": ""})
			err := GitLab{R: f}.Comment(context.Background(), glRepo, 3, v)
			if v == "" {
				if err == nil || len(f.calls) != 0 {
					t.Fatalf("empty comment: err=%v calls=%v", err, f.calls)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			assertArgv(t, f.argv(-1), []string{"glab", "mr", "note", "create", "3", "--repo=" + glURLWant, "--message=" + v})
		})
	}
}

func TestGitLabRejectsNUL(t *testing.T) {
	f := newFake(t, map[string]string{})
	g := GitLab{R: f}
	for i := range 4 {
		args := []string{"t", "b", "main", "x"}
		args[i] += "\x00"
		if _, err := g.Create(context.Background(), glRepo, args[0], args[1], args[2], args[3], false); err == nil {
			t.Errorf("NUL in arg %d accepted", i)
		}
	}
	if err := g.Comment(context.Background(), glRepo, 1, "a\x00b"); err == nil {
		t.Error("NUL in comment accepted")
	}
	if len(f.calls) != 0 {
		t.Fatalf("runner called: %v", f.calls)
	}
}

func TestGitLabMergeVerifiesState(t *testing.T) {
	const mrKey = "projects/example-group%2Fexample-project/merge_requests/7"
	for _, state := range []string{"opened", "closed", "locked", "", "Merged"} {
		t.Run("state="+state, func(t *testing.T) {
			f := newFake(t, map[string]string{"mr merge": "Pipeline running, will merge when it succeeds\n", mrKey: `{"state":"` + state + `"}`})
			out, err := GitLab{R: f}.Merge(context.Background(), glRepo, 7, head1, "squash")
			if err == nil || out != "" {
				t.Fatalf("out=%q err=%v", out, err)
			}
			if !strings.Contains(err.Error(), "not merged") || !strings.Contains(err.Error(), "pending") || !strings.Contains(err.Error(), strconv.Quote(state)) {
				t.Fatalf("error does not say pending with observed state: %v", err)
			}
		})
	}
	t.Run("state check fails to run", func(t *testing.T) {
		f := newFake(t, map[string]string{"mr merge": "ok"})
		boom := errors.New("boom")
		f.errs[mrKey] = boom
		out, err := GitLab{R: f}.Merge(context.Background(), glRepo, 7, head1, "squash")
		if !errors.Is(err, boom) || out != "" {
			t.Fatalf("out=%q err=%v", out, err)
		}
	})
	for name, in := range map[string]string{"garbled": `{"state":`, "empty": "", "duplicate": `{"state":"opened","state":"merged"}`, "missing": `{}`} {
		t.Run("bad state output "+name, func(t *testing.T) {
			f := newFake(t, map[string]string{"mr merge": "ok", mrKey: in})
			if out, err := (GitLab{R: f}).Merge(context.Background(), glRepo, 7, head1, "squash"); err == nil || out != "" {
				t.Fatalf("out=%q err=%v", out, err)
			}
		})
	}
	t.Run("merge failure skips the check", func(t *testing.T) {
		f := newFake(t, map[string]string{})
		f.errs["mr merge"] = errors.New("boom")
		if _, err := (GitLab{R: f}).Merge(context.Background(), glRepo, 7, head1, "squash"); err == nil {
			t.Fatal("accepted")
		}
		if len(f.calls) != 1 {
			t.Fatalf("calls = %v", f.calls)
		}
	})
}

func TestGitLabQuickActionsRejected(t *testing.T) {
	rejected := map[string]string{
		"merge":                "/merge",
		"approve":              "/approve",
		"leading spaces":       "  /merge",
		"leading tab":          "\t/approve",
		"leading mixed ws":     " \t /merge",
		"line three":           "looks good\n\n/merge\nthanks",
		"cr separated":         "hello\r/merge",
		"crlf":                 "hello\r\n/approve\r\n",
		"vertical tab":         "hello\v/merge",
		"form feed":            "hello\f/merge",
		"next line U+0085":     "hello\u0085/merge",
		"line separator":       "hello\u2028/merge",
		"paragraph separator":  "hello\u2029/merge",
		"after unicode space":  "\u00a0/merge",
		"double slash":         "//merge",
		"inside code fence":    "```\n/merge\n```",
		"slash alone":          "/",
		"with args":            "/assign @me\n",
		"first of many":        "/merge\nsee src/a/b",
		"cr then spaced slash": "x\r   /approve",
	}
	for name, body := range rejected {
		t.Run(name, func(t *testing.T) {
			f := newFake(t, map[string]string{"mr create": glCreateOut, "mr note": ""})
			if _, err := (GitLab{R: f}).Create(context.Background(), glRepo, "t", body, "main", "x", false); err == nil || !strings.Contains(err.Error(), "quick action") {
				t.Fatalf("Create: err = %v", err)
			}
			if err := (GitLab{R: f}).Comment(context.Background(), glRepo, 3, body); err == nil || !strings.Contains(err.Error(), "quick action") {
				t.Fatalf("Comment: err = %v", err)
			}
			if len(f.calls) != 0 {
				t.Fatalf("runner called: %v", f.calls)
			}
		})
	}
	allowed := map[string]string{
		"mid-line slash": "use a/b here",
		"path":           "see src/a/b",
		"url":            "https://example.com/merge",
		"trailing slash": "dir/",
		"after text":     "merge /merge",
		"blank lines":    "a\n\nb\r\n",
	}
	for name, body := range allowed {
		t.Run("allowed "+name, func(t *testing.T) {
			f := newFake(t, map[string]string{"mr create": glCreateOut, "mr note": ""})
			if _, err := (GitLab{R: f}).Create(context.Background(), glRepo, "t", body, "main", "x", false); err != nil {
				t.Fatalf("Create: %v", err)
			}
			if err := (GitLab{R: f}).Comment(context.Background(), glRepo, 3, body); err != nil {
				t.Fatalf("Comment: %v", err)
			}
		})
	}
	t.Run("title is not restricted", func(t *testing.T) {
		f := newFake(t, map[string]string{"mr create": glCreateOut})
		if _, err := (GitLab{R: f}).Create(context.Background(), glRepo, "/merge", "b", "main", "x", false); err != nil {
			t.Fatal(err)
		}
		assertArgv(t, f.argv(-1), []string{"glab", "mr", "create", "--repo=" + glURLWant, "--source-branch=x", "--target-branch=main", "--title=/merge", "--description=b", "--yes"})
	})
}

const glCreateOut = "https://gitlab.example.com/example-group/example-project/-/merge_requests/3\n"
