package forge

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

var repo = remote.Info{Host: "github.com", Path: "example-upstream-org/proj"}

var (
	head1 = strings.Repeat("a", 40)
	head2 = strings.Repeat("b", 40)
)

const ghSlug = "github.com/example-upstream-org/proj"

func ghFake(t *testing.T, view string) *fakeRunner {
	return newFake(t, map[string]string{"pr view": view, "api --hostname=github.com user": "me\n"})
}

func review(author, state, oid string) string {
	return `{"author":{"login":"` + author + `"},"state":"` + state + `","commit":{"oid":"` + oid + `"}}`
}

func view(author, head, state string, reviews ...string) string {
	return `{"author":{"login":"` + author + `"},"headRefOid":"` + head + `","state":"` + state + `","reviews":[` + strings.Join(reviews, ",") + `]}`
}

func manyReviews(n int) []string {
	rs := make([]string, 0, n)
	for i := range n {
		rs = append(rs, review("rev"+strconv.Itoa(i), "COMMENTED", head1))
	}
	return rs
}

func TestGitHubApprovals(t *testing.T) {
	cases := []struct {
		name      string
		view      string
		approvers []string
		problem   string
	}{
		{"valid", view("alice", head1, "OPEN", review("bob", "APPROVED", head1)), []string{"bob"}, ""},
		{"stale", view("alice", head2, "OPEN", review("bob", "APPROVED", head1)), nil, ""},
		{"approval on a different commit later than a current one", view("alice", head2, "OPEN", review("bob", "APPROVED", head2), review("bob", "APPROVED", head1)), nil, ""},
		{"author self-approves", view("alice", head1, "OPEN", review("alice", "APPROVED", head1)), nil, ""},
		{"author self-approves with different case", view("alice", head1, "OPEN", review("ALICE", "APPROVED", head1)), nil, ""},
		{"author in upper case self-approves in lower case", view("Alice", head1, "OPEN", review("alice", "APPROVED", head1)), nil, ""},
		{"own account approves", view("alice", head1, "OPEN", review("me", "APPROVED", head1)), nil, ""},
		{"own account approves with different case", view("alice", head1, "OPEN", review("ME", "APPROVED", head1)), nil, ""},
		{"changes requested later", view("alice", head1, "OPEN", review("bob", "APPROVED", head1), review("bob", "CHANGES_REQUESTED", head1)), nil, ""},
		{"changes requested later with different case", view("alice", head1, "OPEN", review("bob", "APPROVED", head1), review("BOB", "CHANGES_REQUESTED", head1)), nil, ""},
		{"approval after changes requested", view("alice", head1, "OPEN", review("bob", "CHANGES_REQUESTED", head1), review("bob", "APPROVED", head1)), []string{"bob"}, ""},
		{"comment after approval keeps approval", view("alice", head1, "OPEN", review("bob", "APPROVED", head1), review("bob", "COMMENTED", head1)), []string{"bob"}, ""},
		{"pending after approval keeps approval", view("alice", head1, "OPEN", review("bob", "APPROVED", head1), review("bob", "PENDING", head1)), []string{"bob"}, ""},
		{"dismissed", view("alice", head1, "OPEN", review("bob", "APPROVED", head1), review("bob", "DISMISSED", head1)), nil, ""},
		{"two reviewers one bad", view("alice", head1, "OPEN", review("bob", "APPROVED", head1), review("carol", "CHANGES_REQUESTED", head1)), []string{"bob"}, ""},
		{"two approvers", view("alice", head1, "OPEN", review("bob", "APPROVED", head1), review("carol", "APPROVED", head1)), []string{"bob", "carol"}, ""},
		{"same approver twice counts once", view("alice", head1, "OPEN", review("bob", "APPROVED", head1), review("Bob", "APPROVED", head1)), []string{"Bob"}, ""},
		{"no reviews", view("alice", head1, "OPEN"), nil, ""},
		{"bot approver", view("alice", head1, "OPEN", review("dependabot[bot]", "APPROVED", head1)), nil, ""},
		{"bot approver upper case", view("alice", head1, "OPEN", review("Renovate[BOT]", "APPROVED", head1)), nil, ""},
		{"bot and human", view("alice", head1, "OPEN", review("github-actions[bot]", "APPROVED", head1), review("bob", "APPROVED", head1)), []string{"bob"}, ""},
		{"empty reviewer login ignored", view("alice", head1, "OPEN", review("", "APPROVED", head1)), nil, ""},
		{"review without commit", view("alice", head1, "OPEN", `{"author":{"login":"bob"},"state":"APPROVED","commit":null}`), nil, ""},
		{"deleted reviewer account", view("alice", head1, "OPEN", `{"author":null,"state":"APPROVED","commit":{"oid":"`+head1+`"}}`), nil, ""},
		{"fork PR with extra fields", `{"author":{"login":"alice","is_bot":false},"headRefOid":"` + head1 + `","headRepository":{"name":"fork"},"headRepositoryOwner":{"login":"mallory"},"state":"OPEN","reviews":[` + review("bob", "APPROVED", head1) + `]}`, []string{"bob"}, ""},
		{"empty author", view("", head1, "OPEN", review("bob", "APPROVED", head1)), []string{"bob"}, "author"},
		{"missing author", `{"headRefOid":"` + head1 + `","state":"OPEN","reviews":[` + review("", "APPROVED", head1) + `]}`, nil, "author"},
		{"empty head with matching empty review oid", view("alice", "", "OPEN", review("bob", "APPROVED", "")), nil, "head"},
		{"99 reviews", view("alice", head1, "OPEN", append(manyReviews(98), review("bob", "APPROVED", head1))...), []string{"bob"}, ""},
		{"100 reviews", view("alice", head1, "OPEN", append(manyReviews(99), review("bob", "APPROVED", head1))...), []string{"bob"}, "too many reviews to verify"},
		{"150 reviews", view("alice", head1, "OPEN", append(manyReviews(149), review("bob", "APPROVED", head1))...), []string{"bob"}, "too many reviews to verify"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := ghFake(t, tc.view)
			got, err := GitHub{R: f}.Approvals(context.Background(), repo, 7)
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
			if got.Self != "me" {
				t.Fatalf("review = %+v", got)
			}
			if len(f.calls) != 2 {
				t.Fatalf("calls = %v", f.calls)
			}
			assertArgv(t, f.argv(0), []string{"gh", "pr", "view", "7", "--repo=" + ghSlug, "--json=author,headRefOid,state,reviews"})
			assertArgv(t, f.argv(1), []string{"gh", "api", "--hostname=github.com", "user", "--jq=.login"})
		})
	}
}

func TestGitHubApprovalsReportsAuthorAndHead(t *testing.T) {
	got, err := GitHub{R: ghFake(t, view("alice", head1, "OPEN"))}.Approvals(context.Background(), repo, 7)
	if err != nil {
		t.Fatal(err)
	}
	if got.Author != "alice" || got.HeadSHA != head1 || got.Self != "me" {
		t.Fatalf("review = %+v", got)
	}
}

func TestGitHubApprovalsFailClosedOnUnknownSelf(t *testing.T) {
	for _, self := range []string{"", "\n", "  \n"} {
		f := ghFake(t, view("alice", head1, "OPEN", review("bob", "APPROVED", head1)))
		f.responses["api --hostname=github.com user"] = self
		got, err := GitHub{R: f}.Approvals(context.Background(), repo, 7)
		if err != nil {
			t.Fatal(err)
		}
		if got.Problem == "" || CheckFourEyes(got) == nil {
			t.Fatalf("self %q: review = %+v", self, got)
		}
	}
}

func TestGitHubApprovalsErrors(t *testing.T) {
	dupState := `{"author":{"login":"alice"},"headRefOid":"` + head1 + `","state":"MERGED","state":"OPEN","reviews":[]}`
	dupCase := `{"author":{"login":"alice"},"headRefOid":"` + head1 + `","State":"MERGED","state":"OPEN","reviews":[]}`
	dupAuthor := `{"author":{"login":"alice"},"author":{"login":"bob"},"headRefOid":"` + head1 + `","state":"OPEN","reviews":[]}`
	dupReview := `{"author":{"login":"alice"},"headRefOid":"` + head1 + `","state":"OPEN","reviews":[{"author":{"login":"mallory"},"author":{"login":"bob"},"state":"APPROVED","commit":{"oid":"` + head1 + `"}}]}`
	cases := map[string]string{
		"merged":              view("alice", head1, "MERGED"),
		"closed":              view("alice", head1, "CLOSED"),
		"lowercase open":      view("alice", head1, "open"),
		"empty state":         view("alice", head1, ""),
		"empty output":        "",
		"garbled":             `{"author":{"login":"alice"},"headRefOid":`,
		"truncated reviews":   `{"author":{"login":"alice"},"headRefOid":"` + head1 + `","state":"OPEN","reviews":[{"author"`,
		"not json":            "Error: something",
		"json array":          `[]`,
		"json null":           `null`,
		"missing reviews":     `{"author":{"login":"alice"},"headRefOid":"` + head1 + `","state":"OPEN"}`,
		"null reviews":        `{"author":{"login":"alice"},"headRefOid":"` + head1 + `","state":"OPEN","reviews":null}`,
		"trailing value":      view("alice", head1, "OPEN") + view("alice", head1, "OPEN"),
		"duplicate state":     dupState,
		"duplicate key case":  dupCase,
		"duplicate author":    dupAuthor,
		"duplicate in review": dupReview,
		"wrong type":          `{"author":{"login":"alice"},"headRefOid":1,"state":"OPEN","reviews":[]}`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := GitHub{R: ghFake(t, in)}.Approvals(context.Background(), repo, 7)
			if err == nil {
				t.Fatalf("accepted: %+v", got)
			}
			if len(got.Approvers) != 0 {
				t.Fatalf("approvers on error: %+v", got)
			}
		})
	}
	t.Run("runner error on view", func(t *testing.T) {
		f := ghFake(t, "")
		boom := errors.New("boom")
		f.errs["pr view"] = boom
		if _, err := (GitHub{R: f}).Approvals(context.Background(), repo, 7); !errors.Is(err, boom) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("runner error on self lookup", func(t *testing.T) {
		f := ghFake(t, view("alice", head1, "OPEN", review("bob", "APPROVED", head1)))
		boom := errors.New("boom")
		f.errs["api --hostname=github.com user"] = boom
		if _, err := (GitHub{R: f}).Approvals(context.Background(), repo, 7); !errors.Is(err, boom) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestGitHubRejectsBeforeRunning(t *testing.T) {
	port := remote.Info{Host: "ghe.example.com:8443", Path: "o/r"}
	for _, bad := range []remote.Info{port, {}, {Host: "github.com"}, {Path: "o/r"}} {
		f := newFake(t, map[string]string{})
		g := GitHub{R: f}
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
	_, err := GitHub{R: newFake(t, nil)}.Approvals(context.Background(), port, 7)
	if err == nil || !strings.Contains(err.Error(), "port") {
		t.Fatalf("error not clear: %v", err)
	}
	for _, bad := range badRepos {
		f := newFake(t, map[string]string{})
		g := GitHub{R: f}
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
	for _, n := range []int{0, -1, -7} {
		f := newFake(t, map[string]string{})
		g := GitHub{R: f}
		if _, err := g.Approvals(context.Background(), repo, n); err == nil {
			t.Errorf("Approvals(%d) accepted", n)
		}
		if _, err := g.Merge(context.Background(), repo, n, head1, "squash"); err == nil {
			t.Errorf("Merge(%d) accepted", n)
		}
		if err := g.Comment(context.Background(), repo, n, "hi"); err == nil {
			t.Errorf("Comment(%d) accepted", n)
		}
		if len(f.calls) != 0 {
			t.Errorf("runner called for %d: %v", n, f.calls)
		}
	}
}

func TestGitHubMergeArgv(t *testing.T) {
	for _, method := range []string{"merge", "squash", "rebase"} {
		t.Run(method, func(t *testing.T) {
			f := newFake(t, map[string]string{"pr merge": " merged \n", "pr view": `{"state":"MERGED"}`})
			out, err := GitHub{R: f}.Merge(context.Background(), repo, 7, head1, method)
			if err != nil || out != "merged" {
				t.Fatalf("%q %v", out, err)
			}
			if len(f.calls) != 2 {
				t.Fatalf("calls = %v", f.calls)
			}
			assertArgv(t, f.argv(0), []string{"gh", "pr", "merge", "7", "--repo=" + ghSlug, "--match-head-commit=" + head1, "--" + method})
			assertArgv(t, f.argv(1), []string{"gh", "pr", "view", "7", "--repo=" + ghSlug, "--json=state"})
		})
	}
	f := newFake(t, map[string]string{"pr merge": "ok", "pr view": `{"state":"MERGED"}`})
	sha256 := strings.Repeat("0123456789abcdef", 4)
	if _, err := (GitHub{R: f}).Merge(context.Background(), repo, 7, sha256, "merge"); err != nil {
		t.Fatalf("sha256 oid rejected: %v", err)
	}
}

func TestGitHubMergeRejectsBadInput(t *testing.T) {
	badSHAs := []string{"", "h1", strings.Repeat("a", 39), strings.Repeat("a", 41), strings.Repeat("a", 63), strings.Repeat("a", 65),
		strings.Repeat("A", 40), strings.Repeat("g", 40), "--squash", head1 + "\n", "\n" + head1, " " + head1, head1 + " --admin",
		strings.Repeat("a", 39) + "-", "-" + strings.Repeat("a", 39), strings.Repeat("a", 40) + "\x00"}
	for _, sha := range badSHAs {
		f := newFake(t, map[string]string{})
		if _, err := (GitHub{R: f}).Merge(context.Background(), repo, 7, sha, "squash"); err == nil {
			t.Errorf("sha %q accepted", sha)
		}
		if len(f.calls) != 0 {
			t.Errorf("runner called for sha %q", sha)
		}
	}
	for _, method := range []string{"", "Merge", "SQUASH", "squash ", "ff", "--squash", "squash\n", "auto", "admin"} {
		f := newFake(t, map[string]string{})
		if _, err := (GitHub{R: f}).Merge(context.Background(), repo, 7, head1, method); err == nil {
			t.Errorf("method %q accepted", method)
		}
		if len(f.calls) != 0 {
			t.Errorf("runner called for method %q", method)
		}
	}
}

func TestGitHubCreateArgvIsInjectionSafe(t *testing.T) {
	for name, v := range hostile {
		for _, draft := range []bool{false, true} {
			t.Run(name+"/draft="+strconv.FormatBool(draft), func(t *testing.T) {
				f := newFake(t, map[string]string{"pr create": "https://github.com/example-upstream-org/proj/pull/9\n"})
				url, err := GitHub{R: f}.Create(context.Background(), repo, v, v, v, v, draft)
				if err != nil || url != "https://github.com/example-upstream-org/proj/pull/9" {
					t.Fatalf("%q %v", url, err)
				}
				want := []string{"gh", "pr", "create", "--repo=" + ghSlug, "--base=" + v, "--head=" + v, "--title=" + v, "--body=" + v}
				if draft {
					want = append(want, "--draft")
				}
				assertArgv(t, f.argv(-1), want)
			})
		}
	}
	f := newFake(t, map[string]string{"pr create": "https://github.com/example-upstream-org/proj/pull/9\n"})
	if _, err := (GitHub{R: f}).Create(context.Background(), repo, "t", "b", "main", "me:feat/x", true); err != nil {
		t.Fatal(err)
	}
	assertArgv(t, f.argv(-1), []string{"gh", "pr", "create", "--repo=" + ghSlug, "--base=main", "--head=me:feat/x", "--title=t", "--body=b", "--draft"})
}

func TestGitHubCreateOutput(t *testing.T) {
	f := newFake(t, map[string]string{"pr create": "Creating pull request\n\nhttps://github.com/example-upstream-org/proj/pull/9\n"})
	url, err := GitHub{R: f}.Create(context.Background(), repo, "t", "b", "main", "x", false)
	if err != nil || url != "https://github.com/example-upstream-org/proj/pull/9" {
		t.Fatalf("%q %v", url, err)
	}
	f = newFake(t, map[string]string{"pr create": "\n"})
	if _, err := (GitHub{R: f}).Create(context.Background(), repo, "t", "b", "main", "x", false); err == nil {
		t.Fatal("empty output accepted")
	}
	f = newFake(t, map[string]string{})
	f.errs["pr create"] = errors.New("boom")
	if url, err := (GitHub{R: f}).Create(context.Background(), repo, "t", "b", "main", "x", false); err == nil || url != "" {
		t.Fatalf("%q %v", url, err)
	}
}

func TestGitHubCommentArgvIsInjectionSafe(t *testing.T) {
	for name, v := range hostile {
		t.Run(name, func(t *testing.T) {
			f := newFake(t, map[string]string{"pr comment": ""})
			err := GitHub{R: f}.Comment(context.Background(), repo, 9, v)
			if v == "" {
				if err == nil || len(f.calls) != 0 {
					t.Fatalf("empty comment: err=%v calls=%v", err, f.calls)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			assertArgv(t, f.argv(-1), []string{"gh", "pr", "comment", "9", "--repo=" + ghSlug, "--body=" + v})
		})
	}
}

func TestGitHubRejectsNUL(t *testing.T) {
	f := newFake(t, map[string]string{})
	g := GitHub{R: f}
	for i := range 4 {
		args := []string{"t", "b", "main", "x"}
		args[i] += "\x00"
		if _, err := g.Create(context.Background(), repo, args[0], args[1], args[2], args[3], false); err == nil {
			t.Errorf("NUL in arg %d accepted", i)
		}
	}
	if err := g.Comment(context.Background(), repo, 1, "a\x00b"); err == nil {
		t.Error("NUL in comment accepted")
	}
	if len(f.calls) != 0 {
		t.Fatalf("runner called: %v", f.calls)
	}
}

func TestGitHubMergeVerifiesState(t *testing.T) {
	for _, state := range []string{"OPEN", "CLOSED", "", "merged"} {
		t.Run("state="+state, func(t *testing.T) {
			f := newFake(t, map[string]string{"pr merge": "added to the merge queue\n", "pr view": `{"state":"` + state + `"}`})
			out, err := GitHub{R: f}.Merge(context.Background(), repo, 7, head1, "squash")
			if err == nil || out != "" {
				t.Fatalf("out=%q err=%v", out, err)
			}
			if !strings.Contains(err.Error(), "not merged") || !strings.Contains(err.Error(), strconv.Quote(state)) {
				t.Fatalf("error does not say pending with observed state: %v", err)
			}
		})
	}
	t.Run("state check fails to run", func(t *testing.T) {
		f := newFake(t, map[string]string{"pr merge": "ok"})
		boom := errors.New("boom")
		f.errs["pr view"] = boom
		f.responses["pr view"] = ""
		out, err := GitHub{R: f}.Merge(context.Background(), repo, 7, head1, "squash")
		if !errors.Is(err, boom) || out != "" {
			t.Fatalf("out=%q err=%v", out, err)
		}
	})
	for name, in := range map[string]string{"garbled": `{"state":`, "empty": "", "duplicate": `{"state":"OPEN","state":"MERGED"}`, "missing": `{}`} {
		t.Run("bad state output "+name, func(t *testing.T) {
			f := newFake(t, map[string]string{"pr merge": "ok", "pr view": in})
			if out, err := (GitHub{R: f}).Merge(context.Background(), repo, 7, head1, "squash"); err == nil || out != "" {
				t.Fatalf("out=%q err=%v", out, err)
			}
		})
	}
	t.Run("merge failure skips the check", func(t *testing.T) {
		f := newFake(t, map[string]string{})
		f.errs["pr merge"] = errors.New("boom")
		if _, err := (GitHub{R: f}).Merge(context.Background(), repo, 7, head1, "squash"); err == nil {
			t.Fatal("accepted")
		}
		if len(f.calls) != 1 {
			t.Fatalf("calls = %v", f.calls)
		}
	})
}

func TestGitHubRejectsNullSelf(t *testing.T) {
	f := ghFake(t, view("alice", head1, "OPEN", review("bob", "APPROVED", head1)))
	f.responses["api --hostname=github.com user"] = "null\n"
	got, err := GitHub{R: f}.Approvals(context.Background(), repo, 7)
	if err != nil || got.Problem == "" || CheckFourEyes(got) == nil {
		t.Fatalf("%+v %v", got, err)
	}
}
