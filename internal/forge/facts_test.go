package forge

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

// scriptRunner answers by the space-joined command line; unknown commands fail.
// The longest matching key wins (err and out keys together), so a key that is a
// prefix of another one never makes the answer depend on map order.
type scriptRunner struct {
	mu    sync.Mutex
	out   map[string]string
	err   map[string]error
	calls []string
}

func (s *scriptRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name + " " + strings.Join(args, " ")
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, key)
	best := ""
	var bestErr error
	var bestOut string
	found := false
	for prefix, err := range s.err {
		if strings.HasPrefix(key, prefix) && (!found || len(prefix) > len(best)) {
			best, bestErr, bestOut, found = prefix, err, "", true
		}
	}
	for prefix, out := range s.out {
		if strings.HasPrefix(key, prefix) && (!found || len(prefix) > len(best)) {
			best, bestErr, bestOut, found = prefix, nil, out, true
		}
	}
	if !found {
		return nil, errors.New("unexpected command: " + key)
	}
	if bestErr != nil {
		return nil, bestErr
	}
	return []byte(bestOut), nil
}

func (s *scriptRunner) count(prefix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

const ghOwnRepo = `{"data":{"viewer":{"login":"example-user"},"repository":{"nameWithOwner":"example-user/example-repo","isFork":false,"isArchived":false,"owner":{"login":"example-user"},"parent":null,"defaultBranchRef":{"name":"main"},"forks":{"totalCount":0}}}}`

const ghOwnFork = `{"data":{"viewer":{"login":"example-user"},"repository":{"nameWithOwner":"example-user/example-org-example-repo","isFork":true,"isArchived":false,"owner":{"login":"example-user"},"parent":{"nameWithOwner":"example-org/example-repo"},"defaultBranchRef":{"name":"main"},"forks":{"totalCount":0}}}}`

const ghUpstreamWithFork = `{"data":{"viewer":{"login":"example-user"},"repository":{"nameWithOwner":"example-org/example-repo","isFork":false,"isArchived":false,"owner":{"login":"example-org"},"parent":null,"defaultBranchRef":{"name":"main"},"forks":{"totalCount":1}}}}`

// someoneElsesFork is a fork of a third repo owned by another account.
const ghForeignFork = `{"data":{"viewer":{"login":"example-user"},"repository":{"nameWithOwner":"other-user/example-repo","isFork":true,"isArchived":true,"owner":{"login":"other-user"},"parent":{"nameWithOwner":"example-org/example-repo"},"defaultBranchRef":{"name":"develop"},"forks":{"totalCount":0}}}}`

const graphqlPrefix = "gh api graphql --hostname github.com"

func newTestGatherer(r Runner) *Gatherer {
	g := NewGatherer(r)
	return g
}

func TestGitHubRepoFacts(t *testing.T) {
	cases := []struct {
		name string
		out  string
		path string
		want RepoFacts
	}{
		{"own repo", ghOwnRepo, "example-user/example-repo", RepoFacts{
			Host: "github.com", Repo: "github.com/example-user/example-repo", Owner: "example-user", Forge: "github", DefaultBranch: "main"}},
		{"own fork", ghOwnFork, "example-user/example-org-example-repo", RepoFacts{
			Host: "github.com", Repo: "github.com/example-user/example-org-example-repo", Owner: "example-user", Forge: "github",
			IsFork: true, Parent: "github.com/example-org/example-repo", OwnFork: true, DefaultBranch: "main"}},
		{"upstream with own fork", ghUpstreamWithFork, "example-org/example-repo", RepoFacts{
			Host: "github.com", Repo: "github.com/example-org/example-repo", Owner: "example-org", Forge: "github",
			HasOwnFork: true, DefaultBranch: "main"}},
		{"someone else's fork is not own_fork", ghForeignFork, "other-user/example-repo", RepoFacts{
			Host: "github.com", Repo: "github.com/other-user/example-repo", Owner: "other-user", Forge: "github",
			IsFork: true, Parent: "github.com/example-org/example-repo", Archived: true, DefaultBranch: "develop"}},
	}
	for _, c := range cases {
		r := &scriptRunner{out: map[string]string{graphqlPrefix: c.out}}
		got, err := newTestGatherer(r).Repo(context.Background(), remote.Info{Host: "github.com", Path: c.path})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}

// The recorded (anonymized) real replies of the spike must parse like the inline ones.
func TestGitHubRepoFactsRecordedFixtures(t *testing.T) {
	for file, want := range map[string]RepoFacts{
		"testdata/gh-own-repo.json":           {Repo: "github.com/example-user/example-repo", Owner: "example-user"},
		"testdata/gh-upstream-with-fork.json": {Repo: "github.com/example-org/example-repo", Owner: "example-org", HasOwnFork: true},
		"testdata/gh-own-fork.json":           {Repo: "github.com/example-user/example-repo", Owner: "example-user", IsFork: true, OwnFork: true, Parent: "github.com/example-org/example-repo"},
		"testdata/gh-upstream-no-fork.json":   {Repo: "github.com/example-org/example-other", Owner: "example-org"},
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		want.Host, want.Forge, want.DefaultBranch = "github.com", "github", "main"
		r := &scriptRunner{out: map[string]string{graphqlPrefix: string(b)}}
		info := remote.Info{Host: "github.com", Path: strings.TrimPrefix(want.Repo, "github.com/")}
		got, err := newTestGatherer(r).Repo(context.Background(), info)
		if err != nil || got != want {
			t.Errorf("%s:\n got %+v, %v\nwant %+v", file, got, err, want)
		}
	}
}

func TestGitHubRepoFactsAreCanonicalNotTheRequestedCase(t *testing.T) {
	r := &scriptRunner{out: map[string]string{graphqlPrefix: ghOwnRepo}}
	got, err := newTestGatherer(r).Repo(context.Background(), remote.Info{Host: "github.com", Path: "example-user/example-repo"})
	if err != nil || got.Repo != "github.com/example-user/example-repo" {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestRepoFactsFailClosed(t *testing.T) {
	info := remote.Info{Host: "github.com", Path: "example-user/example-repo"}
	for name, r := range map[string]*scriptRunner{
		"gh fails":            {err: map[string]error{graphqlPrefix: errors.New("gh: exit 1: HTTP 502")}},
		"rate limited":        {err: map[string]error{graphqlPrefix: errors.New("gh: exit 1: API rate limit exceeded")}},
		"not json":            {out: map[string]string{graphqlPrefix: "<html>"}},
		"graphql errors":      {out: map[string]string{graphqlPrefix: `{"errors":[{"message":"x"}],"data":{"viewer":{"login":"u"},"repository":null}}`}},
		"repository null":     {out: map[string]string{graphqlPrefix: `{"data":{"viewer":{"login":"u"},"repository":null}}`}},
		"viewer login empty":  {out: map[string]string{graphqlPrefix: strings.Replace(ghOwnRepo, `"viewer":{"login":"example-user"}`, `"viewer":{"login":""}`, 1)}},
		"isFork missing":      {out: map[string]string{graphqlPrefix: strings.Replace(ghOwnRepo, `"isFork":false,`, ``, 1)}},
		"forks missing":       {out: map[string]string{graphqlPrefix: strings.Replace(ghOwnRepo, `,"forks":{"totalCount":0}`, ``, 1)}},
		"duplicate json keys": {out: map[string]string{graphqlPrefix: strings.Replace(ghOwnRepo, `"isFork":false,`, `"isFork":false,"isFork":true,`, 1)}},
	} {
		if _, err := newTestGatherer(r).Repo(context.Background(), info); err == nil {
			t.Errorf("%s: Repo succeeded, want an error", name)
		}
	}
}

func TestRepoFactsCacheTTLAndForget(t *testing.T) {
	r := &scriptRunner{out: map[string]string{graphqlPrefix: ghOwnRepo}}
	now := time.Unix(1000, 0)
	g := newTestGatherer(r)
	g.Now = func() time.Time { return now }
	info := remote.Info{Host: "github.com", Path: "example-user/example-repo"}
	for i := 0; i < 3; i++ {
		if _, err := g.Repo(context.Background(), info); err != nil {
			t.Fatal(err)
		}
	}
	if n := r.count(graphqlPrefix); n != 1 {
		t.Fatalf("%d API calls for 3 cached lookups, want 1", n)
	}
	now = now.Add(5*time.Minute + time.Second)
	if _, err := g.Repo(context.Background(), info); err != nil {
		t.Fatal(err)
	}
	if n := r.count(graphqlPrefix); n != 2 {
		t.Fatalf("%d API calls after TTL expiry, want 2", n)
	}
	g.Forget(info)
	if _, err := g.Repo(context.Background(), info); err != nil {
		t.Fatal(err)
	}
	if n := r.count(graphqlPrefix); n != 3 {
		t.Fatalf("%d API calls after Forget, want 3", n)
	}
}

// Reset (config reload) drops every cache: repository and branch facts and the
// forge detection.
func TestResetDropsEveryCache(t *testing.T) {
	r := gitlabRunner(glProject, `[]`)
	r.out["glab api --hostname=git.example.com projects/example-group%2Fexample-repo/repository/branches/main"] = `{"name":"main","protected":true}`
	g := newTestGatherer(r)
	info := remote.Info{Host: "git.example.com", Path: "example-group/example-repo"}
	lookup := func() {
		t.Helper()
		if _, err := g.Repo(context.Background(), info); err != nil {
			t.Fatal(err)
		}
		if _, err := g.Protected(context.Background(), info, "main"); err != nil {
			t.Fatal(err)
		}
	}
	lookup()
	lookup()
	const project, branch, probe = "glab api --hostname=git.example.com projects/example-group%2Fexample-repo", "glab api --hostname=git.example.com projects/example-group%2Fexample-repo/repository", "glab auth status"
	if r.count(project) != 2 || r.count(branch) != 1 || r.count(probe) != 1 {
		t.Fatalf("cached lookups asked again: project %d (2: repo and branch), branch %d, probe %d", r.count(project), r.count(branch), r.count(probe))
	}
	g.Reset()
	lookup()
	if r.count(project) != 4 || r.count(branch) != 2 || r.count(probe) != 2 {
		t.Fatalf("after Reset: project %d, branch %d, probe %d, want 4, 2, 2", r.count(project), r.count(branch), r.count(probe))
	}
}

func TestGitHubProtected(t *testing.T) {
	r := &scriptRunner{out: map[string]string{
		"gh api --hostname github.com repos/example-user/example-repo/branches/main":        `{"name":"main","protected":true}`,
		"gh api --hostname github.com repos/example-user/example-repo/branches/feature%2Fx": `{"name":"feature/x","protected":false}`,
	}, err: map[string]error{
		"gh api --hostname github.com repos/example-user/example-repo/branches/gone": errors.New("gh: exit 1: HTTP 404"),
	}}
	g := newTestGatherer(r)
	info := remote.Info{Host: "github.com", Path: "example-user/example-repo"}
	if p, err := g.Protected(context.Background(), info, "main"); err != nil || !p {
		t.Errorf("main: %v, %v", p, err)
	}
	if p, err := g.Protected(context.Background(), info, "feature/x"); err != nil || p {
		t.Errorf("feature/x: %v, %v", p, err)
	}
	if _, err := g.Protected(context.Background(), info, "gone"); err == nil {
		t.Error("a missing branch must be unknown (error), not false")
	}
	if _, err := g.Protected(context.Background(), info, ""); err == nil {
		t.Error("an empty branch must be an error")
	}
}

const glProject = `{"id":42,"path_with_namespace":"example-group/example-repo","namespace":{"full_path":"example-group"},"forked_from_project":null,"default_branch":"main","archived":false}`
const glFork = `{"id":43,"path_with_namespace":"example-user/example-repo","namespace":{"full_path":"example-user"},"forked_from_project":{"path_with_namespace":"example-group/example-repo"},"default_branch":"main","archived":false}`

// glab is called as `glab api --hostname=<host> <endpoint>` (GitLab.api), and the
// own-forks lookup goes by the numeric project id, so the keys follow that shape.
// The forks reply is answered for both project ids (42 upstream, 43 the fork).
func gitlabRunner(project, forks string) *scriptRunner {
	return &scriptRunner{out: map[string]string{
		"glab api --hostname=git.example.com user":                                  `{"username":"example-user"}`,
		"glab api --hostname=git.example.com projects/42/forks":                     forks,
		"glab api --hostname=git.example.com projects/43/forks":                     forks,
		"glab api --hostname=git.example.com projects/example-group%2Fexample-repo": project,
		"glab api --hostname=git.example.com projects/example-user%2Fexample-repo":  project,
		"glab auth status --hostname git.example.com":                               "",
	}, err: map[string]error{"gh auth status": errors.New("not logged in")}}
}

func TestGitLabRepoFacts(t *testing.T) {
	info := remote.Info{Host: "git.example.com", Path: "example-group/example-repo"}
	r := gitlabRunner(glProject, `[{"id":43}]`)
	got, err := newTestGatherer(r).Repo(context.Background(), info)
	if err != nil {
		t.Fatal(err)
	}
	want := RepoFacts{Host: "git.example.com", Repo: "git.example.com/example-group/example-repo", Owner: "example-group",
		Forge: "gitlab", HasOwnFork: true, DefaultBranch: "main"}
	if got != want {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

// A `null` forks reply is malformed, not "no fork": the facts are unknown.
func TestGitLabNullForksReplyIsAnError(t *testing.T) {
	info := remote.Info{Host: "git.example.com", Path: "example-group/example-repo"}
	if rf, err := newTestGatherer(gitlabRunner(glProject, `null`)).Repo(context.Background(), info); err == nil {
		t.Fatalf("null forks reply accepted: %+v", rf)
	}
}

func TestGitLabOwnFork(t *testing.T) {
	info := remote.Info{Host: "git.example.com", Path: "example-user/example-repo"}
	r := gitlabRunner(glFork, `[]`)
	got, err := newTestGatherer(r).Repo(context.Background(), info)
	if err != nil {
		t.Fatal(err)
	}
	if !got.IsFork || !got.OwnFork || got.Parent != "git.example.com/example-group/example-repo" || got.HasOwnFork {
		t.Errorf("got %+v", got)
	}
}

func TestGitLabProtected(t *testing.T) {
	r := &scriptRunner{out: map[string]string{
		"glab auth status --hostname git.example.com":                                                               "",
		"glab api --hostname=git.example.com projects/example-group%2Fexample-repo/repository/branches/feature%2Fx": `{"name":"feature/x","protected":true}`,
	}, err: map[string]error{"gh auth status": errors.New("not logged in")}}
	info := remote.Info{Host: "git.example.com", Path: "example-group/example-repo"}
	if p, err := newTestGatherer(r).Protected(context.Background(), info, "feature/x"); err != nil || !p {
		t.Errorf("got %v, %v", p, err)
	}
}

func TestForgeDetection(t *testing.T) {
	g := newTestGatherer(&scriptRunner{})
	if f, err := g.Forge(context.Background(), "github.com"); err != nil || f != "github" {
		t.Errorf("github.com: %q, %v (no probe needed)", f, err)
	}
	r := gitlabRunner(glProject, `[]`)
	g = newTestGatherer(r)
	if f, err := g.Forge(context.Background(), "git.example.com"); err != nil || f != "gitlab" {
		t.Errorf("gitlab host: %q, %v", f, err)
	}
	if _, err := g.Forge(context.Background(), "git.example.com"); err != nil || r.count("glab auth status") != 1 {
		t.Errorf("a successful detection must be cached (probes: %d)", r.count("glab auth status"))
	}
	r = &scriptRunner{err: map[string]error{"gh auth": errors.New("no"), "glab auth": errors.New("no")}}
	if _, err := newTestGatherer(r).Forge(context.Background(), "unknown.example.com"); err == nil {
		t.Error("a host with no authenticated CLI must fail")
	}
}

func TestGatherSerializesConcurrentCallsSafely(t *testing.T) {
	r := &scriptRunner{out: map[string]string{graphqlPrefix: ghOwnRepo}}
	g := newTestGatherer(r)
	info := remote.Info{Host: "github.com", Path: "example-user/example-repo"}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := g.Repo(context.Background(), info); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait() // run with -race
}

// A failed lookup is remembered as failed for FailTTL (default 60s): repeated
// lookups within it return the error without calling the forge; after it, or
// after Forget, the forge is asked again. A failure is never cached as success.
func TestFailedLookupsAreCachedAsFailures(t *testing.T) {
	const branchCall = "gh api --hostname github.com repos/example-user/example-repo/branches/main"
	r := &scriptRunner{err: map[string]error{
		graphqlPrefix: errors.New("gh: exit 1: HTTP 502"),
		branchCall:    errors.New("gh: exit 1: HTTP 502"),
	}}
	now := time.Unix(1000, 0)
	g := newTestGatherer(r)
	g.Now = func() time.Time { return now }
	info := remote.Info{Host: "github.com", Path: "example-user/example-repo"}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := g.Repo(ctx, info); err == nil || !strings.Contains(err.Error(), "502") {
			t.Fatalf("repo lookup %d: %v", i, err)
		}
		if _, err := g.Protected(ctx, info, "main"); err == nil || !strings.Contains(err.Error(), "502") {
			t.Fatalf("branch lookup %d: %v", i, err)
		}
	}
	if r.count(graphqlPrefix) != 1 || r.count(branchCall) != 1 {
		t.Fatalf("failures not cached: repo calls %d, branch calls %d", r.count(graphqlPrefix), r.count(branchCall))
	}
	// After the failure TTL the forge is asked again; now it answers, and the
	// answer is what is returned (the failure was never a cached success).
	now = now.Add(61 * time.Second)
	r.mu.Lock()
	r.err = nil
	r.out = map[string]string{graphqlPrefix: ghOwnRepo, branchCall: `{"name":"main","protected":true}`}
	r.mu.Unlock()
	if rf, err := g.Repo(ctx, info); err != nil || rf.Repo != "github.com/example-user/example-repo" {
		t.Fatalf("after the failure TTL: %+v, %v", rf, err)
	}
	if p, err := g.Protected(ctx, info, "main"); err != nil || !p {
		t.Fatalf("branch after the failure TTL: %v, %v", p, err)
	}
	if r.count(graphqlPrefix) != 2 || r.count(branchCall) != 2 {
		t.Fatalf("calls after TTL: repo %d, branch %d, want 2 and 2", r.count(graphqlPrefix), r.count(branchCall))
	}

	// Forget clears a remembered failure too.
	g2 := newTestGatherer(&scriptRunner{err: map[string]error{graphqlPrefix: errors.New("gh: exit 1: HTTP 502")}})
	r2 := g2.R.(*scriptRunner)
	g2.Now = func() time.Time { return now }
	_, _ = g2.Repo(ctx, info)
	_, _ = g2.Repo(ctx, info)
	g2.Forget(info)
	_, _ = g2.Repo(ctx, info)
	if n := r2.count(graphqlPrefix); n != 2 {
		t.Fatalf("Forget did not clear the failure: %d calls, want 2", n)
	}
}

// Uncached forge lookups draw from a token bucket (default 60 per minute,
// burst 20); an empty bucket fails the lookup without a forge call, and it
// refills with time. Cached hits are free.
func TestUncachedLookupsAreRateLimited(t *testing.T) {
	r := &scriptRunner{out: map[string]string{graphqlPrefix: ghOwnRepo}}
	now := time.Unix(1000, 0)
	g := newTestGatherer(r)
	g.Now = func() time.Time { return now }
	g.LookupsPerMinute, g.LookupBurst = 60, 3
	ctx := context.Background()
	info := func(i int) remote.Info {
		return remote.Info{Host: "github.com", Path: fmt.Sprintf("example-user/repo-%d", i)}
	}
	for i := 0; i < 3; i++ {
		if _, err := g.Repo(ctx, info(i)); err != nil {
			t.Fatalf("lookup %d within the burst: %v", i, err)
		}
	}
	// Cached hits do not consume tokens.
	for i := 0; i < 10; i++ {
		if _, err := g.Repo(ctx, info(0)); err != nil {
			t.Fatalf("cached hit %d: %v", i, err)
		}
	}
	if _, err := g.Repo(ctx, info(3)); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("over the budget: %v", err)
	}
	if n := r.count(graphqlPrefix); n != 3 {
		t.Fatalf("%d forge calls, want 3 (the refused lookup must not call the forge)", n)
	}
	// An exhausted budget is not a remembered failure: one second later one
	// token is back and the same repository is looked up.
	now = now.Add(time.Second)
	if _, err := g.Repo(ctx, info(3)); err != nil {
		t.Fatalf("after refill: %v", err)
	}
	if _, err := g.Repo(ctx, info(4)); err == nil {
		t.Fatal("the bucket refilled more than one token in one second")
	}
}

func TestDefaultLookupBudget(t *testing.T) {
	r := &scriptRunner{out: map[string]string{graphqlPrefix: ghOwnRepo}}
	now := time.Unix(1000, 0)
	g := newTestGatherer(r)
	g.Now = func() time.Time { return now }
	n := 0
	for i := 0; i < 100; i++ {
		if _, err := g.Repo(context.Background(), remote.Info{Host: "github.com", Path: fmt.Sprintf("example-user/r%d", i)}); err == nil {
			n++
		}
	}
	if n != 20 {
		t.Fatalf("%d lookups allowed at once, want the default burst 20", n)
	}
}

// Protected cache TTL expiry and Forget, with the real Gatherer.
func TestProtectedCacheTTLAndForget(t *testing.T) {
	const branchCall = "gh api --hostname github.com repos/example-user/example-repo/branches/main"
	r := &scriptRunner{out: map[string]string{branchCall: `{"name":"main","protected":true}`}}
	now := time.Unix(1000, 0)
	g := newTestGatherer(r)
	g.Now = func() time.Time { return now }
	info := remote.Info{Host: "github.com", Path: "example-user/example-repo"}
	ask := func() {
		t.Helper()
		if p, err := g.Protected(context.Background(), info, "main"); err != nil || !p {
			t.Fatalf("%v, %v", p, err)
		}
	}
	ask()
	ask()
	if n := r.count(branchCall); n != 1 {
		t.Fatalf("%d calls for a cached branch, want 1", n)
	}
	now = now.Add(5*time.Minute + time.Second)
	ask()
	if n := r.count(branchCall); n != 2 {
		t.Fatalf("%d calls after the TTL, want 2", n)
	}
	g.Forget(info)
	ask()
	if n := r.count(branchCall); n != 3 {
		t.Fatalf("%d calls after Forget, want 3", n)
	}
}

// A failed forge detection is not cached as a success: the next lookup probes again.
// exitErr is a real *exec.ExitError wrapped the way OSRunner.Output reports a failed CLI (its
// scrubbed stderr, with line breaks already turned into spaces, after the error).
func exitErr(t *testing.T, name, stderr string) error {
	t.Helper()
	err := exec.Command("false").Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("false: %v", err)
	}
	return fmt.Errorf("%s: %w: %s", name, ee, stderr)
}

func noLoginErrs(t *testing.T, host string) map[string]error {
	return map[string]error{
		"gh auth":   exitErr(t, "gh", "You are not logged into any accounts on "+host),
		"glab auth": exitErr(t, "glab", "ERROR     x "+host+" has not been authenticated with glab; run `glab auth login --hostname   "+host+"` to authenticate."),
	}
}

func TestForgeDetectionNoLoginOnlyWhenBothCLIsSaySo(t *testing.T) {
	const host = "unknown.example.com"
	if _, err := newTestGatherer(&scriptRunner{err: noLoginErrs(t, host)}).Forge(context.Background(), host); !errors.Is(err, ErrNoLogin) {
		t.Fatalf("no login: err = %v, want ErrNoLogin", err)
	}
	wrapped := noLoginErrs(t, host)
	wrapped["glab auth"] = exitErr(t, "glab", "ERROR x "+host+" has not been  authenticated with glab; run")
	if _, err := newTestGatherer(&scriptRunner{err: wrapped}).Forge(context.Background(), host); !errors.Is(err, ErrNoLogin) {
		t.Fatalf("glab message wrapped across lines: err = %v, want ErrNoLogin", err)
	}
	for name, errs := range map[string]map[string]error{
		"glab API error": {"gh auth": noLoginErrs(t, host)["gh auth"],
			"glab auth": exitErr(t, "glab", host+" x "+host+": API call failed: GET https://"+host+"/api/v4/user: 401 {error: invalid_token}")},
		"gh API error": {"gh auth": exitErr(t, "gh", "X Failed to log in to "+host+" using token (GH_TOKEN)"),
			"glab auth": noLoginErrs(t, host)["glab auth"]},
		"glab missing": {"gh auth": noLoginErrs(t, host)["gh auth"], "glab auth": fmt.Errorf("glab: %w", exec.ErrNotFound)},
		"message for another host": {"gh auth": exitErr(t, "gh", "You are not logged into any accounts on other.example.com"),
			"glab auth": noLoginErrs(t, host)["glab auth"]},
		"no exit status": {"gh auth": errors.New("You are not logged into any accounts on " + host),
			"glab auth": noLoginErrs(t, host)["glab auth"]},
	} {
		_, err := newTestGatherer(&scriptRunner{err: errs}).Forge(context.Background(), host)
		if err == nil || errors.Is(err, ErrNoLogin) {
			t.Errorf("%s: err = %v, want a detection error that is not ErrNoLogin", name, err)
		}
	}
}

func TestForgeDetectionDrawsFromTheLookupBudget(t *testing.T) {
	r := &scriptRunner{err: noLoginErrs(t, "h.example.test")}
	g := newTestGatherer(r)
	g.LookupBurst, g.LookupsPerMinute = 1, 1
	g.Now = func() time.Time { return time.Unix(1000, 0) }
	if _, err := g.Forge(context.Background(), "h.example.test"); !errors.Is(err, ErrNoLogin) {
		t.Fatalf("first: %v", err)
	}
	_, err := g.Forge(context.Background(), "other.example.test")
	if !errors.Is(err, errLookupBudget) || errors.Is(err, ErrNoLogin) {
		t.Fatalf("over budget: err = %v, want errLookupBudget", err)
	}
	if n := r.count("gh auth status --hostname other.example.test"); n != 0 {
		t.Fatalf("probed %d times over budget", n)
	}
	if _, err := g.Forge(context.Background(), "github.com"); err != nil {
		t.Fatalf("github.com needs no probe and no budget: %v", err)
	}
}

func TestForgeDetectionTellsNoLoginFromAnAbortedProbe(t *testing.T) {
	r := &scriptRunner{err: noLoginErrs(t, "git.example.com")}
	g := newTestGatherer(r)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := g.Forge(ctx, "git.example.com")
	if err == nil || errors.Is(err, ErrNoLogin) || !errors.Is(err, context.Canceled) {
		t.Fatalf("aborted probe: err = %v, want context.Canceled and not ErrNoLogin", err)
	}
	r.mu.Lock()
	r.err = map[string]error{"gh auth": errors.New("no")}
	r.out = map[string]string{"glab auth status --hostname git.example.com": ""}
	r.mu.Unlock()
	if f, err := g.Forge(context.Background(), "git.example.com"); err != nil || f != "gitlab" {
		t.Fatalf("an aborted probe must not be remembered: %q, %v", f, err)
	}
}

func TestFailedForgeDetectionIsNotCachedAsSuccess(t *testing.T) {
	r := &scriptRunner{err: map[string]error{"gh auth": errors.New("no"), "glab auth": errors.New("no")}}
	g := newTestGatherer(r)
	now := time.Unix(1000, 0)
	g.Now = func() time.Time { return now }
	if _, err := g.Forge(context.Background(), "git.example.com"); err == nil {
		t.Fatal("no login accepted")
	}
	r.mu.Lock()
	r.err = map[string]error{"gh auth": errors.New("no")}
	r.out = map[string]string{"glab auth status --hostname git.example.com": ""}
	r.mu.Unlock()
	now = now.Add(61 * time.Second)
	if f, err := g.Forge(context.Background(), "git.example.com"); err != nil || f != "gitlab" {
		t.Fatalf("after login: %q, %v", f, err)
	}
}

func TestForgeDetectionRemembersAHostWithoutLoginFor60Seconds(t *testing.T) {
	r := &scriptRunner{err: map[string]error{"gh auth": errors.New("no"), "glab auth": errors.New("no")}}
	g := newTestGatherer(r)
	now := time.Unix(1000, 0)
	g.Now = func() time.Time { return now }
	for range 5 {
		if _, err := g.Forge(context.Background(), "unknown.example.com"); err == nil {
			t.Fatal("a host with no authenticated CLI must fail")
		}
	}
	if gh, glab := r.count("gh auth status"), r.count("glab auth status"); gh != 1 || glab != 1 {
		t.Fatalf("probes: gh %d, glab %d, want one each", gh, glab)
	}
	now = now.Add(61 * time.Second)
	if _, err := g.Forge(context.Background(), "unknown.example.com"); err == nil {
		t.Fatal("must still fail")
	}
	if gh := r.count("gh auth status"); gh != 2 {
		t.Fatalf("no new probe after the negative cache expired: %d", gh)
	}
}

func failingForgeGatherer(t *testing.T, cap int) (*Gatherer, *time.Time) {
	t.Helper()
	old := maxCacheEntries
	maxCacheEntries = cap
	t.Cleanup(func() { maxCacheEntries = old })
	r := &scriptRunner{err: map[string]error{
		"gh auth status":   errors.New("exit 1"),
		"glab auth status": errors.New("exit 1"),
	}}
	g := newTestGatherer(r)
	now := time.Unix(1_700_000_000, 0)
	g.Now = func() time.Time { return now }
	return g, &now
}

func TestForgeNegativeCacheIsCappedAndEvictsTheOldest(t *testing.T) {
	g, now := failingForgeGatherer(t, 8)
	for i := 0; i < 20; i++ {
		*now = now.Add(time.Second)
		if _, err := g.Forge(context.Background(), fmt.Sprintf("h%02d.example.test", i)); err == nil {
			t.Fatal("want a failure")
		}
	}
	if len(g.fails) > 8 {
		t.Fatalf("negative cache has %d entries, cap is 8", len(g.fails))
	}
	if _, ok := g.fails["forge:h19.example.test"]; !ok {
		t.Fatal("newest entry was evicted")
	}
	if _, ok := g.fails["forge:h00.example.test"]; ok {
		t.Fatal("oldest entry was kept")
	}
}

func TestForgeNegativeCacheDropsExpiredEntriesOnPut(t *testing.T) {
	g, now := failingForgeGatherer(t, 4096)
	for i := 0; i < 5; i++ {
		if _, err := g.Forge(context.Background(), fmt.Sprintf("h%02d.example.test", i)); err == nil {
			t.Fatal("want a failure")
		}
	}
	*now = now.Add(2 * defaultFailTTL)
	if _, err := g.Forge(context.Background(), "fresh.example.test"); err == nil {
		t.Fatal("want a failure")
	}
	if len(g.fails) != 1 {
		t.Fatalf("expired entries kept: %d", len(g.fails))
	}
}
