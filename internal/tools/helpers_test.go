package tools

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/signer"
)

// TestMain lets real-git tests push to and fetch from local bare repos.
func TestMain(m *testing.M) {
	if os.Getenv(helperModeEnv) == "1" {
		exe, _ := os.Executable()
		os.Exit(signer.RunHelper(signer.HelperEnv{Args: os.Args[1:], Environ: os.Environ(), Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Self: exe}))
	}
	restore := gitexec.AllowLocalTransportsForTesting()
	code := m.Run()
	restore()
	os.Exit(code)
}

const (
	headA = "1111111111111111111111111111111111111111"
	headB = "2222222222222222222222222222222222222222"
)

// syncBuf is a goroutine-safe log sink.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// captureLog routes slog to a buffer for the test (tools tests are not parallel).
func captureLog(t *testing.T) *syncBuf {
	t.Helper()
	buf := &syncBuf{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

type memNotifier struct {
	mu   sync.Mutex
	list []approval.Notification
}

func (n *memNotifier) Notify(_ context.Context, x approval.Notification) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.list = append(n.list, x)
	return nil
}

func (n *memNotifier) byKind(kind string) []approval.Notification {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []approval.Notification
	for _, x := range n.list {
		if x.Kind == kind {
			out = append(out, x)
		}
	}
	return out
}

type fakeForge struct {
	mu            sync.Mutex
	review        forge.Review
	reviewErr     error
	headAfter     string // HeadSHA reported from call moveAt on (default 2)
	moveAt        int
	approvalCalls int
	merged        []string
	created       []string
	commented     []string
}

func (f *fakeForge) Create(_ context.Context, r remote.Info, title, body, base, head string, draft bool) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, r.Host+"/"+r.Path+" "+base+" "+head+" "+title)
	return "https://x/pr/1", nil
}

func (f *fakeForge) Comment(_ context.Context, r remote.Info, n int, body string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commented = append(f.commented, body)
	return nil
}

func (f *fakeForge) Approvals(context.Context, remote.Info, int) (forge.Review, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.approvalCalls++
	rv := f.review
	rv.Approvers = append([]string(nil), f.review.Approvers...)
	moveAt := f.moveAt
	if moveAt == 0 {
		moveAt = 2
	}
	if f.approvalCalls >= moveAt && f.headAfter != "" {
		rv.HeadSHA = f.headAfter
	}
	return rv, f.reviewErr
}

func (f *fakeForge) Merge(_ context.Context, r remote.Info, n int, sha, method string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.merged = append(f.merged, sha+" "+method)
	return "merged", nil
}

func (f *fakeForge) state() (merged, created, commented []string, calls int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.merged...), append([]string(nil), f.created...), append([]string(nil), f.commented...), f.approvalCalls
}

// countingRunner counts every git invocation that goes through gitexec; before
// and after, if set, run around each invocation with its git subcommand.
type countingRunner struct {
	n      atomic.Int32
	mu     sync.Mutex
	before func(sub string)
	after  func(sub string)
	subs   []string
	argv   [][]string
}

func (c *countingRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) (gitexec.Result, error) {
	c.n.Add(1)
	sub := subcommand(args)
	c.mu.Lock()
	c.subs = append(c.subs, sub)
	c.argv = append(c.argv, append([]string(nil), args...))
	before, after := c.before, c.after
	c.mu.Unlock()
	if before != nil {
		before(sub)
	}
	res, err := gitexec.OSRunner{}.Run(ctx, dir, env, name, args...)
	if after != nil {
		after(sub)
	}
	return res, err
}

// argsOf returns the full argument lists of every invocation of sub.
func (c *countingRunner) argsOf(sub string) [][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out [][]string
	for i, s := range c.subs {
		if s == sub {
			out = append(out, c.argv[i])
		}
	}
	return out
}

func (c *countingRunner) subcommands() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.subs...)
}

// subcommand returns the first argument after gitexec's "-c k=v" safety prefix
// and after a prlimit wrapper's "--fsize=N ... -- git" prefix.
func subcommand(args []string) string {
	if i := slices.Index(args, "--"); i > 0 && i+2 < len(args) && strings.HasPrefix(args[0], "--fsize=") && args[i+1] == "git" {
		args = args[i+2:]
	}
	for i := 0; i < len(args); i++ {
		if args[i] == "-c" {
			i++
			continue
		}
		return args[i]
	}
	return ""
}

type fixture struct {
	tamperMu sync.Mutex
	tampers  []string // OnTamper reasons
	deps     *Deps
	cfg      *policy.Config
	sess     session.Session
	root     string
	hostDir  string
	home     string
	bare     string
	upBare   string
	forge    *fakeForge
	facts    *fakeFacts
	runner   *countingRunner
	mgr      *approval.Manager
	notif    *memNotifier
	auditP   string
}

func gitEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			out = append(out, kv)
		}
	}
	return append(out, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Setup", "GIT_AUTHOR_EMAIL=setup@example.com", "GIT_COMMITTER_NAME=Setup", "GIT_COMMITTER_EMAIL=setup@example.com")
}

// sh is the trusted setup git: it never reads a global config (its identity comes from the
// environment) and fails the test on error.
func sh(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = gitEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// execGit returns trimmed stdout only, and "" on error.
func execGit(dir string, args ...string) string {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = gitEnv()
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// hostGit is plain host git as a user would run it (global config from the test
// HOME, hooks enabled): used only for positive controls.
func hostGit(dir string, args ...string) *exec.Cmd {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			env = append(env, kv)
		}
	}
	cmd.Env = env
	return cmd
}

func mustWrite(t *testing.T, path, data string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), perm); err != nil {
		t.Fatal(err)
	}
}

func resolvedTemp(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

const yamlHeader = `
listen:
  mcp: 0.0.0.0:1
  approval: 127.0.0.1:2
  admin_socket: /x
approval:
  base_url: https://g
audit_path: /a
sessions_path: /s
version: 2
`

// rulesFrom loads v2 rule list items (the YAML under rules:) as compiled rules.
func rulesFrom(t *testing.T, items string) []policy.Rule {
	t.Helper()
	p := filepath.Join(t.TempDir(), "rules.yaml")
	mustWrite(t, p, yamlHeader+"rules:\n"+items, 0o600)
	cfg, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Rules
}

// prependRules puts v2 rule list items before the fixture's rules.
func (f *fixture) prependRules(t *testing.T, items string) {
	t.Helper()
	f.cfg.Rules = append(rulesFrom(t, items), f.cfg.Rules...)
}

const yamlCfg = yamlHeader + `rules:
  - name: commits
    tier: 0
    match:
      tools:
        git_commit: {}
  - name: fetch
    tier: 0
    match:
      tools:
        git_fetch:
          facts:
            repo: 'example\.test/(me|up)/[^/]+'
  - name: force pushes need a human
    tier: 2
    match:
      tools:
        git_push:
          args: {force: true}
          facts:
            repo: 'example\.test/(me|up)/[^/]+'
  - name: protected branches need a human
    tier: 2
    match:
      tools:
        git_push:
          facts:
            protected: true
            repo: 'example\.test/(me|up)/[^/]+'
  - name: our fork
    tier: 1
    match:
      tools:
        git_push:
          facts:
            own_fork: true
            protected: false
            repo: 'example\.test/me/[^/]+'
  - name: upstream with our own fork
    tier: deny
    match:
      tools:
        git_push:
          facts:
            has_own_fork: true
            repo: 'example\.test/up/[^/]+'
  - name: upstream without a fork of ours
    tier: 2
    match:
      tools:
        git_push:
          facts:
            has_own_fork: false
            repo: 'example\.test/up/[^/]+'
  - name: pull requests
    tier: 1
    match:
      tools:
        'pr_(create|comment)':
          facts:
            repo: 'example\.test/(me|up)/[^/]+'
  - name: merges
    tier: 2
    match:
      tools:
        pr_merge:
          facts:
            repo: 'example\.test/(me|up)/[^/]+'
`

// The fixture's repositories as the forge reports them.
const (
	forkRepo     = "example.test/me/proj"
	upstreamRepo = "example.test/up/proj"
)

func fixtureRepos() map[string]forge.RepoFacts {
	return map[string]forge.RepoFacts{
		forkRepo: {Host: "example.test", Repo: forkRepo, Owner: "me", Forge: "github", IsFork: true,
			Parent: upstreamRepo, OwnFork: true, DefaultBranch: "main"},
		upstreamRepo: {Host: "example.test", Repo: upstreamRepo, Owner: "up", Forge: "github",
			HasOwnFork: true, DefaultBranch: "main"},
	}
}

// fakeFacts is a forge.FactSource with fixed answers; calls are counted so
// tests can see what was (not) asked.
type fakeFacts struct {
	mu         sync.Mutex
	forge      string
	forgeErr   error
	repos      map[string]forge.RepoFacts // key host/path
	repoErr    error
	protected  map[string]bool // key host/path#branch
	protErr    error
	repoCalls  int
	forgeCalls int
	forgot     []string
}

func newFakeFacts() *fakeFacts {
	return &fakeFacts{forge: "github", repos: map[string]forge.RepoFacts{}, protected: map[string]bool{}}
}

func (f *fakeFacts) Forge(context.Context, string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forgeCalls++
	if f.forgeErr != nil {
		return "", f.forgeErr
	}
	return f.forge, nil
}

func (f *fakeFacts) forgeDetections() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.forgeCalls
}

func (f *fakeFacts) Repo(_ context.Context, i remote.Info) (forge.RepoFacts, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.repoCalls++
	if f.repoErr != nil {
		return forge.RepoFacts{}, f.repoErr
	}
	rf, ok := f.repos[i.Host+"/"+i.Path]
	if !ok {
		return forge.RepoFacts{}, errors.New("unknown repo")
	}
	return rf, nil
}

func (f *fakeFacts) Protected(_ context.Context, i remote.Info, b string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.protErr != nil {
		return false, f.protErr
	}
	// A branch without an entry is one the forge reports unprotected; protErr
	// makes every lookup fail.
	return f.protected[i.Host+"/"+i.Path+"#"+b], nil
}

func (f *fakeFacts) Forget(i remote.Info) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forgot = append(f.forgot, i.Host+"/"+i.Path)
}

// set changes the facts under the lock (tests change them while a call waits).
func (f *fakeFacts) set(fn func(*fakeFacts)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeFacts) state() (repoCalls int, forgot []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.repoCalls, append([]string(nil), f.forgot...)
}

// globalConfig is the host user's ~/.gitconfig: it rewrites the fixture's
// remote URLs to local bare repos.
func (f *fixture) globalConfig(extra string) string {
	return "[user]\n\tname = Host\n\temail = host@example.com\n" +
		"[url \"" + f.bare + "\"]\n\tinsteadOf = https://example.test/me/proj.git\n" +
		"[url \"" + f.upBare + "\"]\n\tinsteadOf = https://example.test/up/proj.git\n" + extra
}

func (f *fixture) writeGlobalConfig(t *testing.T, extra string) {
	t.Helper()
	mustWrite(t, filepath.Join(f.home, ".gitconfig"), f.globalConfig(extra), 0o644)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := resolvedTemp(t)
	f := &fixture{root: root, hostDir: filepath.Join(root, "proj"), bare: filepath.Join(root, "home", "bare.git"),
		upBare: filepath.Join(root, "up.git"), home: filepath.Join(root, "home")}
	if err := os.MkdirAll(f.hostDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sh(t, f.hostDir, "init", "-q", "-b", "main")
	sh(t, f.hostDir, "remote", "add", "fork", "https://example.test/me/proj.git")
	sh(t, f.hostDir, "remote", "add", "origin", "https://example.test/up/proj.git")
	sh(t, root, "init", "-q", "--bare", "-b", "main", f.bare)
	sh(t, root, "init", "-q", "--bare", "-b", "main", f.upBare)

	t.Setenv("HOME", f.home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(f.home, "xdg"))
	f.writeGlobalConfig(t, "")

	cfgPath := filepath.Join(root, "c.yaml")
	mustWrite(t, cfgPath, yamlCfg, 0o600)
	cfg, err := policy.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg = cfg
	f.notif = &memNotifier{}
	f.mgr = approval.NewManager(5*time.Second, "https://g", f.notif)
	f.auditP = filepath.Join(root, "audit", "audit.jsonl")
	al, err := audit.Open(f.auditP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := al.Close(); err != nil {
			t.Error(err)
		}
	})
	f.forge = &fakeForge{review: forge.Review{Author: "alice", Self: "me", HeadSHA: headA, Approvers: []string{"bob"}}}
	f.facts = newFakeFacts()
	f.facts.repos = fixtureRepos()
	f.runner = &countingRunner{}
	g := &gate.Gate{Policy: func() *policy.Config { return cfg }, Approval: f.mgr, Notifier: f.notif, Audit: al}
	f.deps = &Deps{
		Gate: g, Policy: func() *policy.Config { return cfg }, Git: f.runner,
		Forges: map[string]forge.Forge{"github": f.forge}, Facts: f.facts, Sign: false,
		OnTamper: func(sess session.Session, reason string) {
			f.tamperMu.Lock()
			defer f.tamperMu.Unlock()
			if sess.ID != f.sess.ID {
				reason = "wrong session " + sess.ID + ": " + reason
			}
			f.tampers = append(f.tampers, reason)
		},
	}
	f.sess = session.Session{ID: "s1", Label: "lab", PathMap: []session.PathPair{{Container: "/workspace", Host: f.hostDir}}}
	return f
}

func (f *fixture) stageFile(t *testing.T, name string) {
	t.Helper()
	mustWrite(t, filepath.Join(f.hostDir, name), name, 0o644)
	sh(t, f.hostDir, "add", name)
}

// commitOnBranch makes a trusted commit and switches to branch (created if needed).
func (f *fixture) commitOnBranch(t *testing.T, branch string) string {
	t.Helper()
	f.stageFile(t, "init-"+strings.ReplaceAll(branch, "/", "_"))
	sh(t, f.hostDir, "commit", "-q", "-m", "init")
	if branch != "main" {
		sh(t, f.hostDir, "switch", "-q", "-c", branch)
	}
	return sh(t, f.hostDir, "rev-parse", "HEAD")
}

// approvalIDs waits for at least n approval notifications and returns their IDs.
func (f *fixture) approvalIDs(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		list := f.notif.byKind("approval")
		if len(list) >= n {
			var ids []string
			for _, x := range list {
				ids = append(ids, x.ID)
			}
			return ids
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d approval notifications, want %d", len(list), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (f *fixture) approvalID(t *testing.T) string {
	t.Helper()
	return f.approvalIDs(t, 1)[0]
}

func (f *fixture) records(t *testing.T) []audit.Record {
	t.Helper()
	fh, err := os.Open(f.auditP)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	var out []audit.Record
	sc := bufio.NewScanner(fh)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var r audit.Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// lastRecord returns the last audit record of tool.
func (f *fixture) lastRecord(t *testing.T, tool string) audit.Record {
	t.Helper()
	recs := f.records(t)
	for _, rec := range slices.Backward(recs) {
		if rec.Tool == tool {
			return rec
		}
	}
	t.Fatalf("no audit record for %s in %+v", tool, recs)
	return audit.Record{}
}

// assertDeniedAudit checks the last record of tool is a denial whose error contains want.
func (f *fixture) assertDeniedAudit(t *testing.T, tool, want string) audit.Record {
	t.Helper()
	r := f.lastRecord(t, tool)
	if r.Phase != "decision" || r.Decision != "denied" || r.SessionID != f.sess.ID || !strings.Contains(r.Error, want) {
		t.Fatalf("audit record = %+v, want denied with %q", r, want)
	}
	return r
}

// assertPathFree fails if s contains any host temp-dir or home prefix.
func (f *fixture) assertPathFree(t *testing.T, s string) {
	t.Helper()
	if strings.Contains(s, "~/") {
		t.Fatalf("home-relative path leaked to the agent: %q", s)
	}
	forbidden := []string{os.TempDir(), f.root, f.hostDir, f.home}
	if r, err := filepath.EvalSymlinks(os.TempDir()); err == nil {
		forbidden = append(forbidden, r)
	}
	for _, p := range forbidden {
		if p != "" && p != "/" && strings.Contains(s, p) {
			t.Fatalf("host path %q leaked to the agent: %q", p, s)
		}
	}
}

func (f *fixture) assertErrPathFree(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error")
	}
	f.assertPathFree(t, err.Error())
}

func (f *fixture) assertOutPathFree(t *testing.T, out gate.Output) {
	t.Helper()
	f.assertPathFree(t, out.Stdout)
	f.assertPathFree(t, out.Stderr)
}

func (f *fixture) tamperReasons() []string {
	f.tamperMu.Lock()
	defer f.tamperMu.Unlock()
	return append([]string(nil), f.tampers...)
}

func (f *fixture) countTampers() int { return len(f.tamperReasons()) }

// toolRecords returns all audit records of tool in order.
func (f *fixture) toolRecords(t *testing.T, tool string) []audit.Record {
	t.Helper()
	var out []audit.Record
	for _, r := range f.records(t) {
		if r.Tool == tool {
			out = append(out, r)
		}
	}
	return out
}

// assertTamperHandled checks that exactly one tampering of tool was handled since
// OnTamper had been called `before` times: the last audit record of tool is the
// tamper-detected alert, OnTamper ran once for this session, the gate sent no
// alert of its own (OnTamper is set and alerts itself), and nothing of it names
// a host path.
func (f *fixture) assertTamperHandled(t *testing.T, tool string, before int) {
	t.Helper()
	reasons := f.tamperReasons()
	if len(reasons) != before+1 {
		t.Fatalf("OnTamper calls = %q, want exactly one more than %d", reasons, before)
	}
	reason := reasons[before]
	if !strings.HasPrefix(reason, tool+": ") || !strings.Contains(reason, "tampering") {
		t.Fatalf("OnTamper reason = %q", reason)
	}
	f.assertPathFree(t, reason)
	r := f.lastRecord(t, tool)
	if r.Phase != "alert" || r.Decision != "tamper-detected" || r.SessionID != f.sess.ID || r.Error != reason {
		t.Fatalf("tamper audit = %+v", r)
	}
	time.Sleep(20 * time.Millisecond) // a gate alert would show up by now
	if alerts := f.notif.byKind("alert"); len(alerts) != 0 {
		t.Fatalf("gate alerted although OnTamper is set: %+v", alerts)
	}
}
