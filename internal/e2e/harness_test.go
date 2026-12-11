// Package e2e runs the whole gatekeeper (app.RunWith) against real git repos,
// the real admin socket, the real MCP transport and the real approval page.
// Only the forges, the forge facts and the notifier are fakes; remotes are
// local bare repos reached through url.insteadOf in a test-controlled
// ~/.gitconfig.
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gopkg.in/yaml.v3"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/app"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

// TestMain lets git push to and fetch from the local bare repos.
func TestMain(m *testing.M) {
	// The helper children of the stdio upstream tests run no test setup at all.
	if os.Getenv("E2E_UPSTREAM_SLEEP") == "1" {
		runSleeper() // the grandchild: lives until killed; never returns
	}
	if os.Getenv("E2E_UPSTREAM_HELPER") == "1" {
		runStdioHelper() // serves one stdio MCP server and exits; never returns
	}
	restore := gitexec.AllowLocalTransportsForTesting()
	code := m.Run()
	restore()
	os.Exit(code)
}

const (
	examplePath = "../../examples/gatekeeper.yaml"
	forkURL     = "https://github.com/cwrau/proj.git"
	upstreamURL = "https://github.com/example-upstream-org/proj.git"
	exampleBase = "https://gate.example.com"
	waitFor     = 10 * time.Second
	headA       = "1111111111111111111111111111111111111111"
	headB       = "2222222222222222222222222222222222222222"
)

// world is one test's host: temp HOME, repos, config and captured logs.
type world struct {
	t                *testing.T
	root, home, proj string
	forkBare, upBare string
	markers          string
	cfgPath          string
	sessionsPath     string
	dbPath           string // default state_db: next to sessions_path
	auditPath        string
	socket           string
	notif            *recNotifier
	gh               *fakeForge
	facts            *e2eFacts
	logs             *syncBuf

	secretsMu sync.Mutex
	secrets   []string // must never show up in logs
}

func resolvedTemp(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func mustMkdir(t *testing.T, dir string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(dir, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
}

func mustWrite(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}

func gitEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			out = append(out, kv)
		}
	}
	return append(out, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
}

// sh is trusted setup git: no global config, no hooks of the test HOME.
func sh(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "core.hooksPath=/dev/null"}, args...)...)
	cmd.Env = gitEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// refOf returns the commit of ref in dir, or "" when it does not exist.
func refOf(t *testing.T, dir, ref string) string {
	t.Helper()
	cmd := exec.Command("git", "-C", dir, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	cmd.Env = gitEnv()
	out, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 1 {
		return ""
	}
	if err != nil {
		t.Fatalf("rev-parse %s: %v", ref, err)
	}
	return strings.TrimSpace(string(out))
}

// hostGit is git as the host user runs it (the test HOME's global config, hooks on):
// only for positive controls proving a trap is armed.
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

// The world's repositories as the forge reports them: proj under the example's
// own namespace is a fork of the upstream proj, which has that fork.
const (
	forkRepo     = "github.com/cwrau/proj"
	upstreamRepo = "github.com/example-upstream-org/proj"
)

// e2eFacts is the forge.FactSource of the world: fixed repository facts, and
// no branch protected on the forge (protected_fallback still covers main).
type e2eFacts struct {
	mu    sync.Mutex
	repos map[string]forge.RepoFacts
}

func newE2EFacts() *e2eFacts {
	return &e2eFacts{repos: map[string]forge.RepoFacts{
		forkRepo: {Host: "github.com", Repo: forkRepo, Owner: "cwrau", Forge: "github", IsFork: true,
			Parent: upstreamRepo, OwnFork: true, DefaultBranch: "main"},
		upstreamRepo: {Host: "github.com", Repo: upstreamRepo, Owner: "example-upstream-org", Forge: "github",
			HasOwnFork: true, DefaultBranch: "main"},
	}}
}

func (f *e2eFacts) Forge(_ context.Context, host string) (string, error) {
	if host != "github.com" {
		return "", errors.New("no authenticated gh or glab login for " + host)
	}
	return "github", nil
}

func (f *e2eFacts) Repo(_ context.Context, i remote.Info) (forge.RepoFacts, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rf, ok := f.repos[i.Host+"/"+i.Path]
	if !ok {
		return forge.RepoFacts{}, errors.New("repository not found")
	}
	return rf, nil
}

// Protected reports every branch unprotected; main and master are protected by
// the example's protected_fallback anyway.
func (f *e2eFacts) Protected(context.Context, remote.Info, string) (bool, error) {
	return false, nil
}

func (f *e2eFacts) Forget(remote.Info) {}

type cfgOverride func(m map[string]any)

func withTimeout(d string) cfgOverride {
	return func(m map[string]any) { m["approval"].(map[string]any)["timeout"] = d }
}

func newWorld(t *testing.T) *world {
	t.Helper()
	root := resolvedTemp(t)
	mustMkdir(t, root, 0o700)
	w := &world{
		t: t, root: root, home: filepath.Join(root, "home"), proj: filepath.Join(root, "work", "proj"),
		forkBare: filepath.Join(root, "remotes", "fork.git"), upBare: filepath.Join(root, "remotes", "up.git"),
		markers:      filepath.Join(root, "markers"),
		cfgPath:      filepath.Join(root, "etc", "gatekeeper.yaml"),
		sessionsPath: filepath.Join(root, "state", "sessions", "sessions.json"),
		dbPath:       filepath.Join(root, "state", "sessions", "gatekeeper.db"),
		auditPath:    filepath.Join(root, "state", "audit", "audit.jsonl"),
		socket:       filepath.Join(root, "run", "gatekeeper", "admin.sock"),
		notif:        &recNotifier{},
		gh:           newFakeForge(),
		facts:        newE2EFacts(),
	}
	// Registered first, so it runs after every server of the test has stopped.
	t.Cleanup(w.assertNoSecretsLogged)
	w.logs = captureLog(t)
	for _, d := range []string{w.home, w.proj, w.markers, filepath.Join(root, "remotes"), filepath.Join(root, "etc")} {
		mustMkdir(t, d, 0o755)
	}
	t.Setenv("HOME", w.home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(w.home, "xdg"))
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("GNUPGHOME", filepath.Join(w.home, "gnupg"))
	key := filepath.Join(w.home, "signkey")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "e2e", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	mustWrite(t, filepath.Join(w.home, ".gitconfig"), strings.Join([]string{
		"[user]", "\tname = Host User", "\temail = host@example.com", "\tsigningkey = " + key,
		"[gpg]", "\tformat = ssh",
		"[url \"" + w.forkBare + "\"]", "\tinsteadOf = " + forkURL,
		"[url \"" + w.upBare + "\"]", "\tinsteadOf = " + upstreamURL,
		// A host-global filter: armed only where attributes name it.
		"[filter \"e2e\"]", "\tclean = \"sh -c 'touch " + filepath.Join(w.markers, "filter") + "; cat'\"",
		"",
	}, "\n"), 0o644)

	sh(t, w.proj, "init", "-q", "-b", "main")
	sh(t, w.proj, "config", "user.name", "Agent")
	sh(t, w.proj, "config", "user.email", "agent@example.com")
	sh(t, w.proj, "remote", "add", "fork", forkURL)
	sh(t, w.proj, "remote", "add", "origin", upstreamURL)
	w.stage(t, "README", "hello\n")
	sh(t, w.proj, "commit", "-q", "-m", "chore: init")
	sh(t, root, "init", "-q", "--bare", "-b", "main", w.forkBare)
	sh(t, root, "init", "-q", "--bare", "-b", "main", w.upBare)
	w.writeConfig(t)
	return w
}

// writeConfig writes the example config with only the state paths (and the
// given overrides) changed; listen addresses are overridden at startup.
func (w *world) writeConfig(t *testing.T, overrides ...cfgOverride) {
	t.Helper()
	data, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	m["audit_path"] = w.auditPath
	m["sessions_path"] = w.sessionsPath
	m["listen"].(map[string]any)["admin_socket"] = w.socket
	for _, o := range overrides {
		o(m)
	}
	out, err := yaml.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, w.cfgPath, string(out), 0o600)
}

func (w *world) stage(t *testing.T, name, content string) {
	t.Helper()
	mustWrite(t, filepath.Join(w.proj, name), content, 0o644)
	sh(t, w.proj, "add", name)
}

// commit makes a trusted commit on the current branch and returns it.
func (w *world) commit(t *testing.T, name string) string {
	t.Helper()
	w.stage(t, name, name+"\n")
	sh(t, w.proj, "commit", "-q", "-m", "test: "+name)
	return sh(t, w.proj, "rev-parse", "HEAD")
}

func (w *world) remember(secret string) {
	w.secretsMu.Lock()
	defer w.secretsMu.Unlock()
	w.secrets = append(w.secrets, secret)
}

func (w *world) assertNoSecretsLogged() {
	out := w.logs.String()
	w.secretsMu.Lock()
	secrets := slices.Clone(w.secrets)
	w.secretsMu.Unlock()
	for _, n := range w.notif.all() {
		if n.URL != "" {
			secrets = append(secrets, n.URL, n.URL[strings.LastIndex(n.URL, "/")+1:])
		}
	}
	secrets = append(secrets, "Bearer", "Authorization")
	for _, s := range secrets {
		if strings.Contains(out, s) {
			w.t.Errorf("log output contains secret %q:\n%s", s, out)
		}
	}
}

// server is one running app.RunWith.
type server struct {
	addrs    app.Addrs
	cancel   context.CancelFunc
	done     chan error
	admin    *admin.Client
	reload   chan struct{}
	reloaded chan error
	stopped  bool
	notif    *recNotifier
}

type startOpt func(*app.Options)

func (w *world) options() app.Options {
	return app.Options{
		ConfigPath: w.cfgPath,
		Forges:     map[string]forge.Forge{"github": w.gh, "gitlab": w.gh},
		Facts:      w.facts,
		Notifier:   w.notif,
		Listen:     &app.Addrs{MCP: "127.0.0.1:0", Web: "127.0.0.1:0", AdminSocket: w.socket},
	}
}

// start runs the app and waits until it is ready; the test's cleanup stops it
// and requires a clean shutdown.
func (w *world) start(t *testing.T, opts ...startOpt) *server {
	t.Helper()
	s := &server{done: make(chan error, 1), reload: make(chan struct{}), reloaded: make(chan error, 1), notif: w.notif}
	o := w.options()
	o.Reload = s.reload
	o.Reloaded = func(err error) { s.reloaded <- err }
	ready := make(chan app.Addrs, 1)
	o.Ready = func(a app.Addrs) { ready <- a }
	for _, f := range opts {
		f(&o)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	go func() { s.done <- app.RunWith(ctx, o) }()
	select {
	case s.addrs = <-ready:
	case err := <-s.done:
		cancel()
		t.Fatalf("server did not start: %v", err)
	case <-time.After(waitFor):
		cancel()
		t.Fatal("server not ready in time")
	}
	s.admin = admin.NewUnixClient(s.addrs.AdminSocket)
	t.Cleanup(func() {
		if !s.stopped {
			if err := s.stop(); err != nil {
				t.Errorf("shutdown: %v", err)
			}
		}
	})
	return s
}

// stop cancels the server and waits for Run to return.
func (s *server) stop() error {
	s.stopped = true
	s.cancel()
	select {
	case err := <-s.done:
		return err
	case <-time.After(waitFor + 5*time.Second):
		return errors.New("Run did not return after cancel")
	}
}

// triggerReload sends the reload signal and returns the reload's result.
func (s *server) triggerReload(t *testing.T) error {
	t.Helper()
	select {
	case s.reload <- struct{}{}:
	case <-time.After(waitFor):
		t.Fatal("reload not accepted")
	}
	select {
	case err := <-s.reloaded:
		return err
	case <-time.After(waitFor):
		t.Fatal("reload did not finish")
		return nil
	}
}

func (w *world) register(t *testing.T, s *server, label string, pm ...session.PathPair) admin.RegisterResponse {
	t.Helper()
	if len(pm) == 0 {
		pm = []session.PathPair{{Container: "/workspace", Host: w.proj}}
	}
	resp, err := s.admin.Register(admin.RegisterRequest{Label: label, PathMap: pm})
	if err != nil {
		t.Fatalf("register %s: %v", label, err)
	}
	w.remember(resp.Token)
	return resp
}

type bearer struct {
	token string
	base  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

func (s *server) mcpURL() string { return "http://" + s.addrs.MCP + "/" }

// connect opens an MCP client session with the bearer token.
func connect(t *testing.T, s *server, token string) *mcp.ClientSession {
	t.Helper()
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	ct := &mcp.StreamableClientTransport{Endpoint: s.mcpURL(), HTTPClient: &http.Client{Transport: bearer{token, tr}}}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "0"}, nil).Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

type callResult struct {
	res *mcp.CallToolResult
	err error
}

// callAsync calls a tool in the background (no test calls in the goroutine).
func callAsync(cs *mcp.ClientSession, name string, args map[string]any) <-chan callResult {
	ch := make(chan callResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), waitFor+10*time.Second)
		defer cancel()
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		ch <- callResult{res, err}
	}()
	return ch
}

func await(t *testing.T, ch <-chan callResult) callResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(waitFor + 5*time.Second):
		t.Fatal("tool call did not return")
		return callResult{}
	}
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	r := await(t, callAsync(cs, name, args))
	if r.err != nil {
		t.Fatalf("%s: %v", name, r.err)
	}
	return r.res
}

func textOf(res *mcp.CallToolResult) string {
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String()
}

// mustSucceed requires a successful tool result and returns its output.
func mustSucceed(t *testing.T, res *mcp.CallToolResult) gate.Output {
	t.Helper()
	if res.IsError {
		t.Fatalf("tool failed: %s", textOf(res))
	}
	var out gate.Output
	if err := json.Unmarshal([]byte(textOf(res)), &out); err != nil {
		t.Fatalf("tool output %q: %v", textOf(res), err)
	}
	if out.ExitCode != 0 {
		t.Fatalf("exit code %d: %+v", out.ExitCode, out)
	}
	return out
}

// mustFail requires an error result containing want and free of host paths.
func (w *world) mustFail(t *testing.T, res *mcp.CallToolResult, want string) string {
	t.Helper()
	text := textOf(res)
	if !res.IsError || !strings.Contains(text, want) {
		t.Fatalf("want error containing %q, got IsError=%v %q", want, res.IsError, text)
	}
	w.assertPathFree(t, text)
	return text
}

func (w *world) assertPathFree(t *testing.T, s string) {
	t.Helper()
	for _, p := range []string{w.root, w.home, os.TempDir()} {
		if strings.Contains(s, p) {
			t.Fatalf("host path %q leaked to the agent: %q", p, s)
		}
	}
}

func commitArgs(msg string) map[string]any {
	return map[string]any{"repo_path": "/workspace", "message": msg}
}

func pushArgs(remoteName, branch string) map[string]any {
	return map[string]any{"repo_path": "/workspace", "remote": remoteName, "branch": branch}
}

func mergeArgs(n int) map[string]any {
	return map[string]any{"repo_path": "/workspace", "remote": "fork", "number": n, "method": "squash"}
}

// rawPost sends one MCP tools/list request with the given headers.
func rawPost(t *testing.T, s *server, hdr map[string]string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, s.mcpURL(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode
}

// pageURL maps the notified approval URL onto the approval listener.
func (s *server) pageURL(t *testing.T, notified string) string {
	t.Helper()
	u, err := url.Parse(notified)
	if err != nil || !strings.HasPrefix(notified, exampleBase+"/a/") {
		t.Fatalf("approval URL %q: %v", notified, err)
	}
	return "http://" + s.addrs.Web + u.Path
}

func httpDo(t *testing.T, method, u, ctype, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, u, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if method == http.MethodPost {
		req.Header.Set("Origin", "http://"+req.URL.Host)
	}
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

func (s *server) decidePage(t *testing.T, notified, decision string) {
	t.Helper()
	code, body := httpDo(t, http.MethodPost, s.pageURL(t, notified), "application/x-www-form-urlencoded", "decision="+decision)
	want := map[string]string{"approve": "approved", "deny": "denied"}[decision]
	if code != http.StatusOK || !strings.Contains(body, want) {
		t.Fatalf("POST %s = %d %q", decision, code, body)
	}
}

// pendingOne waits until exactly one approval is pending and returns it.
func (s *server) pendingOne(t *testing.T) admin.PendingView {
	t.Helper()
	deadline := time.Now().Add(waitFor)
	for {
		l, err := s.admin.Pending()
		if err != nil {
			t.Fatal(err)
		}
		if len(l) == 1 {
			return l[0]
		}
		if len(l) > 1 || time.Now().After(deadline) {
			t.Fatalf("pending = %+v, want exactly one", l)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (w *world) records(t *testing.T) []audit.Record {
	t.Helper()
	f, err := os.Open(w.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []audit.Record
	sc := bufio.NewScanner(f)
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

// decisions returns phase/decision pairs of tool's audit records in order.
func (w *world) decisions(t *testing.T, tool string) []string {
	t.Helper()
	var out []string
	for _, r := range w.records(t) {
		if r.Tool == tool {
			out = append(out, r.Phase+"/"+r.Decision)
		}
	}
	return out
}

func (w *world) lastRecord(t *testing.T, tool string) audit.Record {
	t.Helper()
	recs := w.records(t)
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].Tool == tool {
			return recs[i]
		}
	}
	t.Fatalf("no audit record of %s", tool)
	return audit.Record{}
}

type recNotifier struct {
	mu   sync.Mutex
	list []approval.Notification
}

func (r *recNotifier) Notify(_ context.Context, n approval.Notification) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.list = append(r.list, n)
	return nil
}

func (r *recNotifier) all() []approval.Notification {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.list)
}

func (r *recNotifier) byKind(kind string) []approval.Notification {
	var out []approval.Notification
	for _, n := range r.all() {
		if n.Kind == kind {
			out = append(out, n)
		}
	}
	return out
}

// wait returns the kind's notifications once there are at least n of them.
func (r *recNotifier) wait(t *testing.T, kind string, n int) []approval.Notification {
	t.Helper()
	deadline := time.Now().Add(waitFor)
	for {
		got := r.byKind(kind)
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d %s notifications, want %d: %+v", len(got), kind, n, r.all())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

type fakeForge struct {
	mu        sync.Mutex
	review    forge.Review
	merged    []string
	block     bool          // Merge waits for release or its ctx
	release   chan struct{} // closing it lets a blocked Merge succeed
	linger    time.Duration // a canceled blocked Merge returns only after this
	started   chan struct{}
	mergeErrs []error
	// hold, if set, makes the next Approvals call signal held and wait for it to be closed.
	hold chan struct{}
	held chan struct{}
}

func newFakeForge() *fakeForge {
	return &fakeForge{
		review:  forge.Review{Author: "alice", Self: "me", HeadSHA: headA},
		started: make(chan struct{}, 8),
		release: make(chan struct{}),
		held:    make(chan struct{}, 1),
	}
}

func (f *fakeForge) set(fn func(r *forge.Review)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(&f.review)
}

func (f *fakeForge) Create(context.Context, remote.Info, string, string, string, string, bool) (string, error) {
	return "https://github.com/cwrau/proj/pull/1", nil
}

func (f *fakeForge) Comment(context.Context, remote.Info, int, string) error { return nil }

func (f *fakeForge) Approvals(_ context.Context, repo remote.Info, _ int) (forge.Review, error) {
	f.mu.Lock()
	hold := f.hold
	f.hold = nil
	f.mu.Unlock()
	if hold != nil {
		f.held <- struct{}{}
		<-hold
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if repo.Host != "github.com" || repo.Path != "cwrau/proj" {
		return forge.Review{}, errors.New("unexpected repo " + repo.Host + "/" + repo.Path)
	}
	r := f.review
	r.Approvers = slices.Clone(f.review.Approvers)
	return r, nil
}

// Merge records the pinned head; with block set it waits for ctx and records its error.
func (f *fakeForge) Merge(ctx context.Context, _ remote.Info, _ int, sha, method string) (string, error) {
	f.mu.Lock()
	f.merged = append(f.merged, sha+" "+method)
	block := f.block
	f.mu.Unlock()
	if block {
		f.started <- struct{}{}
		select {
		case <-f.release:
			return "merged", nil
		case <-ctx.Done():
		}
		f.mu.Lock()
		f.mergeErrs = append(f.mergeErrs, ctx.Err())
		linger := f.linger
		f.mu.Unlock()
		time.Sleep(linger)
		return "", ctx.Err()
	}
	return "merged", nil
}

func (f *fakeForge) mergedList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.merged)
}

// captureLog routes slog to a buffer for the test (e2e tests never run in parallel).
func captureLog(t *testing.T) *syncBuf {
	t.Helper()
	buf := &syncBuf{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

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

// dialFails reports whether nothing accepts TCP connections at addr.
func dialFails(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		c.Close()
		return false
	}
	return true
}

func toolCall(name string, args map[string]any) *mcp.CallToolParams {
	return &mcp.CallToolParams{Name: name, Arguments: args}
}

func (s *server) decideID(id string, approve bool) error {
	deadline := time.Now().Add(waitFor)
	for {
		for _, n := range s.notif.byKind("approval") {
			if n.ID != id {
				continue
			}
			u, err := url.Parse(n.URL)
			if err != nil {
				return err
			}
			decision := "deny"
			if approve {
				decision = "approve"
			}
			target := "http://" + s.addrs.Web + u.Path
			req, err := http.NewRequest(http.MethodPost, target, strings.NewReader("decision="+decision))
			if err != nil {
				return err
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", "http://"+s.addrs.Web)
			tr := &http.Transport{}
			defer tr.CloseIdleConnections()
			resp, err := (&http.Client{Transport: tr}).Do(req)
			if err != nil {
				return err
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("decide %s: %d %q", id, resp.StatusCode, body)
			}
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no approval notification for %s", id)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
