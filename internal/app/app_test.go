package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

func privateDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func configYAML(dir string) string {
	return `
listen:
  mcp: 127.0.0.1:1
  approval: 127.0.0.1:2
  admin_socket: ` + filepath.Join(dir, "run", "admin.sock") + `
approval:
  base_url: https://g
audit_path: ` + filepath.Join(dir, "state", "audit.jsonl") + `
sessions_path: ` + filepath.Join(dir, "state", "sessions.json") + `
version: 2
rules:
  - tier: 0
    match:
      tools:
        git_commit: {}
`
}

// rule is one more v2 rule item for configYAML's rules list.
func rule(tool, tier string) string {
	return "  - tier: " + tier + "\n    match:\n      tools:\n        " + tool + ": {}\n"
}

// resetFacts is a forge.FactSource that knows nothing and counts Reset calls.
type resetFacts struct{ resets atomic.Int32 }

func (*resetFacts) Forge(context.Context, string) (string, error) {
	return "", errors.New("no forge")
}

func (*resetFacts) Repo(context.Context, remote.Info) (forge.RepoFacts, error) {
	return forge.RepoFacts{}, errors.New("no facts")
}

func (*resetFacts) Protected(context.Context, remote.Info, string) (bool, error) {
	return false, errors.New("no facts")
}

func (*resetFacts) Forget(remote.Info) {}
func (f *resetFacts) Reset()           { f.resets.Add(1) }

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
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

func (r *recNotifier) wait(t *testing.T, n int) []approval.Notification {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r.mu.Lock()
		got := slices.Clone(r.list)
		r.mu.Unlock()
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d notifications, want %d", len(got), n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// captureLog routes slog to a buffer for the test (tests here are not parallel).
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

func TestRunServesAdminAndShutsDown(t *testing.T) {
	dir := privateDir(t)
	cfg := filepath.Join(dir, "c.yaml")
	writeFile(t, cfg, configYAML(dir))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan Addrs, 1)
	done := make(chan error, 1)
	go func() {
		done <- RunWith(ctx, Options{
			ConfigPath: cfg, Ready: func(a Addrs) { ready <- a },
			Listen: &Addrs{MCP: "127.0.0.1:0", Web: "localhost:0"},
		})
	}()
	var addrs Addrs
	select {
	case addrs = <-ready:
	case err := <-done:
		t.Fatalf("Run returned early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("Run never became ready")
	}
	// localhost is bound as 127.0.0.1, never via resolution.
	if host, _, err := net.SplitHostPort(addrs.Web); err != nil || host != "127.0.0.1" {
		t.Fatalf("approval bound to %q (%v), want 127.0.0.1", addrs.Web, err)
	}
	sock := filepath.Join(dir, "run", "admin.sock")
	if addrs.AdminSocket != sock {
		t.Fatalf("admin socket = %q", addrs.AdminSocket)
	}
	client := admin.NewUnixClient(sock)
	// Outside dir: a path inside gatekeeper's own directories is refused.
	host := t.TempDir()
	if _, err := client.Register(admin.RegisterRequest{Label: "a", PathMap: []session.PathPair{{Container: "/w", Host: host}}}); err != nil {
		t.Fatal(err)
	}
	list, err := client.Sessions()
	if err != nil || len(list) != 1 || list[0].Label != "a" {
		t.Fatalf("sessions = %+v, %v", list, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	if _, err := os.Lstat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("admin socket left behind: %v", err)
	}
	for _, a := range []string{addrs.MCP, addrs.Web} {
		if c, err := net.DialTimeout("tcp", a, time.Second); err == nil {
			c.Close()
			t.Fatalf("%s still accepts connections", a)
		}
	}
}

func TestRunRejectsInvalidConfig(t *testing.T) {
	dir := privateDir(t)
	cfg := filepath.Join(dir, "c.yaml")
	writeFile(t, cfg, strings.Replace(configYAML(dir), "audit_path: /", "audit_path: ./", 1))
	err := Run(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "audit_path must be an absolute, clean path") {
		t.Fatalf("Run = %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "run")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket dir created for an invalid config: %v", err)
	}
}

func TestListenLoopback(t *testing.T) {
	for _, addr := range []string{"localhost:0", "LOCALHOST:0", "127.0.0.1:0", "[::1]:0"} {
		ln, err := listenLoopback(addr)
		if err != nil {
			if addr == "[::1]:0" {
				t.Logf("skipping %s: %v", addr, err) // hosts without IPv6 loopback
				continue
			}
			t.Fatalf("%s: %v", addr, err)
		}
		ip := ln.Addr().(*net.TCPAddr).IP
		if err := ln.Close(); err != nil {
			t.Fatal(err)
		}
		if !ip.IsLoopback() {
			t.Fatalf("%s bound %v", addr, ip)
		}
		if strings.HasPrefix(strings.ToLower(addr), "localhost") && !ip.Equal(net.IPv4(127, 0, 0, 1)) {
			t.Fatalf("%s bound %v, want 127.0.0.1", addr, ip)
		}
	}
	for _, addr := range []string{"0.0.0.0:0", ":0", "192.0.2.1:0", "example.com:0", "nope"} {
		if ln, err := listenLoopback(addr); err == nil {
			ln.Close()
			t.Fatalf("%s accepted", addr)
		}
	}
}

func loadCfg(t *testing.T, y string) *policy.Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	writeFile(t, p, y)
	c, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRestartOnlyNamesEverySettingThatNeedsARestart(t *testing.T) {
	dir := "/srv/gk"
	base := configYAML(dir)
	prev := loadCfg(t, base)
	if got := restartOnly(prev, loadCfg(t, base+rule("git_push", "1"))); len(got) != 0 {
		t.Fatalf("rule change flagged as restart-only: %q", got)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"listen.mcp", "mcp: 127.0.0.1:1", "mcp: 127.0.0.1:9"},
		{"listen.web", "approval: 127.0.0.1:2", "approval: 127.0.0.1:9"},
		{"web.session_idle", "version: 2", "web:\n  session_idle: 5m\nversion: 2"},
		{"web.session_max", "version: 2", "web:\n  session_max: 2h\nversion: 2"},
		{"aoe.origin", "version: 2", "aoe:\n  origin: https://aoe.example.com\nversion: 2"},
		{"listen.admin_socket", "run/admin.sock", "run/other.sock"},
		{"audit_path", "audit.jsonl", "audit2.jsonl"},
		{"sessions_path", "sessions.json", "sessions2.json"},
		{"state_db", "sessions.json\n", "sessions.json\nstate_db: " + filepath.Join(dir, "other.db") + "\n"},
		{"upstreams.max_processes", "version: 2", "upstreams:\n  max_processes: 5\nversion: 2"},
		{"upstreams.idle_timeout", "version: 2", "upstreams:\n  idle_timeout: 0s\nversion: 2"},
		{"upstreams.path", "version: 2", "upstreams:\n  path: /usr/bin\nversion: 2"},
		{"approval.base_url", "base_url: https://g", "base_url: https://h"},
		{"approval.notify_url_template", "base_url: https://g", "base_url: https://g\n  notify_url_template: https://a.example.com/{id}"},
		{"approval.timeout", "base_url: https://g", "base_url: https://g\n  timeout: 5m"},
		{"approval.client_ip_header", "base_url: https://g", "base_url: https://g\n  client_ip_header: X-Real-IP"},
		{"approval.rate_limit", "base_url: https://g", "base_url: https://g\n  rate_limit: 5"},
		{"notify_command", "version: 2", "notify_command:\n  - notify-send\nversion: 2"},
		{"limits.tool_calls_per_minute", "version: 2", "limits:\n  tool_calls_per_minute: 10\nversion: 2"},
		{"limits.tier2_requests_per_minute", "version: 2", "limits:\n  tier2_requests_per_minute: 1\nversion: 2"},
	} {
		y := strings.Replace(base, tc.from, tc.to, 1)
		if y == base {
			t.Fatalf("%s: replacement not applied", tc.name)
		}
		if got := restartOnly(prev, loadCfg(t, y)); !slices.Equal(got, []string{tc.name}) {
			t.Fatalf("%s: restartOnly = %q", tc.name, got)
		}
	}
}

func TestReloadSwapsOrKeepsConfig(t *testing.T) {
	logs := captureLog(t)
	dir := privateDir(t)
	p := filepath.Join(dir, "c.yaml")
	writeFile(t, p, configYAML(dir))
	first, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	facts := &resetFacts{}
	a := &app{o: Options{ConfigPath: p}, facts: facts}
	a.cfg.Store(first)

	writeFile(t, p, "rules: [")
	if err := a.reload(); err == nil {
		t.Fatal("invalid config accepted")
	}
	if a.policy() != first {
		t.Fatal("invalid config replaced the running one")
	}
	if !strings.Contains(logs.String(), "keeping the previous config") {
		t.Fatalf("no reload failure logged: %s", logs)
	}
	if facts.resets.Load() != 0 {
		t.Fatal("a failed reload dropped the cached facts")
	}

	y := configYAML(dir) + rule("git_push", "deny")
	writeFile(t, p, strings.Replace(y, "mcp: 127.0.0.1:1", "mcp: 127.0.0.1:9", 1))
	if err := a.reload(); err != nil {
		t.Fatal(err)
	}
	if a.policy() == first || len(a.policy().Rules) != 2 {
		t.Fatalf("config not swapped: %+v", a.policy().Rules)
	}
	if facts.resets.Load() != 1 {
		t.Fatalf("a reload must drop the cached forge facts once, got %d resets", facts.resets.Load())
	}
	out := logs.String()
	if !strings.Contains(out, "only take effect after a restart") || !strings.Contains(out, "settings=listen.mcp") {
		t.Fatalf("no restart warning naming listen.mcp: %s", out)
	}
	if strings.Contains(out, "127.0.0.1:9") {
		t.Fatalf("restart warning logged a value: %s", out)
	}
}

func TestServerLogDropsRequestDetails(t *testing.T) {
	logs := captureLog(t)
	serverLog("mcp").Printf("http: panic serving 10.0.0.1:1234: Authorization: Bearer s3cr3t-token")
	out := logs.String()
	if !strings.Contains(out, "details suppressed") || !strings.Contains(out, "server=mcp") {
		t.Fatalf("event not logged: %q", out)
	}
	for _, leak := range []string{"s3cr3t-token", "Authorization", "10.0.0.1"} {
		if strings.Contains(out, leak) {
			t.Fatalf("server log leaked %q: %q", leak, out)
		}
	}
}

func newTamperApp(t *testing.T) (*app, *recNotifier, session.Session, string) {
	t.Helper()
	dir := privateDir(t)
	store, err := session.Open(filepath.Join(dir, "sessions.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	sess, token, err := store.Register("lab", "", []session.PathPair{{Container: "/w", Host: dir}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := &recNotifier{}
	a := &app{sessions: store, notifier: n, alertSem: make(chan struct{}, maxAlerts)}
	a.mgr = approval.NewManager(time.Minute, "https://g", nil)
	a.bgCtx, a.bgCancel = context.WithCancel(context.Background())
	a.pool = newTestPool(t, a, fakeUpstreamDial)
	t.Cleanup(a.pool.Close)
	t.Cleanup(a.stopBackground)
	return a, n, sess, token
}

// newTestPool builds the pool from the app's real options (poolOptions: the
// Active wiring included) and only swaps the state dir and the dial.
func newTestPool(t *testing.T, a *app, dial func(upstream.Def, []string, string) (mcp.Transport, *exec.Cmd, error)) *upstream.Pool {
	t.Helper()
	idle := time.Minute
	o := a.poolOptions(&policy.Config{Upstreams: policy.UpstreamSettings{IdleTimeout: &idle}})
	o.StateDir, o.Dial = t.TempDir(), dial
	return upstream.NewPool(o)
}

// fakeUpstreamDial serves a one-tool MCP server over an in-memory transport.
func fakeUpstreamDial(upstream.Def, []string, string) (mcp.Transport, *exec.Cmd, error) {
	s := mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "0"}, nil)
	s.AddTool(&mcp.Tool{Name: "echo", InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
		})
	ct, st := mcp.NewInMemoryTransports()
	go func() { _, _ = s.Connect(context.Background(), st, nil) }()
	return ct, nil, nil
}

// waitSessionEntries polls (bounded) until the pool holds want entries for id.
func waitSessionEntries(t *testing.T, a *app, id string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for a.pool.SessionCount(id) != want {
		if time.Now().After(deadline) {
			t.Fatalf("pool holds %d entries for the session, want %d", a.pool.SessionCount(id), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestOnTamperClosesTheSessionsUpstreams(t *testing.T) {
	a, _, sess, _ := newTamperApp(t)
	if _, err := a.pool.Tools(context.Background(), sess.ID, "up", upstream.Def{Command: "unused"}); err != nil {
		t.Fatal(err)
	}
	if a.pool.SessionCount(sess.ID) != 1 {
		t.Fatal("the pool has no entry for the session before the tamper")
	}
	a.onTamper(sess, "r")
	waitSessionEntries(t, a, sess.ID, 0)
}

func TestSweepUpstreamsPurgesExpiredSessionsAndClosesTheirUpstreams(t *testing.T) {
	a, _, live, _ := newTamperApp(t)
	short, _, err := a.sessions.Register("short", "", live.PathMap, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{live.ID, short.ID} {
		if _, err := a.pool.Tools(context.Background(), id, "up", upstream.Def{Command: "unused"}); err != nil {
			t.Fatal(err)
		}
	}
	for deadline := time.Now().Add(5 * time.Second); a.sessions.Active(short.ID); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the short session never expired")
		}
	}
	a.sweepUpstreams()
	if a.sessions.Active(short.ID) || a.pool.SessionCount(short.ID) != 0 {
		t.Fatal("the expired session or its upstream is still there")
	}
	if !a.sessions.Active(live.ID) || a.pool.SessionCount(live.ID) != 1 {
		t.Fatal("the live session lost its upstream")
	}
}

func TestRevokeThroughAdminClosesTheSessionsUpstreams(t *testing.T) {
	a, _, sess, _ := newTamperApp(t)
	if _, err := a.pool.Tools(context.Background(), sess.ID, "up", upstream.Def{Command: "unused"}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.adminAPI(nil, nil).Handler())
	t.Cleanup(srv.Close)
	req, err := http.NewRequest(http.MethodDelete, srv.URL+"/sessions/"+sess.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatalf("revoke status = %d", resp.StatusCode)
	}
	waitSessionEntries(t, a, sess.ID, 0)
}

func TestOnTamperRevokesCancelsAndAlerts(t *testing.T) {
	a, n, sess, token := newTamperApp(t)
	h := a.mgr.Reserve(sess.ID, 2, approval.Desc{Tool: "git_push"})
	a.onTamper(sess, "git_commit: repository changed while in use (possible tampering)")
	if _, ok := a.sessions.Lookup(token); ok {
		t.Fatal("session still valid after tampering")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if r := h.Wait(ctx); r.Outcome != approval.Canceled {
		t.Fatalf("pending approval = %+v, want canceled", r)
	}
	got := n.wait(t, 1)
	want := "session lab revoked: git_commit: repository changed while in use (possible tampering)"
	if len(got) != 1 || got[0].Kind != "alert" || got[0].Summary != want || got[0].URL != "" || got[0].ID != "" {
		t.Fatalf("alerts = %+v", got)
	}
}

func TestOnTamperRevokeFailureSaysSo(t *testing.T) {
	logs := captureLog(t)
	a, n, sess, token := newTamperApp(t)
	dbPath := filepath.Join(sess.PathMap[0].Host, "sessions.json")
	if err := a.sessions.Close(); err != nil { // every later write now fails
		t.Fatal(err)
	}
	a.onTamper(sess, "r")
	reopened, err := session.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	if _, ok := reopened.Lookup(token); !ok {
		t.Fatal("expected the session to survive a failed revoke")
	}
	got := n.wait(t, 1)
	if !strings.Contains(got[0].Summary, "could NOT be revoked") {
		t.Fatalf("alert = %+v", got[0])
	}
	if !strings.Contains(logs.String(), "revoking the session FAILED") {
		t.Fatalf("failure not logged: %s", logs)
	}
}

func TestAlertsAreBoundedAndStopAtShutdown(t *testing.T) {
	a, _, _, _ := newTamperApp(t)
	block := make(chan struct{})
	var mu sync.Mutex
	started := 0
	a.notifier = notifierFunc(func(ctx context.Context, _ approval.Notification) error {
		mu.Lock()
		started++
		mu.Unlock()
		select {
		case <-block:
		case <-ctx.Done():
		}
		return nil
	})
	for range maxAlerts + 3 {
		a.alert(approval.Notification{Kind: "alert"})
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		s := started
		mu.Unlock()
		if s == maxAlerts {
			break
		}
		if s > maxAlerts || time.Now().After(deadline) {
			t.Fatalf("started %d alert sends, want %d", s, maxAlerts)
		}
		time.Sleep(time.Millisecond)
	}
	stopped := make(chan struct{})
	go func() { a.stopBackground(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("stopBackground did not cancel in-flight alerts")
	}
	close(block)
	a.alert(approval.Notification{Kind: "alert"})
	mu.Lock()
	defer mu.Unlock()
	if started != maxAlerts {
		t.Fatalf("alert sent after shutdown: %d", started)
	}
}

func TestAFailingUpstreamAlertsThePhone(t *testing.T) {
	a, _, _, _ := newTamperApp(t)
	got := make(chan approval.Notification, 1)
	var offline atomic.Bool
	a.notifier = notifierFunc(func(_ context.Context, n approval.Notification) error {
		got <- n
		if offline.Load() {
			return errors.New("offline")
		}
		return nil
	})
	cfg := &policy.Config{}
	idle := time.Duration(0)
	cfg.Upstreams.IdleTimeout = &idle
	report := a.poolOptions(cfg).OnFailing
	if report == nil {
		t.Fatal("failing upstreams are not reported")
	}
	for _, down := range []bool{false, true} {
		offline.Store(down)
		delivered := make(chan bool, 1)
		report("up", "HTTP status 500", func(ok bool) { delivered <- ok })
		select {
		case n := <-got:
			if n.Kind != "alert" || n.Summary != `upstream "up" keeps failing: HTTP status 500` || n.URL != "" {
				t.Fatalf("notification = %+v", n)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no notification")
		}
		select {
		case ok := <-delivered:
			if ok == down {
				t.Fatalf("delivered = %v with the notifier offline = %v", ok, down)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("delivery not reported")
		}
	}
	a.stopBackground()
	delivered := make(chan bool, 1)
	report("up", "timeout", func(ok bool) { delivered <- ok })
	if <-delivered {
		t.Fatal("delivered after shutdown")
	}
}

type notifierFunc func(context.Context, approval.Notification) error

func (f notifierFunc) Notify(ctx context.Context, n approval.Notification) error { return f(ctx, n) }

func TestLoopbackBindAddrNeverResolves(t *testing.T) {
	for in, want := range map[string]string{
		"localhost:8788": "127.0.0.1:8788", "LocalHost:1": "127.0.0.1:1", "127.0.0.2:5": "127.0.0.2:5", "[::1]:9": "[::1]:9",
	} {
		if got, err := loopbackBindAddr(in); err != nil || got != want {
			t.Fatalf("loopbackBindAddr(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"localhost.evil:1", "0.0.0.0:1", "[::]:1", "ip6-localhost:1", "x"} {
		if got, err := loopbackBindAddr(in); err == nil {
			t.Fatalf("loopbackBindAddr(%q) = %q", in, got)
		}
	}
}

func TestServerSettings(t *testing.T) {
	base := func(net.Listener) context.Context { return context.Background() }
	m := mcpServer(http.NotFoundHandler(), base)
	if m.WriteTimeout != 0 || m.ReadTimeout != 0 || m.ReadHeaderTimeout != 10*time.Second ||
		m.IdleTimeout != 60*time.Second || m.MaxHeaderBytes != 16<<10 || m.ErrorLog == nil || m.BaseContext == nil {
		t.Fatalf("mcp server = %+v", m)
	}
	a := webServer(http.NotFoundHandler(), base)
	if a.ReadHeaderTimeout != 10*time.Second || a.ReadTimeout != 15*time.Second || a.WriteTimeout != 30*time.Second ||
		a.IdleTimeout != 60*time.Second || a.MaxHeaderBytes != 8<<10 || a.ErrorLog == nil || a.BaseContext == nil {
		t.Fatalf("approval server = %+v", a)
	}
}

// startApp runs RunWith with the test config and port-0 listeners until ready.
func startApp(t *testing.T, dir string, mod func(*Options)) (Addrs, func() error) {
	t.Helper()
	cfg := filepath.Join(dir, "c.yaml")
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan Addrs, 1)
	done := make(chan error, 1)
	o := Options{ConfigPath: cfg, Ready: func(a Addrs) { ready <- a }, Listen: &Addrs{MCP: "127.0.0.1:0", Web: "127.0.0.1:0"}}
	if mod != nil {
		mod(&o)
	}
	go func() { done <- RunWith(ctx, o) }()
	var once sync.Once
	var stopErr error
	stop := func() error {
		once.Do(func() {
			cancel()
			select {
			case stopErr = <-done:
			case <-time.After(20 * time.Second):
				stopErr = errors.New("Run did not return")
			}
		})
		return stopErr
	}
	select {
	case a := <-ready:
		t.Cleanup(func() {
			if err := stop(); err != nil {
				t.Error(err)
			}
		})
		return a, stop
	case err := <-done:
		cancel()
		t.Fatalf("Run returned early: %v", err)
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatal("not ready")
	}
	return Addrs{}, nil
}

func TestSIGHUPReloadsWithoutTheSeam(t *testing.T) {
	logs := captureLog(t)
	dir := privateDir(t)
	cfg := filepath.Join(dir, "c.yaml")
	writeFile(t, cfg, configYAML(dir))
	reloaded := make(chan error, 4)
	_, stop := startApp(t, dir, func(o *Options) { o.Reloaded = func(err error) { reloaded <- err } })
	writeFile(t, cfg, configYAML(dir)+rule("git_push", "deny"))
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-reloaded:
		if err != nil {
			t.Fatalf("reload: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SIGHUP did not reload")
	}
	if !strings.Contains(logs.String(), "config reloaded") {
		t.Fatalf("no reload logged: %s", logs)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}

func TestStartupRefusesANonLoopbackApprovalBind(t *testing.T) {
	dir := privateDir(t)
	cfg := filepath.Join(dir, "c.yaml")
	writeFile(t, cfg, configYAML(dir))
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mcpAddr := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	// On regression RunWith would serve: the timeout makes it return nil instead of hanging.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = RunWith(ctx, Options{ConfigPath: cfg, Listen: &Addrs{MCP: mcpAddr, Web: "0.0.0.0:0"}})
	if err == nil || !strings.Contains(err.Error(), `listen web: "0.0.0.0:0" is not a loopback address`) {
		t.Fatalf("RunWith = %v", err)
	}
	ln, err := net.Listen("tcp", mcpAddr)
	if err != nil {
		t.Fatalf("mcp listener not released: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAdminServerSettings(t *testing.T) {
	base := func(net.Listener) context.Context { return context.Background() }
	s := adminServer(&admin.API{}, base)
	if s.ErrorLog == nil || s.BaseContext == nil || s.ReadHeaderTimeout == 0 || s.WriteTimeout == 0 || s.Handler == nil {
		t.Fatalf("admin server = %+v", s)
	}
	logs := captureLog(t)
	s.ErrorLog.Printf("http: panic serving @: Authorization: Bearer x")
	if out := logs.String(); !strings.Contains(out, "server=admin") || strings.Contains(out, "Bearer") {
		t.Fatalf("admin error log = %q", out)
	}
}

func TestForbiddenRootsCoverStateConfigAndCredentials(t *testing.T) {
	t.Setenv("HOME", "/home/u")
	t.Setenv("XDG_CONFIG_HOME", "/home/u/xdg")
	got := forbiddenRoots("/run/gk/admin.sock", "/state/s/sessions.json", "/state/d/gatekeeper.db", "/state/a/audit.jsonl", "/etc/gk/config.yaml")
	want := []string{"/run/gk", "/state/s", "/state/d", "/state/a", "/etc/gk", "/home/u/.gitconfig", "/home/u/.ssh", "/home/u/xdg/git", "/home/u/xdg/gh", "/home/u/xdg/glab-cli"}
	if !slices.Equal(got, want) {
		t.Fatalf("forbiddenRoots = %q, want %q", got, want)
	}
}

func TestInflightWaitsAndRefusesAfterClose(t *testing.T) {
	var tr inflight
	entered, release := make(chan struct{}), make(chan struct{})
	h := tr.wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(entered)
		<-release
	}))
	go h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil))
	<-entered
	if tr.closeAndWait(50 * time.Millisecond) {
		t.Fatal("closeAndWait returned true while a handler runs")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("after close: %d", rec.Code)
	}
	close(release)
	if !tr.closeAndWait(5 * time.Second) {
		t.Fatal("closeAndWait did not see the handler finish")
	}
}

func TestRevokedSessionCannotRespawnUpstreams(t *testing.T) {
	a, _, sess, _ := newTamperApp(t)
	var dials atomic.Int32
	a.pool.Close()
	a.pool = newTestPool(t, a, func(d upstream.Def, env []string, dir string) (mcp.Transport, *exec.Cmd, error) {
		dials.Add(1)
		return fakeUpstreamDial(d, env, dir)
	})
	t.Cleanup(a.pool.Close)
	if ok, err := a.sessions.Revoke(sess.ID); err != nil || !ok {
		t.Fatalf("revoke = %v, %v", ok, err)
	}
	// A call that passed its own checks just before the revoke reaches the pool now.
	if _, err := a.pool.Tools(context.Background(), sess.ID, "up", upstream.Def{Command: "unused"}); !errors.Is(err, upstream.ErrUnavailable) {
		t.Fatalf("Tools err = %v", err)
	}
	if _, err := a.pool.Call(context.Background(), sess.ID, "up", upstream.Def{Command: "unused"}, "echo", json.RawMessage(`{}`)); !errors.Is(err, upstream.ErrUnavailable) {
		t.Fatalf("Call err = %v", err)
	}
	if n := a.pool.SessionCount(sess.ID); n != 0 || dials.Load() != 0 {
		t.Fatalf("entries = %d, dials = %d, want none", n, dials.Load())
	}
}

func putUpstreams(t *testing.T, url, id, body string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, url+"/sessions/"+id+"/upstreams", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("upstream set status = %d", resp.StatusCode)
	}
}

func TestUpstreamSetThroughAdminStopsRemovedAndChangedUpstreams(t *testing.T) {
	a, _, sess, _ := newTamperApp(t)
	srv := httptest.NewServer(a.adminAPI(nil, nil).Handler())
	t.Cleanup(srv.Close)
	ctx := context.Background()
	for name, cmd := range map[string]string{"old": "c", "removed": "r"} {
		if _, err := a.pool.Tools(ctx, sess.ID, name, upstream.Def{Command: cmd}); err != nil {
			t.Fatal(err)
		}
	}
	waitSessionEntries(t, a, sess.ID, 2)
	// "old" changes its command and "removed" disappears: both processes stop.
	putUpstreams(t, srv.URL, sess.ID, `{"old":{"command":"c2"}}`)
	waitSessionEntries(t, a, sess.ID, 0)
	if _, err := a.pool.Tools(ctx, sess.ID, "old", upstream.Def{Command: "c2"}); err != nil {
		t.Fatal(err)
	}
	putUpstreams(t, srv.URL, sess.ID, `{}`)
	waitSessionEntries(t, a, sess.ID, 0)
}

func hookGuardApp(t *testing.T, hooks string) (*app, string) {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	hookDir := filepath.Join(home, "hookbin")
	if err := os.MkdirAll(hookDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := "[hook \"gk\"]\n\tevent = pre-push\n\tcommand = " + filepath.Join(hookDir, "hook.sh") + "\n"
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	a := &app{}
	a.cfg.Store(&policy.Config{GitHooks: hooks})
	return a, hookDir
}

func TestAdminForbidsTheHostHookDirectories(t *testing.T) {
	a, hookDir := hookGuardApp(t, "host")
	api := a.adminAPI(nil, nil)
	if api.DynamicForbidden == nil {
		t.Fatal("no dynamic forbidden paths")
	}
	if got, err := api.DynamicForbidden(); err != nil || !slices.Contains(got, hookDir) {
		t.Fatalf("forbidden = %q (%v), want %q among them", got, err, hookDir)
	}
}

func TestAdminDoesNotGuardHookDirectoriesWithGitHooksNone(t *testing.T) {
	a, _ := hookGuardApp(t, "none")
	if got, err := a.adminAPI(nil, nil).DynamicForbidden(); err != nil || len(got) != 0 {
		t.Fatalf("forbidden with git_hooks: none = %q (%v)", got, err)
	}
}

func TestAdminForbidsTheGitHTTPSCLIDirectories(t *testing.T) {
	a, _ := hookGuardApp(t, "none")
	bin := filepath.Join(os.Getenv("HOME"), "clibin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	glabBin := filepath.Join(os.Getenv("HOME"), "glabbin")
	t.Cleanup(gitexec.SetLookPathForTesting(func(name string) (string, error) {
		if name == "glab" {
			return filepath.Join(glabBin, name), nil
		}
		return filepath.Join(bin, name), nil
	}))
	if got, err := a.adminAPI(nil, nil).DynamicForbidden(); err != nil || slices.Contains(got, bin) {
		t.Fatalf("git_https off: forbidden = %q (%v)", got, err)
	}
	a.cfg.Store(&policy.Config{GitHooks: "none", GitHTTPS: true})
	got, err := a.adminAPI(nil, nil).DynamicForbidden()
	if err != nil || !slices.Contains(got, bin) || !slices.Contains(got, glabBin) {
		t.Fatalf("forbidden = %q (%v), want %q and %q among them", got, err, bin, glabBin)
	}
}

func TestAdminHookGuardFailsOnADispatchingCommand(t *testing.T) {
	a, _ := hookGuardApp(t, "host")
	home := os.Getenv("HOME")
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[hook \"d\"]\n\tevent = pre-push\n\tcommand = pre-commit run\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := a.adminAPI(nil, nil).DynamicForbidden(); !errors.Is(err, gitexec.ErrHooks) {
		t.Fatalf("err = %v, want ErrHooks", err)
	}
}

func TestSessionHostReportsAFailedLookup(t *testing.T) {
	a, _, sess, _ := newTamperApp(t)
	if host, ok := a.sessionHost(sess.ID); !ok || host != "" {
		t.Fatalf("local session: host %q, ok %v", host, ok)
	}
	if _, ok := a.sessionHost("ffffffffffffffff"); ok {
		t.Fatal("an unknown session must not resolve to a group")
	}
	if err := a.sessions.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.sessionHost(sess.ID); ok {
		t.Fatal("a failed store lookup must not resolve to the local group")
	}
}
