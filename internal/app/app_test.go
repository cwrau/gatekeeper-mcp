package app

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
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
remotes:
  - host: example.test
    path: me/*
    role: fork
    forge: github
rules:
  - tool: git_commit
    tier: 0
`
}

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
			Listen: &Addrs{MCP: "127.0.0.1:0", Approval: "localhost:0"},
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
	if host, _, err := net.SplitHostPort(addrs.Approval); err != nil || host != "127.0.0.1" {
		t.Fatalf("approval bound to %q (%v), want 127.0.0.1", addrs.Approval, err)
	}
	sock := filepath.Join(dir, "run", "admin.sock")
	if addrs.AdminSocket != sock {
		t.Fatalf("admin socket = %q", addrs.AdminSocket)
	}
	client := admin.NewUnixClient(sock)
	host := filepath.Join(dir, "proj")
	if err := os.Mkdir(host, 0o700); err != nil {
		t.Fatal(err)
	}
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
	for _, a := range []string{addrs.MCP, addrs.Approval} {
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
	if got := restartOnly(prev, loadCfg(t, base+"  - tool: git_push\n    tier: 1\n")); len(got) != 0 {
		t.Fatalf("rule change flagged as restart-only: %q", got)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"listen.mcp", "mcp: 127.0.0.1:1", "mcp: 127.0.0.1:9"},
		{"listen.approval", "approval: 127.0.0.1:2", "approval: 127.0.0.1:9"},
		{"listen.admin_socket", "run/admin.sock", "run/other.sock"},
		{"audit_path", "audit.jsonl", "audit2.jsonl"},
		{"sessions_path", "sessions.json", "sessions2.json"},
		{"approval.base_url", "base_url: https://g", "base_url: https://h"},
		{"approval.timeout", "base_url: https://g", "base_url: https://g\n  timeout: 5m"},
		{"approval.client_ip_header", "base_url: https://g", "base_url: https://g\n  client_ip_header: X-Real-IP"},
		{"approval.rate_limit", "base_url: https://g", "base_url: https://g\n  rate_limit: 5"},
		{"notify_command", "remotes:", "notify_command:\n  - notify-send\nremotes:"},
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
	a := &app{o: Options{ConfigPath: p}}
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

	y := configYAML(dir) + "  - tool: git_push\n    tier: deny\n"
	writeFile(t, p, strings.Replace(y, "mcp: 127.0.0.1:1", "mcp: 127.0.0.1:9", 1))
	if err := a.reload(); err != nil {
		t.Fatal(err)
	}
	if a.policy() == first || len(a.policy().Rules) != 2 {
		t.Fatalf("config not swapped: %+v", a.policy().Rules)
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
	sess, token, err := store.Register("lab", "", []session.PathPair{{Container: "/w", Host: dir}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := &recNotifier{}
	a := &app{sessions: store, notifier: n, alertSem: make(chan struct{}, maxAlerts)}
	a.mgr = approval.NewManager(time.Minute, "https://g", nil)
	a.bgCtx, a.bgCancel = context.WithCancel(context.Background())
	t.Cleanup(a.stopBackground)
	return a, n, sess, token
}

func TestOnTamperRevokesCancelsAndAlerts(t *testing.T) {
	a, n, sess, token := newTamperApp(t)
	h := a.mgr.Reserve(sess.ID, 2, approval.Desc{Tool: "git_push"})
	a.onTamper(sess, "git_commit: repository changed while in use (possible tampering)")
	if _, ok := a.sessions.Lookup(token); ok {
		t.Fatal("session still valid after tampering")
	}
	if r := h.Wait(context.Background()); r.Outcome != approval.Canceled {
		t.Fatalf("pending approval = %+v, want canceled", r)
	}
	got := n.wait(t, 1)
	want := "session lab revoked: git_commit: repository changed while in use (possible tampering)"
	if len(got) != 1 || got[0].Kind != "alert" || got[0].Summary != want || got[0].URL != "" || got[0].ID != sess.ID {
		t.Fatalf("alerts = %+v", got)
	}
}

func TestOnTamperRevokeFailureSaysSo(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	logs := captureLog(t)
	a, n, sess, token := newTamperApp(t)
	dir := sess.PathMap[0].Host // holds sessions.json
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Error(err)
		}
	})
	a.onTamper(sess, "r")
	if _, ok := a.sessions.Lookup(token); !ok {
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
	a := approvalServer(http.NotFoundHandler(), base)
	if a.ReadHeaderTimeout != 10*time.Second || a.ReadTimeout != 15*time.Second || a.WriteTimeout != 30*time.Second ||
		a.IdleTimeout != 60*time.Second || a.MaxHeaderBytes != 8<<10 || a.ErrorLog == nil || a.BaseContext == nil {
		t.Fatalf("approval server = %+v", a)
	}
}
