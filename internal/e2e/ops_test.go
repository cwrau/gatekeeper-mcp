package e2e

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/app"
	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func TestAuthAndRevocation(t *testing.T) {
	w := newWorld(t)
	s := w.start(t)
	reg := w.register(t, s, "agent-1")
	for _, tc := range []struct {
		name string
		hdr  map[string]string
		want int
	}{
		{"no token", nil, http.StatusUnauthorized},
		{"wrong token", map[string]string{"Authorization": "Bearer " + strings.Repeat("0", 64)}, http.StatusUnauthorized},
		{"not bearer", map[string]string{"Authorization": "Basic " + reg.Token}, http.StatusUnauthorized},
		{"browser origin", map[string]string{"Authorization": "Bearer " + reg.Token, "Origin": "https://evil.example"}, http.StatusForbidden},
		{"valid", map[string]string{"Authorization": "Bearer " + reg.Token}, http.StatusOK},
	} {
		if got := rawPost(t, s, tc.hdr); got != tc.want {
			t.Fatalf("%s: status %d, want %d", tc.name, got, tc.want)
		}
	}

	// Revoking a session while its tier 2 call waits cancels the approval.
	cs := connect(t, s, reg.Token)
	ch := callAsync(cs, "git_push", pushArgs("fork", "main"))
	n := w.notif.wait(t, "approval", 1)[0]
	if err := s.admin.Revoke(reg.ID); err != nil {
		t.Fatal(err)
	}
	w.mustFail(t, await(t, ch).res, "approval canceled")
	if l, err := s.admin.Pending(); err != nil || len(l) != 0 {
		t.Fatalf("pending after revoke = %+v, %v", l, err)
	}
	if code, _ := httpDo(t, http.MethodGet, s.pageURL(t, n.URL), "", ""); code != http.StatusNotFound {
		t.Fatalf("revoked session's approval page = %d", code)
	}
	if got := refOf(t, w.forkBare, "refs/heads/main"); got != "" {
		t.Fatalf("revoked session pushed %s", got)
	}
	if r := w.lastRecord(t, "git_push"); r.Decision != "approval-canceled" || r.Channel != "session-revoked" {
		t.Fatalf("audit = %+v", r)
	}
	if got := rawPost(t, s, map[string]string{"Authorization": "Bearer " + reg.Token}); got != http.StatusUnauthorized {
		t.Fatalf("revoked token: status %d", got)
	}
	if res, err := cs.CallTool(context.Background(), toolCall("git_fetch", map[string]any{"repo_path": "/workspace", "remote": "fork"})); err == nil {
		t.Fatalf("revoked session's call succeeded: %+v", res)
	}
}

func TestTamperRevokesTheSession(t *testing.T) {
	w := newWorld(t)
	s := w.start(t)
	reg := w.register(t, s, "agent-1")
	cs := connect(t, s, reg.Token)
	other := filepath.Join(w.root, "other")
	mustMkdir(t, other, 0o755)
	sh(t, other, "init", "-q", "-b", "main")
	mustWrite(t, other+"/secret", "s\n", 0o644)
	sh(t, other, "add", "secret")
	sh(t, other, "-c", "user.name=O", "-c", "user.email=o@example.com", "commit", "-q", "-m", "other")
	otherHead := sh(t, other, "rev-parse", "HEAD")
	w.stage(t, "a", "a\n")

	var mu sync.Mutex
	var fired int
	var hookErr error
	t.Cleanup(gitexec.SetCheckHookForTesting(func(point string) {
		mu.Lock()
		defer mu.Unlock()
		if point != "before-exec" || fired > 0 {
			return
		}
		fired++
		dotgit := filepath.Join(w.proj, ".git")
		if err := os.Rename(dotgit, dotgit+".orig"); err != nil {
			hookErr = err
			return
		}
		hookErr = os.Symlink(filepath.Join(other, ".git"), dotgit)
	}))
	text := w.mustFail(t, call(t, cs, "git_commit", commitArgs("feat: a")), "possible tampering")
	mu.Lock()
	if fired != 1 || hookErr != nil {
		t.Fatalf("swap hook fired %d times: %v", fired, hookErr)
	}
	mu.Unlock()
	if strings.Contains(text, other) {
		t.Fatalf("error names the other repo: %q", text)
	}
	if got := sh(t, other, "rev-parse", "HEAD"); got != otherHead {
		t.Fatal("the other repo got a commit")
	}
	r := w.lastRecord(t, "git_commit")
	if r.Phase != "alert" || r.Decision != "tamper-detected" || r.SessionID != reg.ID {
		t.Fatalf("audit = %+v", r)
	}
	// One alert: the app's (OnTamper alerts, the gate's own alert is suppressed).
	a := w.notif.wait(t, "alert", 1)[0]
	if !strings.HasPrefix(a.Summary, "session agent-1 revoked: git_commit: ") || !strings.Contains(a.Summary, "possible tampering") || a.URL != "" || a.ID != "" {
		t.Fatalf("alert = %+v", a)
	}
	w.assertPathFree(t, a.Summary)
	time.Sleep(50 * time.Millisecond)
	if n := w.notif.byKind("alert"); len(n) != 1 {
		t.Fatalf("alerts = %+v, want exactly one", n)
	}
	if l, err := s.admin.Sessions(); err != nil || len(l) != 0 {
		t.Fatalf("sessions after tampering = %+v, %v", l, err)
	}
	if got := rawPost(t, s, map[string]string{"Authorization": "Bearer " + reg.Token}); got != http.StatusUnauthorized {
		t.Fatalf("tampering session still authenticates: %d", got)
	}
	if !strings.Contains(w.logs.String(), "tampering detected, session revoked") {
		t.Fatalf("revocation not logged:\n%s", w.logs)
	}
}

func TestReloadAppliesRulesAndKeepsConfigOnError(t *testing.T) {
	w := newWorld(t)
	s := w.start(t)
	cs := connect(t, s, w.register(t, s, "agent-1").Token)
	sh(t, w.proj, "switch", "-q", "-c", "feat/r")
	mustSucceed(t, call(t, cs, "git_push", pushArgs("fork", "feat/r")))

	denyPush := func(m map[string]any) {
		deny := map[string]any{"tier": "deny", "match": map[string]any{"tools": map[string]any{"git_push": map[string]any{}}}}
		m["rules"] = append([]any{deny}, m["rules"].([]any)...)
	}
	w.writeConfig(t, denyPush)
	if err := s.triggerReload(t); err != nil {
		t.Fatalf("reload: %v", err)
	}
	w.commit(t, "r2")
	w.mustFail(t, call(t, cs, "git_push", pushArgs("fork", "feat/r")), "denied by policy")

	mustWrite(t, w.cfgPath, "rules: [\n", 0o600)
	if err := s.triggerReload(t); err == nil {
		t.Fatal("invalid config accepted")
	}
	w.mustFail(t, call(t, cs, "git_push", pushArgs("fork", "feat/r")), "denied by policy")
	if !strings.Contains(w.logs.String(), "keeping the previous config") {
		t.Fatalf("failed reload not logged:\n%s", w.logs)
	}

	w.writeConfig(t, func(m map[string]any) { m["listen"].(map[string]any)["mcp"] = "172.17.0.1:9999" })
	if err := s.triggerReload(t); err != nil {
		t.Fatalf("reload: %v", err)
	}
	mustSucceed(t, call(t, cs, "git_push", pushArgs("fork", "feat/r")))
	if logs := w.logs.String(); !strings.Contains(logs, "only take effect after a restart") || !strings.Contains(logs, "settings=listen.mcp") {
		t.Fatalf("listener change not warned about:\n%s", logs)
	}
	want := []string{"decision/allowed", "result/executed", "decision/denied", "decision/denied", "decision/allowed", "result/executed"}
	if got := w.decisions(t, "git_push"); !slices.Equal(got, want) {
		t.Fatalf("audit = %q, want %q", got, want)
	}
}

// settledGoroutines polls until the goroutine count drops to at most limit.
func settledGoroutines(t *testing.T, limit int) {
	t.Helper()
	deadline := time.Now().Add(waitFor)
	for {
		n := runtime.NumGoroutine()
		if n <= limit {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			t.Fatalf("%d goroutines, want <= %d:\n%s", n, limit, buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestShutdownWhileATier2CallWaits(t *testing.T) {
	w := newWorld(t)
	base := runtime.NumGoroutine()
	s := w.start(t)
	reg := w.register(t, s, "agent-1")
	cs := connect(t, s, reg.Token)
	ch := callAsync(cs, "git_push", pushArgs("fork", "main"))
	w.notif.wait(t, "approval", 1)

	start := time.Now()
	if err := s.stop(); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("shutdown took %v", d)
	}
	if r := await(t, ch); r.err == nil && !r.res.IsError {
		t.Fatalf("blocked call succeeded: %s", textOf(r.res))
	}
	if got := refOf(t, w.forkBare, "refs/heads/main"); got != "" {
		t.Fatalf("pushed during shutdown: %s", got)
	}
	if !dialFails(s.addrs.MCP) || !dialFails(s.addrs.Approval) {
		t.Fatal("listeners still accept connections")
	}
	if exists(t, w.socket) {
		t.Fatal("admin socket left behind")
	}
	if r := w.lastRecord(t, "git_push"); r.Decision != "approval-canceled" {
		t.Fatalf("audit = %+v", r)
	}

	// The lock is released: a second server takes the same socket.
	s2 := w.start(t)
	if l, err := s2.admin.Sessions(); err != nil || len(l) != 1 || l[0].ID != reg.ID {
		t.Fatalf("second run sessions = %+v, %v", l, err)
	}
	if err := s2.stop(); err != nil {
		t.Fatal(err)
	}
	// Both servers are gone; Close only releases client resources, its error is irrelevant.
	_ = cs.Close()
	settledGoroutines(t, base+2)
}

// startBlockedMerge approves a pr_merge whose forge Merge then blocks.
func startBlockedMerge(t *testing.T, w *world, s *server) <-chan callResult {
	t.Helper()
	cs := connect(t, s, w.register(t, s, "agent-1").Token)
	w.gh.set(func(r *forge.Review) { r.Approvers = []string{"bob"} })
	w.gh.mu.Lock()
	w.gh.block = true
	w.gh.mu.Unlock()
	ch := callAsync(cs, "pr_merge", mergeArgs(3))
	if err := s.admin.Decide(s.pendingOne(t).ID, true); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.gh.started:
	case <-time.After(waitFor):
		t.Fatal("merge never started")
	}
	return ch
}

func TestShutdownLetsARunningActionFinishWithinTheGrace(t *testing.T) {
	w := newWorld(t)
	s := w.start(t)
	ch := startBlockedMerge(t, w, s)
	stopped := make(chan error, 1)
	go func() { stopped <- s.stop() }()
	time.Sleep(200 * time.Millisecond) // shutdown is under way
	close(w.gh.release)
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(waitFor):
		t.Fatal("shutdown did not finish")
	}
	await(t, ch)
	if r := w.lastRecord(t, "pr_merge"); r.Phase != "result" || r.Decision != "executed" {
		t.Fatalf("audit = %+v, want the result record of the finished merge", r)
	}
}

func TestShutdownCancelsAnActionExceedingTheGrace(t *testing.T) {
	w := newWorld(t)
	s := w.start(t, func(o *app.Options) { o.ShutdownTimeout = time.Second })
	ch := startBlockedMerge(t, w, s)
	start := time.Now()
	if err := s.stop(); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Fatalf("shutdown took %v with a 1 s grace", d)
	}
	await(t, ch)
	w.gh.mu.Lock()
	errs := slices.Clone(w.gh.mergeErrs)
	w.gh.mu.Unlock()
	if len(errs) != 1 || !errors.Is(errs[0], context.Canceled) {
		t.Fatalf("merge context errors = %v, want canceled", errs)
	}
	// The canceled action still got its result record before the log closed.
	if r := w.lastRecord(t, "pr_merge"); r.Phase != "result" || r.Decision != "failed" {
		t.Fatalf("audit = %+v", r)
	}
}

// An action that returns only after the servers' shutdown deadline still gets
// its result record: the audit log is closed after in-flight handlers ended.
func TestShutdownAwaitsHandlersBeyondTheServerDeadline(t *testing.T) {
	w := newWorld(t)
	s := w.start(t, func(o *app.Options) { o.ShutdownTimeout = 500 * time.Millisecond })
	w.gh.mu.Lock()
	w.gh.linger = 3 * time.Second // past grace (0.5 s) + cancel margin (2 s)
	w.gh.mu.Unlock()
	ch := startBlockedMerge(t, w, s)
	err := s.stop()
	if err == nil || !strings.Contains(err.Error(), "context deadline exceeded") {
		t.Fatalf("shutdown = %v, want the forced server shutdown reported", err)
	}
	await(t, ch)
	if r := w.lastRecord(t, "pr_merge"); r.Phase != "result" || r.Decision != "failed" {
		t.Fatalf("audit = %+v, want the late result record", r)
	}
}

// A request authenticated before the revoke reaches the gate only after it.
func TestRevokeBetweenAuthAndReserve(t *testing.T) {
	w := newWorld(t)
	s := w.start(t)
	reg := w.register(t, s, "agent-1")
	cs := connect(t, s, reg.Token)
	w.gh.set(func(r *forge.Review) { r.Approvers = []string{"bob"} })
	hold := make(chan struct{})
	w.gh.mu.Lock()
	w.gh.hold = hold
	w.gh.mu.Unlock()
	ch := callAsync(cs, "pr_merge", mergeArgs(4))
	select {
	case <-w.gh.held:
	case <-time.After(waitFor):
		t.Fatal("pr_merge never reached the forge")
	}
	if err := s.admin.Revoke(reg.ID); err != nil {
		t.Fatal(err)
	}
	close(hold)
	w.mustFail(t, await(t, ch).res, "session is no longer active")
	if l, err := s.admin.Pending(); err != nil || len(l) != 0 {
		t.Fatalf("pending after revoke = %+v, %v", l, err)
	}
	if n := w.notif.byKind("approval"); len(n) != 0 {
		t.Fatalf("revoked session's approval was announced: %+v", n)
	}
	if got := w.gh.mergedList(); len(got) != 0 {
		t.Fatalf("merged = %q", got)
	}
	if r := w.lastRecord(t, "pr_merge"); r.Decision != "denied" || r.Error != "session is no longer active" {
		t.Fatalf("audit = %+v", r)
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestStartupFailureReleasesEverything(t *testing.T) {
	w := newWorld(t)
	base := runtime.NumGoroutine()
	run := func(o app.Options) error {
		done := make(chan error, 1)
		go func() { done <- app.RunWith(context.Background(), o) }()
		select {
		case err := <-done:
			return err
		case <-time.After(waitFor):
			t.Fatal("Run did not fail")
			return nil
		}
	}

	t.Run("approval port in use", func(t *testing.T) {
		busy, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer busy.Close()
		o := w.options()
		mcpAddr := freePort(t)
		o.Listen = &app.Addrs{MCP: mcpAddr, Approval: busy.Addr().String(), AdminSocket: w.socket}
		o.Ready = func(app.Addrs) { t.Error("Ready called on a failed start") }
		if err := run(o); err == nil || !strings.Contains(err.Error(), "listen approval") {
			t.Fatalf("Run = %v", err)
		}
		ln, err := net.Listen("tcp", mcpAddr)
		if err != nil {
			t.Fatalf("mcp port not released: %v", err)
		}
		if err := ln.Close(); err != nil {
			t.Fatal(err)
		}
		if exists(t, w.socket) {
			t.Fatal("admin socket created")
		}
	})

	t.Run("admin socket in use", func(t *testing.T) {
		held, err := admin.Listen(w.socket)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := held.Close(); err != nil {
				t.Error(err)
			}
		}()
		o := w.options()
		mcpAddr, apprAddr := freePort(t), freePort(t)
		o.Listen = &app.Addrs{MCP: mcpAddr, Approval: apprAddr, AdminSocket: w.socket}
		if err := run(o); err == nil || !strings.Contains(err.Error(), "already in use") {
			t.Fatalf("Run = %v", err)
		}
		for _, a := range []string{mcpAddr, apprAddr} {
			ln, err := net.Listen("tcp", a)
			if err != nil {
				t.Fatalf("%s not released: %v", a, err)
			}
			if err := ln.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if !exists(t, w.socket) {
			t.Fatal("the failed start removed the other instance's socket")
		}
	})
	settledGoroutines(t, base+2)
}

func TestStartupSweepsStaleShadowDirs(t *testing.T) {
	w := newWorld(t)
	store, err := session.Open(w.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, _, err := store.Register("stored", "", []session.PathPair{{Container: "/workspace", Host: w.proj}}, 0); err != nil {
		t.Fatal(err)
	}
	shadow := filepath.Join(w.root, "work", ".gatekeeper-shadow")
	unrelated := filepath.Join(w.root, ".gatekeeper-shadow")
	old := time.Now().Add(-2 * time.Hour)
	for _, d := range []string{shadow + "/gk-old", shadow + "/gk-young", shadow + "/keep-old", unrelated + "/gk-old"} {
		mustMkdir(t, d, 0o700)
	}
	for _, d := range []string{shadow + "/gk-old", shadow + "/keep-old", unrelated + "/gk-old"} {
		if err := os.Chtimes(d, old, old); err != nil {
			t.Fatal(err)
		}
	}
	w.start(t)
	if exists(t, shadow+"/gk-old") {
		t.Fatal("stale shadow dir survived startup")
	}
	for _, d := range []string{shadow + "/gk-young", shadow + "/keep-old", unrelated + "/gk-old"} {
		if !exists(t, d) {
			t.Fatalf("%s was removed", d)
		}
	}
}

func TestAdminRefusesGatekeeperStateAsAHostPath(t *testing.T) {
	w := newWorld(t)
	s := w.start(t)
	// The first registration creates the sessions dir.
	w.register(t, s, "ok")
	sshDir := filepath.Join(w.home, ".ssh")
	mustMkdir(t, sshDir, 0o700)
	for _, d := range []string{
		filepath.Dir(w.socket), filepath.Dir(w.sessionsPath), filepath.Dir(w.dbPath), filepath.Dir(w.auditPath), filepath.Join(w.root, "state"),
		filepath.Dir(w.cfgPath), w.home, sshDir, w.root,
	} {
		_, err := s.admin.Register(admin.RegisterRequest{Label: "x", PathMap: []session.PathPair{{Container: "/w", Host: d}}})
		var ae *admin.Error
		if !errors.As(err, &ae) || ae.Status != http.StatusBadRequest || !strings.Contains(ae.Message, "must not be the filesystem root or contain gatekeeper state") {
			t.Fatalf("register %s: %v", d, err)
		}
	}
	if l, err := s.admin.Sessions(); err != nil || len(l) != 1 {
		t.Fatalf("sessions = %+v, %v", l, err)
	}
}
