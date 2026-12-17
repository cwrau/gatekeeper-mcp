package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func newTestPool(t *testing.T, o Options) *Pool {
	t.Helper()
	if o.StateDir == "" {
		o.StateDir = t.TempDir()
	}
	if o.MaxProcesses == 0 {
		o.MaxProcesses = 8
	}
	p := NewPool(o)
	t.Cleanup(p.Close)
	return p
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestToolsPassSchemasThrough(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{Dial: fakeDial(echoServer(&calls), &dials)})
	tools, err := p.Tools(context.Background(), "a1", "up", stdioDef())
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || tools[0].Name != "echo" || tools[0].InputSchema == nil {
		t.Fatalf("tools = %+v", tools)
	}
	// Second call hits the cache: one dial in total.
	if _, err := p.Tools(context.Background(), "a1", "up", stdioDef()); err != nil {
		t.Fatal(err)
	}
	if dials.Load() != 1 {
		t.Fatalf("dials = %d, want 1", dials.Load())
	}
}

func TestCallRoundTrip(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{Dial: fakeDial(echoServer(&calls), &dials)})
	res, err := p.Call(context.Background(), "a1", "up", stdioDef(), "echo", echoArgs(t, "hi"))
	if err != nil {
		t.Fatal(err)
	}
	if textOf(res) != "echo:hi" || calls.Load() != 1 {
		t.Fatalf("result = %q, calls = %d", textOf(res), calls.Load())
	}
}

func TestSessionsDoNotShareConnections(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{Dial: fakeDial(echoServer(&calls), &dials)})
	for _, sid := range []string{"a1", "a2"} {
		if _, err := p.Call(context.Background(), sid, "up", stdioDef(), "echo", echoArgs(t, "x")); err != nil {
			t.Fatal(err)
		}
	}
	if dials.Load() != 2 {
		t.Fatalf("dials = %d, want one per session", dials.Load())
	}
}

func TestChangedDefinitionStartsANewConnectionAndClosesTheOld(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{Dial: fakeDial(echoServer(&calls), &dials)})
	d1 := Def{Command: "c", Env: map[string]string{"TOKEN": "one"}}
	d2 := Def{Command: "c", Env: map[string]string{"TOKEN": "two"}}
	_, _ = p.Call(context.Background(), "a1", "up", d1, "echo", echoArgs(t, "a"))
	_, _ = p.Call(context.Background(), "a1", "up", d2, "echo", echoArgs(t, "b"))
	if dials.Load() != 2 {
		t.Fatalf("dials = %d, want 2", dials.Load())
	}
	if n := p.entryCount(); n != 1 {
		t.Fatalf("entries = %d, the stale definition must be dropped", n)
	}
}

func TestUnavailableUpstreamBacksOff(t *testing.T) {
	var dials atomic.Int32
	clk := &clock{t: time.Unix(1000, 0)}
	p := newTestPool(t, Options{Dial: fakeDial(nil, &dials), Now: clk.Now})
	_, err := p.Call(context.Background(), "a1", "up", stdioDef(), "echo", nil)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	// Within the backoff window no new dial happens.
	if _, err := p.Call(context.Background(), "a1", "up", stdioDef(), "echo", nil); !errors.Is(err, ErrUnavailable) || dials.Load() != 1 {
		t.Fatalf("err = %v, dials = %d", err, dials.Load())
	}
	clk.Add(time.Minute)
	_, _ = p.Call(context.Background(), "a1", "up", stdioDef(), "echo", nil)
	if dials.Load() != 2 {
		t.Fatalf("dials after the window = %d, want 2", dials.Load())
	}
}

func TestProcessCap(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{MaxProcesses: 1, Dial: fakeDial(echoServer(&calls), &dials)})
	if _, err := p.Call(context.Background(), "a1", "a", stdioDef(), "echo", echoArgs(t, "x")); err != nil {
		t.Fatal(err)
	}
	_, err := p.Call(context.Background(), "a1", "b", Def{Command: "other"}, "echo", echoArgs(t, "x"))
	if !errors.Is(err, ErrCapacity) {
		t.Fatalf("err = %v, want ErrCapacity", err)
	}
	// http upstreams do not count against the process cap.
	if _, err := p.Call(context.Background(), "a1", "h", Def{Type: "http", URL: "https://x"}, "echo", echoArgs(t, "x")); errors.Is(err, ErrCapacity) {
		t.Fatalf("http upstream hit the process cap: %v", err)
	}
}

func TestSweepClosesIdleAndInactive(t *testing.T) {
	var calls, dials atomic.Int32
	clk := &clock{t: time.Unix(1000, 0)}
	p := newTestPool(t, Options{IdleTimeout: 10 * time.Minute, Now: clk.Now, Dial: fakeDial(echoServer(&calls), &dials)})
	_, _ = p.Call(context.Background(), "a1", "up", stdioDef(), "echo", echoArgs(t, "x"))
	_, _ = p.Call(context.Background(), "a2", "up", stdioDef(), "echo", echoArgs(t, "x"))
	clk.Add(11 * time.Minute)
	p.Sweep(func(id string) bool { return id == "a1" })
	if n := p.entryCount(); n != 1 {
		t.Fatalf("entries after sweep = %d, want only the idle-but-active s1 entry", n)
	}
	if p.connected("a1", "up") {
		t.Fatal("idle stdio upstream must be disconnected")
	}
	// The next call reconnects.
	if _, err := p.Call(context.Background(), "a1", "up", stdioDef(), "echo", echoArgs(t, "y")); err != nil {
		t.Fatal(err)
	}
	if dials.Load() != 3 {
		t.Fatalf("dials = %d, want 3", dials.Load())
	}
}

func TestSweepNeverClosesAnInFlightCall(t *testing.T) {
	var calls, dials atomic.Int32
	clk := &clock{t: time.Unix(1000, 0)}
	started, release := make(chan struct{}), make(chan struct{})
	srv := echoServer(&calls)
	p := newTestPool(t, Options{IdleTimeout: time.Minute, Now: clk.Now, Dial: fakeDial(srv, &dials)})
	p.testHookBeforeCall = func() { close(started); <-release }
	done := make(chan error, 1)
	go func() {
		_, err := p.Call(context.Background(), "a1", "up", stdioDef(), "echo", echoArgs(t, "x"))
		done <- err
	}()
	<-started
	clk.Add(time.Hour)
	p.Sweep(func(string) bool { return true })
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("in-flight call failed after a sweep: %v", err)
	}
}

func TestCloseSessionRemovesEntries(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{Dial: fakeDial(echoServer(&calls), &dials)})
	_, _ = p.Call(context.Background(), "a1", "up", stdioDef(), "echo", echoArgs(t, "x"))
	_, _ = p.Call(context.Background(), "a2", "up", stdioDef(), "echo", echoArgs(t, "x"))
	p.CloseSession("a1")
	if n := p.entryCount(); n != 1 {
		t.Fatalf("entries = %d", n)
	}
}

func TestRealStdioUpstreamEnvAndProcessCleanup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("process groups are linux-only")
	}
	const secret = "STDIO-SECRET-1"
	p := newTestPool(t, Options{IdleTimeout: time.Hour})
	d := helperDef(secret)
	tools, err := p.Tools(context.Background(), "a1", "up", d)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tl := range tools {
		names[tl.Name] = true
	}
	if !names["echo"] || !names["env"] {
		t.Fatalf("tools = %v", names)
	}
	res, err := p.Call(context.Background(), "a1", "up", d, "env", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(textOf(res), "\nUPSTREAM_SECRET="+secret+"\n") && !strings.HasSuffix(textOf(res), "\nUPSTREAM_SECRET="+secret) {
		t.Fatalf("the definition's env did not reach the process: %q", textOf(res))
	}
	pid := p.pid("a1", "up")
	if pid == 0 {
		t.Fatal("no pid recorded for a stdio upstream")
	}
	p.CloseSession("a1")
	if processAlive(pid) {
		t.Fatalf("process %d still alive after CloseSession", pid)
	}
}

func TestToolsErrorsNeverContainSecrets(t *testing.T) {
	const secret = "URL-SECRET-TOKEN"
	var dials atomic.Int32
	p := newTestPool(t, Options{Dial: fakeDial(nil, &dials)})
	d := Def{Type: "http", URL: "https://example.invalid/mcp?token=" + secret, Headers: map[string]string{"Authorization": "Bearer " + secret}}
	_, err := p.Tools(context.Background(), "a1", "up", d)
	if err == nil {
		t.Fatal("expected an error")
	}
	if got := err.Error(); containsAny(got, secret) {
		t.Fatalf("error leaks a secret: %q", got)
	}
}

func TestUpstreamRPCErrorKeepsConnectionAndHidesText(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{Dial: fakeDial(echoServer(&calls), &dials)})
	for range 2 {
		_, err := p.Call(context.Background(), "a1", "up", stdioDef(), "no_such_tool", nil)
		if err == nil || errors.Is(err, ErrUnavailable) {
			t.Fatalf("err = %v, want an upstream rejection", err)
		}
		if strings.Contains(err.Error(), "no_such_tool") {
			t.Fatalf("upstream text echoed: %v", err)
		}
	}
	if dials.Load() != 1 {
		t.Fatalf("dials = %d, an upstream-answered error must not drop the connection", dials.Load())
	}
}

func TestCallAfterCloseSessionDoesNotLeakAConnection(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{Dial: fakeDial(echoServer(&calls), &dials)})
	e, err := p.get("a1", "up", stdioDef())
	if err != nil {
		t.Fatal(err)
	}
	p.CloseSession("a1")
	if _, _, _, err := e.ensure(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, a retired entry must not redial", err)
	}
	if dials.Load() != 0 {
		t.Fatalf("dials = %d", dials.Load())
	}
}

func TestConcurrentCallsSweepAndCloseSession(t *testing.T) {
	var calls, dials atomic.Int32
	clk := &clock{t: time.Unix(1000, 0)}
	p := newTestPool(t, Options{IdleTimeout: time.Millisecond, Now: clk.Now, Dial: fakeDial(echoServer(&calls), &dials)})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 30 {
				_, _ = p.Call(context.Background(), "a1", "up", stdioDef(), "echo", echoArgs(t, "x"))
				_, _ = p.Tools(context.Background(), "a1", "up", stdioDef())
			}
		})
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 30 {
			clk.Add(time.Hour)
			p.Sweep(func(string) bool { return true })
		}
	}()
	go func() {
		defer wg.Done()
		for range 30 {
			p.CloseSession("a1")
		}
	}()
	wg.Wait()
	p.CloseSession("a1")
	if n := p.entryCount(); n != 0 {
		t.Fatalf("entries = %d", n)
	}
}

func TestHTTPClientDoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer other.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t" {
			t.Errorf("header not sent")
		}
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer src.Close()
	e := &entry{def: Def{Type: "http", URL: src.URL, Headers: map[string]string{"Authorization": "Bearer t"}}}
	resp, err := (&Pool{}).httpClient(e, &sizeGuard{}).Get(src.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || hits.Load() != 0 {
		t.Fatalf("status = %d, redirect target hits = %d", resp.StatusCode, hits.Load())
	}
}

// realRoundTrip serves Tools and Call through a pool with no Dial seam and
// checks that canceling the context of the first call does not break the next.
func realRoundTrip(t *testing.T, d Def, tools ...string) {
	t.Helper()
	p := newTestPool(t, Options{IdleTimeout: time.Hour})
	// Close before the caller's httptest server does: a live SSE stream would
	// make that server's Close wait.
	defer p.Close()
	ctx1, cancel1 := context.WithCancel(context.Background())
	list, err := p.Tools(ctx1, "a1", "up", d)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tl := range list {
		names[tl.Name] = true
	}
	for _, n := range tools {
		if !names[n] {
			t.Fatalf("tool %q missing: %v", n, names)
		}
	}
	res, err := p.Call(ctx1, "a1", "up", d, "echo", echoArgs(t, "one"))
	if err != nil || textOf(res) != "echo:one" {
		t.Fatalf("first call: %q, %v", textOf(res), err)
	}
	cancel1()
	res, err = p.Call(context.Background(), "a1", "up", d, "echo", echoArgs(t, "two"))
	if err != nil || textOf(res) != "echo:two" {
		t.Fatalf("call after the first request context ended: %q, %v", textOf(res), err)
	}
}

func TestRealSSEUpstream(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(mcp.NewSSEHandler(func(*http.Request) *mcp.Server { return echoServer(&calls) }, nil))
	defer srv.Close()
	realRoundTrip(t, Def{Type: "sse", URL: srv.URL}, "echo")
}

func TestRealStreamableHTTPUpstream(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return echoServer(&calls) }, &mcp.StreamableHTTPOptions{Stateless: true}))
	defer srv.Close()
	realRoundTrip(t, Def{Type: "http", URL: srv.URL}, "echo")
}

func TestRealStdioSurvivesCanceledFirstContext(t *testing.T) {
	realRoundTrip(t, helperDef("x"), "echo", "env")
}

func TestHeadersOnlyGoToTheDefinitionsOrigin(t *testing.T) {
	var foreign atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreign.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Errorf("the foreign host received the Authorization header")
		}
	}))
	defer other.Close()
	var sawHeader atomic.Bool
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawHeader.Store(r.Header.Get("Authorization") == "Bearer t")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: endpoint\ndata: " + other.URL + "/msg\n\n"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer src.Close()
	p := newTestPool(t, Options{})
	defer p.Close()
	d := Def{Type: "sse", URL: src.URL, Headers: map[string]string{"Authorization": "Bearer t"}}
	if _, err := p.Tools(context.Background(), "a1", "up", d); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if !sawHeader.Load() {
		t.Fatal("the definition's own origin did not get the header")
	}
	if foreign.Load() != 0 {
		t.Fatalf("the foreign host got %d requests", foreign.Load())
	}
}

func TestCanceledCallerKeepsTheConnection(t *testing.T) {
	var calls, dials atomic.Int32
	blockStarted, holdStarted, release := make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{})
	p := newTestPool(t, Options{Dial: fakeDial(blockingServer(&calls, blockStarted, holdStarted, release), &dials)})
	ctx := context.Background()
	held := make(chan error, 1)
	go func() {
		_, err := p.Call(ctx, "a1", "up", stdioDef(), "hold", nil)
		held <- err
	}()
	<-holdStarted
	cctx, cancel := context.WithCancel(ctx)
	blocked := make(chan error, 1)
	go func() {
		_, err := p.Call(cctx, "a1", "up", stdioDef(), "block", nil)
		blocked <- err
	}()
	<-blockStarted
	cancel()
	err := <-blocked
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want the context error", err)
	}
	// A canceled Tools call is no transport failure either.
	if _, err := p.Tools(cctx, "a1", "up", stdioDef()); !errors.Is(err, context.Canceled) {
		t.Fatalf("tools err = %v", err)
	}
	// The concurrent call on the same connection is unaffected.
	close(release)
	if err := <-held; err != nil {
		t.Fatalf("in-flight call broke: %v", err)
	}
	// No backoff, no redial: the clock never moved.
	if res, err := p.Call(ctx, "a1", "up", stdioDef(), "echo", echoArgs(t, "x")); err != nil || textOf(res) != "echo:x" {
		t.Fatalf("next call: %v", err)
	}
	if dials.Load() != 1 {
		t.Fatalf("dials = %d, want 1", dials.Load())
	}
}

func TestOptionsPathResolvesBareCommands(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "only-here"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	p := newTestPool(t, Options{Path: dir})
	got, err := p.lookPath("only-here")
	if err != nil || got != filepath.Join(dir, "only-here") {
		t.Fatalf("lookPath = %q, %v", got, err)
	}
	if _, err := p.lookPath("definitely-not-installed-anywhere"); err == nil {
		t.Fatal("a missing command was found")
	}
	// Not found surfaces as the value-free ErrUnavailable.
	_, err = p.Tools(context.Background(), "a1", "up", Def{Command: "definitely-not-installed-anywhere"})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	// The script is only reachable through Options.Path, not the server's PATH.
	q := newTestPool(t, Options{})
	if _, err := q.lookPath("only-here"); err == nil {
		t.Fatal("found through the process PATH")
	}
}

func TestSweepDoesNotRemoveARecreatedEntry(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{Dial: fakeDial(echoServer(&calls), &dials)})
	if _, err := p.Call(context.Background(), "a1", "up", stdioDef(), "echo", echoArgs(t, "x")); err != nil {
		t.Fatal(err)
	}
	// Between Sweep's snapshot and its removal, the session is closed and a late
	// call recreates the same key.
	p.testHookSweepRemove = func() {
		p.testHookSweepRemove = nil
		p.CloseSession("a1")
		if _, err := p.Call(context.Background(), "a1", "up", stdioDef(), "echo", echoArgs(t, "y")); err != nil {
			t.Error(err)
		}
	}
	p.Sweep(func(string) bool { return false })
	if n := p.entryCount(); n != 1 || !p.connected("a1", "up") {
		t.Fatalf("entries = %d, connected = %v: the new entry was orphaned", n, p.connected("a1", "up"))
	}
	if p.procCount() != 1 {
		t.Fatalf("procs = %d", p.procCount())
	}
	p.CloseSession("a1")
	if p.procCount() != 0 {
		t.Fatalf("procs = %d after close", p.procCount())
	}
}

func TestCloseAccounting(t *testing.T) {
	var calls, dials, closes atomic.Int32
	clk := &clock{t: time.Unix(1000, 0)}
	p := newTestPool(t, Options{IdleTimeout: time.Minute, Now: clk.Now, Dial: recordingDial(echoServer(&calls), &dials, &closes)})
	call := func(sid string, d Def) {
		t.Helper()
		if _, err := p.Call(context.Background(), sid, "up", d, "echo", echoArgs(t, "x")); err != nil {
			t.Fatal(err)
		}
	}
	d1 := Def{Command: "c", Env: map[string]string{"T": "1"}}
	d2 := Def{Command: "c", Env: map[string]string{"T": "2"}}
	call("a1", d1)
	call("a1", d2) // definition change
	if closes.Load() != 1 || p.procCount() != 1 {
		t.Fatalf("after change: closes = %d, procs = %d", closes.Load(), p.procCount())
	}
	clk.Add(time.Hour)
	p.Sweep(func(string) bool { return true }) // idle
	if closes.Load() != 2 || p.procCount() != 0 {
		t.Fatalf("after sweep: closes = %d, procs = %d", closes.Load(), p.procCount())
	}
	call("a1", d2)
	call("a2", d2)
	p.CloseSession("a1")
	if closes.Load() != 3 || p.procCount() != 1 {
		t.Fatalf("after CloseSession: closes = %d, procs = %d", closes.Load(), p.procCount())
	}
	p.Sweep(func(string) bool { return false }) // inactive
	if closes.Load() != 4 || p.procCount() != 0 || p.entryCount() != 0 {
		t.Fatalf("after inactive sweep: closes = %d, procs = %d, entries = %d", closes.Load(), p.procCount(), p.entryCount())
	}
}

func TestRealStdioChildEnvironmentIsMinimal(t *testing.T) {
	t.Setenv("UPSTREAM_PARENT_SENTINEL", "x")
	t.Setenv("HOME", "/tmp/home-x")
	t.Setenv("USER", "user-x")
	t.Setenv("LANG", "lang-x")
	p := newTestPool(t, Options{Path: "/usr/bin:/bin:" + filepath.Dir(os.Args[0])})
	d := helperDef("sek")
	res, err := p.Call(context.Background(), "a1", "up", d, "env", nil)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(textOf(res), "\n")
	has := map[string]bool{}
	for _, l := range lines {
		has[l] = true
		if strings.HasPrefix(l, "UPSTREAM_PARENT_SENTINEL=") {
			t.Fatalf("parent environment leaked: %q", l)
		}
	}
	for _, want := range []string{"HOME=/tmp/home-x", "USER=user-x", "LANG=lang-x", "PATH=/usr/bin:/bin:" + filepath.Dir(os.Args[0]), "UPSTREAM_HELPER=1", "UPSTREAM_SECRET=sek"} {
		if !has[want] {
			t.Errorf("child environment lacks %q", want)
		}
	}
}

func TestCloseSessionKillsTheWholeProcessGroup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("process groups are linux-only")
	}
	p := newTestPool(t, Options{})
	d := helperDef("x")
	d.Env["UPSTREAM_IGNORE_EOF"] = "1"
	res, err := p.Call(context.Background(), "a1", "up", d, "spawn", nil)
	if err != nil {
		t.Fatal(err)
	}
	grandchild, err := strconv.Atoi(textOf(res))
	if err != nil {
		t.Fatalf("spawn result %q: %v", textOf(res), err)
	}
	t.Cleanup(func() { _ = syscall.Kill(grandchild, syscall.SIGKILL) })
	child := p.pid("a1", "up")
	if child == 0 || !processAlive(child) || !processAlive(grandchild) {
		t.Fatalf("child %d / grandchild %d not running", child, grandchild)
	}
	start := time.Now()
	p.CloseSession("a1")
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("CloseSession took %v", took)
	}
	if !waitDead(child) {
		t.Errorf("child %d survived CloseSession", child)
	}
	if !waitDead(grandchild) {
		t.Errorf("grandchild %d survived CloseSession", grandchild)
	}
}

func TestInactiveSessionCreatesNoEntryAndNeverDials(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{
		Dial:   fakeDial(echoServer(&calls), &dials),
		Active: func(id string) bool { return id != "revoked" },
	})
	if _, err := p.get("revoked", "up", stdioDef()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("get err = %v", err)
	}
	if _, err := p.Tools(context.Background(), "revoked", "up", stdioDef()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Tools err = %v", err)
	}
	if _, err := p.Call(context.Background(), "revoked", "up", stdioDef(), "echo", echoArgs(t, "x")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Call err = %v", err)
	}
	if n := p.entryCount(); n != 0 || dials.Load() != 0 {
		t.Fatalf("entries = %d, dials = %d, want none", n, dials.Load())
	}
}

func TestSessionRevokedBetweenGetAndEnsureDoesNotDial(t *testing.T) {
	var calls, dials atomic.Int32
	var revoked atomic.Bool
	p := newTestPool(t, Options{
		Dial:   fakeDial(echoServer(&calls), &dials),
		Active: func(string) bool { return !revoked.Load() },
	})
	e, err := p.get("a1", "up", stdioDef())
	if err != nil {
		t.Fatal(err)
	}
	revoked.Store(true) // the revoke lands after the caller's own check and get
	if _, _, _, err := e.ensure(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("ensure err = %v", err)
	}
	if dials.Load() != 0 {
		t.Fatalf("dials = %d, a revoked session must not start a process", dials.Load())
	}
}

func cwdOf(t *testing.T, p *Pool, session string) string {
	t.Helper()
	res, err := p.Call(context.Background(), session, "up", helperDef("s"), "cwd", nil)
	if err != nil {
		t.Fatal(err)
	}
	return textOf(res)
}

func TestSessionsGetSeparateWorkingDirectories(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("process groups are linux-only")
	}
	stateDir := filepath.Join(t.TempDir(), "upstream")
	p := newTestPool(t, Options{StateDir: stateDir})
	cwdA, cwdB := cwdOf(t, p, "a1"), cwdOf(t, p, "a2")
	if cwdA == cwdB {
		t.Fatalf("sessions share the working directory %q", cwdA)
	}
	for id, got := range map[string]string{"a1": cwdA, "a2": cwdB} {
		want := filepath.Join(stateDir, id)
		if g, _ := filepath.EvalSymlinks(got); g != want {
			t.Errorf("session %s cwd = %q, want %q", id, got, want)
		}
		st, err := os.Stat(want)
		if err != nil || st.Mode().Perm() != 0o700 {
			t.Errorf("session dir %s: %v, %v; want mode 0700", want, st, err)
		}
	}
	if st, err := os.Stat(stateDir); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("state dir: %v, %v; want mode 0700", st, err)
	}
	// State written by one session's upstream is not visible to the other's.
	if err := os.WriteFile(filepath.Join(stateDir, "a1", "memory.json"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "a2", "memory.json")); err == nil {
		t.Fatal("file leaked into the other session's directory")
	}
	p.CloseSession("a1")
	if _, err := os.Stat(filepath.Join(stateDir, "a1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CloseSession left the session directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "a2")); err != nil {
		t.Fatalf("CloseSession removed another session's directory: %v", err)
	}
}

func TestSweepRemovesTheDirectoryOfAnInactiveSession(t *testing.T) {
	var calls, dials atomic.Int32
	stateDir := filepath.Join(t.TempDir(), "upstream")
	p := newTestPool(t, Options{StateDir: stateDir, Dial: fakeDial(echoServer(&calls), &dials)})
	for _, id := range []string{"a1", "a2"} {
		if _, err := p.Call(context.Background(), id, "up", stdioDef(), "echo", echoArgs(t, "x")); err != nil {
			t.Fatal(err)
		}
	}
	p.Sweep(func(id string) bool { return id == "a2" })
	if _, err := os.Stat(filepath.Join(stateDir, "a1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inactive session directory kept: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "a2")); err != nil {
		t.Fatalf("active session directory removed: %v", err)
	}
}

func TestInvalidSessionIDsNeverReachTheFilesystem(t *testing.T) {
	for _, id := range []string{"../victim", "a/b", "..", ".", "", "A1", "a1/../../victim", "zz", strings.Repeat("a", 65)} {
		t.Run(id, func(t *testing.T) {
			root := t.TempDir()
			stateDir := filepath.Join(root, "state", "upstream")
			victim := filepath.Join(root, "state", "victim")
			if err := os.MkdirAll(victim, 0o700); err != nil {
				t.Fatal(err)
			}
			var calls, dials atomic.Int32
			p := newTestPool(t, Options{StateDir: stateDir, Dial: fakeDial(echoServer(&calls), &dials)})
			if _, err := p.Tools(context.Background(), id, "up", stdioDef()); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("err = %v, want ErrUnavailable", err)
			}
			if dials.Load() != 0 {
				t.Fatal("dialed with an invalid session id")
			}
			p.Sweep(func(string) bool { return false })
			p.CloseSession(id)
			if _, err := os.Stat(victim); err != nil {
				t.Fatalf("directory outside StateDir touched: %v", err)
			}
			if _, err := os.Stat(stateDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("state dir created for an invalid id: %v", err)
			}
			if got := listNames(t, filepath.Join(root, "state")); len(got) != 1 || got[0] != "victim" {
				t.Fatalf("entries next to the state dir: %v", got)
			}
		})
	}
}

func listNames(t *testing.T, dir string) []string {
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

func TestExistingStateDirIsTightenedTo0700(t *testing.T) {
	var calls, dials atomic.Int32
	stateDir := filepath.Join(t.TempDir(), "upstream")
	if err := os.Mkdir(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(stateDir, "a1"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := newTestPool(t, Options{StateDir: stateDir, Dial: fakeDial(echoServer(&calls), &dials)})
	if _, err := p.Tools(context.Background(), "a1", "up", stdioDef()); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{stateDir, filepath.Join(stateDir, "a1")} {
		if st, err := os.Stat(d); err != nil || st.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v, %v; want mode 0700", d, st, err)
		}
	}
}

func TestRelativePathEntriesAreSkipped(t *testing.T) {
	cwd := t.TempDir()
	abs := t.TempDir()
	script := []byte("#!/bin/sh\nexit 0\n")
	for _, f := range []string{filepath.Join(cwd, "tool"), filepath.Join(abs, "other")} {
		if err := os.WriteFile(f, script, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(cwd)
	for _, rel := range []string{".", "", "./", "../" + filepath.Base(cwd)} {
		p := newTestPool(t, Options{Path: rel + ":" + abs})
		if got, err := p.lookPath("tool"); err == nil {
			t.Errorf("relative PATH entry %q used: %q", rel, got)
		}
		_, err := p.Tools(context.Background(), "a1", "up", Def{Command: "tool"})
		if !errors.Is(err, ErrUnavailable) {
			t.Errorf("entry %q: err = %v, want ErrUnavailable", rel, err)
		}
		if got, err := p.lookPath("other"); err != nil || got != filepath.Join(abs, "other") {
			t.Errorf("absolute entry after %q: %q, %v", rel, got, err)
		}
	}
}

func TestRetireExceptClosesOnlyWhatTheSetNoLongerHas(t *testing.T) {
	var calls, dials, closes atomic.Int32
	p := newTestPool(t, Options{Dial: recordingDial(echoServer(&calls), &dials, &closes)})
	ctx := context.Background()
	defs := map[string]Def{"keep": {Command: "k"}, "changed": {Command: "c1"}, "gone": {Command: "g"}}
	for name, d := range defs {
		if _, err := p.Call(ctx, "a1", name, d, "echo", echoArgs(t, "x")); err != nil {
			t.Fatal(err)
		}
	}
	other := stdioDef()
	if _, err := p.Call(ctx, "a2", "keep", other, "echo", echoArgs(t, "x")); err != nil {
		t.Fatal(err)
	}
	if dials.Load() != 4 || p.procCount() != 4 {
		t.Fatalf("setup: dials = %d, procs = %d", dials.Load(), p.procCount())
	}
	newChanged := Def{Command: "c2"}
	p.RetireExcept("a1", map[string]string{"keep": defs["keep"].Hash(), "changed": newChanged.Hash()})
	if !p.connected("a1", "keep") {
		t.Fatal("an upstream still in the set was closed")
	}
	if p.find("a1", "changed") != nil || p.find("a1", "gone") != nil {
		t.Fatal("a changed or removed upstream is still in the pool")
	}
	if !p.connected("a2", "keep") {
		t.Fatal("another session's upstream was touched")
	}
	if closes.Load() != 2 || p.procCount() != 2 {
		t.Fatalf("closes = %d, procs = %d, want 2 and 2", closes.Load(), p.procCount())
	}
	if _, err := p.Call(ctx, "a1", "keep", defs["keep"], "echo", echoArgs(t, "y")); err != nil {
		t.Fatal(err)
	}
	if dials.Load() != 4 {
		t.Fatalf("dials = %d: the kept upstream was redialed", dials.Load())
	}
	p.RetireExcept("a1", map[string]string{})
	if p.SessionCount("a1") != 0 || p.connected("a1", "keep") {
		t.Fatal("an empty set must close every entry of the session")
	}
	if !p.connected("a2", "keep") || p.procCount() != 1 || closes.Load() != 3 {
		t.Fatalf("a2 connected = %v, procs = %d, closes = %d", p.connected("a2", "keep"), p.procCount(), closes.Load())
	}
	p.RetireExcept("a1", nil) // nothing left, and a nil set is the empty set
	p.RetireExcept("ff", nil) // unknown session
}

func TestRetireExceptStopsTheProcessAndKeepsTheSessionDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("process groups are linux-only")
	}
	stateDir := filepath.Join(t.TempDir(), "upstream")
	p := newTestPool(t, Options{StateDir: stateDir, IdleTimeout: time.Hour})
	d := helperDef("S")
	if _, err := p.Call(context.Background(), "a1", "up", d, "echo", echoArgs(t, "x")); err != nil {
		t.Fatal(err)
	}
	pid := p.pid("a1", "up")
	if pid == 0 {
		t.Fatal("no pid recorded")
	}
	p.RetireExcept("a1", map[string]string{})
	if !waitDead(pid) {
		t.Fatalf("process %d still alive after RetireExcept", pid)
	}
	if p.procCount() != 0 {
		t.Fatalf("procs = %d, want 0", p.procCount())
	}
	if _, err := os.Stat(filepath.Join(stateDir, "a1")); err != nil {
		t.Fatalf("the session directory must stay while the session lives: %v", err)
	}
}

func groupOf(m map[string]string) func(string) (string, bool) {
	return func(s string) (string, bool) { return m[s], true }
}

func TestUnknownGroupRefusesTheDial(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{
		Dial:       fakeDial(echoServer(&calls), &dials),
		Group:      func(string) (string, bool) { return "", false },
		GroupLimit: func(string) int { return 8 },
	})
	if err := callStdio(p, "a1", "u"); !errors.Is(err, ErrCapacity) {
		t.Fatalf("err = %v, want ErrCapacity when the group cannot be determined", err)
	}
	if dials.Load() != 0 || p.procCount() != 0 {
		t.Fatalf("dials = %d, procs = %d", dials.Load(), p.procCount())
	}
}

func callStdio(p *Pool, session, name string) error {
	_, err := p.Call(context.Background(), session, name, Def{Command: "c-" + name}, "echo", json.RawMessage(`{"text":"x"}`))
	return err
}

func TestGroupQuotaKeepsLocalSessionsRunning(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{
		MaxProcesses: 8,
		Dial:         fakeDial(echoServer(&calls), &dials),
		Group:        groupOf(map[string]string{"b1": "h1", "b2": "h1"}),
		GroupLimit:   func(string) int { return 2 },
	})
	for _, n := range []string{"a", "b"} {
		if err := callStdio(p, "b1", n); err != nil {
			t.Fatal(err)
		}
	}
	if err := callStdio(p, "b2", "c"); !errors.Is(err, ErrCapacity) {
		t.Fatalf("remote host over its quota: err = %v, want ErrCapacity", err)
	}
	if err := callStdio(p, "a1", "c"); err != nil {
		t.Fatalf("local session blocked by a remote host at quota: %v", err)
	}
}

func TestRemoteGroupsStopBeforeTheLocalReserve(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{
		MaxProcesses: 8,
		Dial:         fakeDial(echoServer(&calls), &dials),
		Group:        groupOf(map[string]string{"b1": "h1", "b2": "h2", "b3": "h3"}),
		GroupLimit:   func(string) int { return 8 },
	})
	sessions := []string{"b1", "b2", "b3"}
	n := 0
	for i := range 6 {
		if err := callStdio(p, sessions[i%3], "u"+strconv.Itoa(i)); err != nil {
			t.Fatalf("remote process %d: %v", i, err)
		}
		n++
	}
	if err := callStdio(p, "b1", "extra"); !errors.Is(err, ErrCapacity) {
		t.Fatalf("remote hosts took the local reserve: err = %v", err)
	}
	for i := range 2 {
		if err := callStdio(p, "a1", "l"+strconv.Itoa(i)); err != nil {
			t.Fatalf("local process %d inside the reserve: %v", i, err)
		}
	}
	if err := callStdio(p, "a1", "l2"); !errors.Is(err, ErrCapacity) {
		t.Fatalf("global cap not enforced: %v", err)
	}
}

func TestGroupQuotaIsFreedByCloseSession(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{
		MaxProcesses: 8,
		Dial:         fakeDial(echoServer(&calls), &dials),
		Group:        groupOf(map[string]string{"b1": "h1", "b2": "h1"}),
		GroupLimit:   func(string) int { return 1 },
	})
	if err := callStdio(p, "b1", "a"); err != nil {
		t.Fatal(err)
	}
	if err := callStdio(p, "b2", "a"); !errors.Is(err, ErrCapacity) {
		t.Fatalf("err = %v, want ErrCapacity", err)
	}
	p.CloseSession("b1")
	if err := callStdio(p, "b2", "a"); err != nil {
		t.Fatalf("quota not freed by CloseSession: %v", err)
	}
}

func TestGroupQuotaIsFreedWhenTheDefinitionChanges(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{
		MaxProcesses: 8,
		Dial:         fakeDial(echoServer(&calls), &dials),
		Group:        groupOf(map[string]string{"b1": "h1"}),
		GroupLimit:   func(string) int { return 1 },
	})
	for _, c := range []string{"one", "two", "three"} {
		if _, err := p.Call(context.Background(), "b1", "up", Def{Command: c}, "echo", echoArgs(t, "x")); err != nil {
			t.Fatalf("replacing the definition with %s: %v", c, err)
		}
	}
}

func TestCallAfterRetireExceptRefusesAReplacedDefinition(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{Dial: fakeDial(echoServer(&calls), &dials)})
	ctx := context.Background()
	oldD, newD := Def{Command: "old"}, Def{Command: "new"}
	if _, err := p.Call(ctx, "a1", "up", newD, "echo", echoArgs(t, "x")); err != nil {
		t.Fatal(err)
	}
	p.RetireExcept("a1", map[string]string{"up": newD.Hash()})
	if _, err := p.Call(ctx, "a1", "up", oldD, "echo", echoArgs(t, "x")); !errors.Is(err, ErrChanged) || err.Error() != "upstream changed" {
		t.Fatalf("Call with the replaced definition = %v", err)
	}
	if _, err := p.Tools(ctx, "a1", "up", oldD); !errors.Is(err, ErrChanged) {
		t.Fatalf("Tools with the replaced definition = %v", err)
	}
	if _, err := p.Call(ctx, "a1", "gone", oldD, "echo", echoArgs(t, "x")); !errors.Is(err, ErrChanged) {
		t.Fatalf("Call of a removed upstream = %v", err)
	}
	if !p.connected("a1", "up") || dials.Load() != 1 {
		t.Fatalf("the current entry was disturbed: connected %v, dials %d", p.connected("a1", "up"), dials.Load())
	}
	if _, err := p.Call(ctx, "a2", "up", oldD, "echo", echoArgs(t, "x")); err != nil {
		t.Fatalf("another session without a RetireExcept must behave as before: %v", err)
	}
	if _, err := p.Call(ctx, "a1", "up", newD, "echo", echoArgs(t, "x")); err != nil {
		t.Fatal(err)
	}
}

func TestReplacementRacingACallNeverStartsTheOldDefinition(t *testing.T) {
	oldD, newD := Def{Command: "old"}, Def{Command: "new"}
	for i := range 300 {
		var calls, dials, late atomic.Int32
		var retired atomic.Bool
		inner := fakeDial(echoServer(&calls), &dials)
		p := newTestPool(t, Options{Dial: func(d Def, env []string, dir string) (mcp.Transport, *exec.Cmd, error) {
			if d.Command == "old" && retired.Load() {
				late.Add(1)
			}
			return inner(d, env, dir)
		}})
		ctx := context.Background()
		if _, err := p.Call(ctx, "a1", "up", newD, "echo", echoArgs(t, "x")); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			p.RetireExcept("a1", map[string]string{"up": newD.Hash()})
			retired.Store(true)
		}()
		go func() {
			defer wg.Done()
			_, _ = p.Call(ctx, "a1", "up", oldD, "echo", echoArgs(t, "x"))
		}()
		wg.Wait()
		_, err := p.Call(ctx, "a1", "up", oldD, "echo", echoArgs(t, "x"))
		if !errors.Is(err, ErrChanged) {
			t.Fatalf("iteration %d: a call with the old definition after the replacement = %v", i, err)
		}
		if late.Load() != 0 || p.find("a1", "up") != nil && p.find("a1", "up").def.Hash() != newD.Hash() {
			t.Fatalf("iteration %d: the old definition was started after the replacement (late dials %d)", i, late.Load())
		}
	}
}

func TestRealStdioChildGetsExtraEnv(t *testing.T) {
	p := newTestPool(t, Options{Path: "/usr/bin:/bin:" + filepath.Dir(os.Args[0]), ExtraEnv: []string{"BROWSER=/x/gatekeeper-browser-open", "GATEKEEPER_BROWSER_SOCKET=/run/gk/browser.sock"}})
	res, err := p.Call(context.Background(), "a1", "up", helperDef("sek"), "env", nil)
	if err != nil {
		t.Fatal(err)
	}
	has := map[string]bool{}
	for l := range strings.SplitSeq(textOf(res), "\n") {
		has[l] = true
	}
	for _, want := range []string{"BROWSER=/x/gatekeeper-browser-open", "GATEKEEPER_BROWSER_SOCKET=/run/gk/browser.sock", "UPSTREAM_SECRET=sek"} {
		if !has[want] {
			t.Errorf("child environment lacks %q", want)
		}
	}
}
