package upstream

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"time"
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
	tools, err := p.Tools(context.Background(), "s1", "up", stdioDef())
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || tools[0].Name != "echo" || tools[0].InputSchema == nil {
		t.Fatalf("tools = %+v", tools)
	}
	// Second call hits the cache: one dial in total.
	if _, err := p.Tools(context.Background(), "s1", "up", stdioDef()); err != nil {
		t.Fatal(err)
	}
	if dials.Load() != 1 {
		t.Fatalf("dials = %d, want 1", dials.Load())
	}
}

func TestCallRoundTrip(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{Dial: fakeDial(echoServer(&calls), &dials)})
	res, err := p.Call(context.Background(), "s1", "up", stdioDef(), "echo", echoArgs(t, "hi"))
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
	for _, sid := range []string{"s1", "s2"} {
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
	_, _ = p.Call(context.Background(), "s1", "up", d1, "echo", echoArgs(t, "a"))
	_, _ = p.Call(context.Background(), "s1", "up", d2, "echo", echoArgs(t, "b"))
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
	_, err := p.Call(context.Background(), "s1", "up", stdioDef(), "echo", nil)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	// Within the backoff window no new dial happens.
	if _, err := p.Call(context.Background(), "s1", "up", stdioDef(), "echo", nil); !errors.Is(err, ErrUnavailable) || dials.Load() != 1 {
		t.Fatalf("err = %v, dials = %d", err, dials.Load())
	}
	clk.Add(time.Minute)
	_, _ = p.Call(context.Background(), "s1", "up", stdioDef(), "echo", nil)
	if dials.Load() != 2 {
		t.Fatalf("dials after the window = %d, want 2", dials.Load())
	}
}

func TestProcessCap(t *testing.T) {
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{MaxProcesses: 1, Dial: fakeDial(echoServer(&calls), &dials)})
	if _, err := p.Call(context.Background(), "s1", "a", stdioDef(), "echo", echoArgs(t, "x")); err != nil {
		t.Fatal(err)
	}
	_, err := p.Call(context.Background(), "s1", "b", Def{Command: "other"}, "echo", echoArgs(t, "x"))
	if !errors.Is(err, ErrCapacity) {
		t.Fatalf("err = %v, want ErrCapacity", err)
	}
	// http upstreams do not count against the process cap.
	if _, err := p.Call(context.Background(), "s1", "h", Def{Type: "http", URL: "https://x"}, "echo", echoArgs(t, "x")); errors.Is(err, ErrCapacity) {
		t.Fatalf("http upstream hit the process cap: %v", err)
	}
}

func TestSweepClosesIdleAndInactive(t *testing.T) {
	var calls, dials atomic.Int32
	clk := &clock{t: time.Unix(1000, 0)}
	p := newTestPool(t, Options{IdleTimeout: 10 * time.Minute, Now: clk.Now, Dial: fakeDial(echoServer(&calls), &dials)})
	_, _ = p.Call(context.Background(), "s1", "up", stdioDef(), "echo", echoArgs(t, "x"))
	_, _ = p.Call(context.Background(), "s2", "up", stdioDef(), "echo", echoArgs(t, "x"))
	clk.Add(11 * time.Minute)
	p.Sweep(func(id string) bool { return id == "s1" })
	if n := p.entryCount(); n != 1 {
		t.Fatalf("entries after sweep = %d, want only the idle-but-active s1 entry", n)
	}
	if p.connected("s1", "up") {
		t.Fatal("idle stdio upstream must be disconnected")
	}
	// The next call reconnects.
	if _, err := p.Call(context.Background(), "s1", "up", stdioDef(), "echo", echoArgs(t, "y")); err != nil {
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
		_, err := p.Call(context.Background(), "s1", "up", stdioDef(), "echo", echoArgs(t, "x"))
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
	_, _ = p.Call(context.Background(), "s1", "up", stdioDef(), "echo", echoArgs(t, "x"))
	_, _ = p.Call(context.Background(), "s2", "up", stdioDef(), "echo", echoArgs(t, "x"))
	p.CloseSession("s1")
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
	tools, err := p.Tools(context.Background(), "s1", "up", d)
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
	res, err := p.Call(context.Background(), "s1", "up", d, "env", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(textOf(res), "\nUPSTREAM_SECRET="+secret+"\n") && !strings.HasSuffix(textOf(res), "\nUPSTREAM_SECRET="+secret) {
		t.Fatalf("the definition's env did not reach the process: %q", textOf(res))
	}
	pid := p.pid("s1", "up")
	if pid == 0 {
		t.Fatal("no pid recorded for a stdio upstream")
	}
	p.CloseSession("s1")
	if processAlive(pid) {
		t.Fatalf("process %d still alive after CloseSession", pid)
	}
}

func TestToolsErrorsNeverContainSecrets(t *testing.T) {
	const secret = "URL-SECRET-TOKEN"
	var dials atomic.Int32
	p := newTestPool(t, Options{Dial: fakeDial(nil, &dials)})
	d := Def{Type: "http", URL: "https://example.invalid/mcp?token=" + secret, Headers: map[string]string{"Authorization": "Bearer " + secret}}
	_, err := p.Tools(context.Background(), "s1", "up", d)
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
		_, err := p.Call(context.Background(), "s1", "up", stdioDef(), "no_such_tool", nil)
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
	e, err := p.get("s1", "up", stdioDef())
	if err != nil {
		t.Fatal(err)
	}
	p.CloseSession("s1")
	if _, _, err := e.ensure(context.Background()); !errors.Is(err, ErrUnavailable) {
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
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 30 {
				_, _ = p.Call(context.Background(), "s1", "up", stdioDef(), "echo", echoArgs(t, "x"))
				_, _ = p.Tools(context.Background(), "s1", "up", stdioDef())
			}
		}()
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
			p.CloseSession("s1")
		}
	}()
	wg.Wait()
	p.CloseSession("s1")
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
	resp, err := httpClient(Def{Type: "http", URL: src.URL, Headers: map[string]string{"Authorization": "Bearer t"}}).Get(src.URL)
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
	list, err := p.Tools(ctx1, "s1", "up", d)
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
	res, err := p.Call(ctx1, "s1", "up", d, "echo", echoArgs(t, "one"))
	if err != nil || textOf(res) != "echo:one" {
		t.Fatalf("first call: %q, %v", textOf(res), err)
	}
	cancel1()
	res, err = p.Call(context.Background(), "s1", "up", d, "echo", echoArgs(t, "two"))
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
	if _, err := p.Tools(context.Background(), "s1", "up", d); !errors.Is(err, ErrUnavailable) {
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
		_, err := p.Call(ctx, "s1", "up", stdioDef(), "hold", nil)
		held <- err
	}()
	<-holdStarted
	cctx, cancel := context.WithCancel(ctx)
	blocked := make(chan error, 1)
	go func() {
		_, err := p.Call(cctx, "s1", "up", stdioDef(), "block", nil)
		blocked <- err
	}()
	<-blockStarted
	cancel()
	err := <-blocked
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want the context error", err)
	}
	// A canceled Tools call is no transport failure either.
	if _, err := p.Tools(cctx, "s1", "up", stdioDef()); !errors.Is(err, context.Canceled) {
		t.Fatalf("tools err = %v", err)
	}
	// The concurrent call on the same connection is unaffected.
	close(release)
	if err := <-held; err != nil {
		t.Fatalf("in-flight call broke: %v", err)
	}
	// No backoff, no redial: the clock never moved.
	if res, err := p.Call(ctx, "s1", "up", stdioDef(), "echo", echoArgs(t, "x")); err != nil || textOf(res) != "echo:x" {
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
	_, err = p.Tools(context.Background(), "s1", "up", Def{Command: "definitely-not-installed-anywhere"})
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
	if _, err := p.Call(context.Background(), "s1", "up", stdioDef(), "echo", echoArgs(t, "x")); err != nil {
		t.Fatal(err)
	}
	// Between Sweep's snapshot and its removal, the session is closed and a late
	// call recreates the same key.
	p.testHookSweepRemove = func() {
		p.testHookSweepRemove = nil
		p.CloseSession("s1")
		if _, err := p.Call(context.Background(), "s1", "up", stdioDef(), "echo", echoArgs(t, "y")); err != nil {
			t.Error(err)
		}
	}
	p.Sweep(func(string) bool { return false })
	if n := p.entryCount(); n != 1 || !p.connected("s1", "up") {
		t.Fatalf("entries = %d, connected = %v: the new entry was orphaned", n, p.connected("s1", "up"))
	}
	if p.procCount() != 1 {
		t.Fatalf("procs = %d", p.procCount())
	}
	p.CloseSession("s1")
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
	call("s1", d1)
	call("s1", d2) // definition change
	if closes.Load() != 1 || p.procCount() != 1 {
		t.Fatalf("after change: closes = %d, procs = %d", closes.Load(), p.procCount())
	}
	clk.Add(time.Hour)
	p.Sweep(func(string) bool { return true }) // idle
	if closes.Load() != 2 || p.procCount() != 0 {
		t.Fatalf("after sweep: closes = %d, procs = %d", closes.Load(), p.procCount())
	}
	call("s1", d2)
	call("s2", d2)
	p.CloseSession("s1")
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
	res, err := p.Call(context.Background(), "s1", "up", d, "env", nil)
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
	res, err := p.Call(context.Background(), "s1", "up", d, "spawn", nil)
	if err != nil {
		t.Fatal(err)
	}
	grandchild, err := strconv.Atoi(textOf(res))
	if err != nil {
		t.Fatalf("spawn result %q: %v", textOf(res), err)
	}
	t.Cleanup(func() { _ = syscall.Kill(grandchild, syscall.SIGKILL) })
	child := p.pid("s1", "up")
	if child == 0 || !processAlive(child) || !processAlive(grandchild) {
		t.Fatalf("child %d / grandchild %d not running", child, grandchild)
	}
	start := time.Now()
	p.CloseSession("s1")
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
	e, err := p.get("s1", "up", stdioDef())
	if err != nil {
		t.Fatal(err)
	}
	revoked.Store(true) // the revoke lands after the caller's own check and get
	if _, _, err := e.ensure(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("ensure err = %v", err)
	}
	if dials.Load() != 0 {
		t.Fatalf("dials = %d, a revoked session must not start a process", dials.Load())
	}
}
