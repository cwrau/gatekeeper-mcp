package upstream

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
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
	if !names["echo"] || !names["pid"] {
		t.Fatalf("tools = %v", names)
	}
	res, err := p.Call(context.Background(), "s1", "up", d, "pid", nil)
	if err != nil {
		t.Fatal(err)
	}
	if textOf(res) != "env:"+secret {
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
	resp, err := httpClient(map[string]string{"Authorization": "Bearer t"}).Get(src.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || hits.Load() != 0 {
		t.Fatalf("status = %d, redirect target hits = %d", resp.StatusCode, hits.Load())
	}
}
