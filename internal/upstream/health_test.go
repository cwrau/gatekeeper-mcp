package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const upstreamText = "upstream-secret-text"

type syncLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func captureLog(t *testing.T) *syncLog {
	t.Helper()
	l := &syncLog{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(l, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return l
}

type faultyServer struct {
	*httptest.Server
	fault atomic.Value
}

func newFaultyServer(t *testing.T) *faultyServer {
	t.Helper()
	var calls atomic.Int32
	srv := echoServer(&calls)
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	f := &faultyServer{}
	f.fault.Store("")
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(body, &msg)
		fault := f.fault.Load().(string)
		switch {
		case fault == "connect" && msg.Method != "":
			http.Error(w, upstreamText, http.StatusBadGateway)
		case fault == "list-rpc" && msg.Method == "tools/list":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(msg.ID) + `,"error":{"code":-32603,"message":"` + upstreamText + `"}}`))
		case fault == "list-http" && msg.Method == "tools/list", fault == "call-http" && msg.Method == "tools/call":
			http.Error(w, upstreamText, http.StatusInternalServerError)
		default:
			h.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *faultyServer) def() Def {
	return Def{Type: "http", URL: f.URL + "/secret-path", Auth: AuthNone, Headers: map[string]string{"X-Key": "header-secret"}}
}

type recFailing struct {
	mu            sync.Mutex
	got           []string
	undeliverable bool
	pending       bool
	done          func(bool)
}

func (r *recFailing) record(name, class string, done func(bool)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, name+": "+class)
	r.done = done
	if !r.pending {
		done(!r.undeliverable)
	}
}

func (r *recFailing) set(undeliverable bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.undeliverable = undeliverable
}

func (r *recFailing) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.got...)
}

func assertNoSecrets(t *testing.T, s string) {
	t.Helper()
	for _, secret := range []string{upstreamText, "secret-path", "header-secret", "127.0.0.1"} {
		if strings.Contains(s, secret) {
			t.Errorf("%q leaked into %s", secret, s)
		}
	}
}

func TestUpstreamFailuresLogASafeClass(t *testing.T) {
	for _, tc := range []struct{ fault, want string }{
		{"connect", `msg="upstream connect failed" session_id=a1 upstream=up error="HTTP status 502"`},
		{"list-rpc", `msg="upstream tools/list failed" session_id=a1 upstream=up error="JSON-RPC code -32603"`},
		{"list-http", `msg="upstream tools/list failed" session_id=a1 upstream=up error="HTTP status 500"`},
		{"call-http", `msg="upstream tools/call failed" session_id=a1 upstream=up error="HTTP status 500"`},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			log := captureLog(t)
			srv := newFaultyServer(t)
			srv.fault.Store(tc.fault)
			p := newTestPool(t, Options{})
			var err error
			if tc.fault == "call-http" {
				_, err = p.Call(context.Background(), "a1", "up", srv.def(), "echo", echoArgs(t, "x"))
			} else {
				_, err = p.Tools(context.Background(), "a1", "up", srv.def())
			}
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(log.String(), tc.want) {
				t.Errorf("log lacks %s:\n%s", tc.want, log)
			}
			assertNoSecrets(t, log.String())
			assertNoSecrets(t, err.Error())
		})
	}
}

func TestToolsListRejectedByTheUpstreamSaysTheCode(t *testing.T) {
	srv := newFaultyServer(t)
	srv.fault.Store("list-rpc")
	p := newTestPool(t, Options{})
	_, err := p.Tools(context.Background(), "a1", "up", srv.def())
	if err == nil || err.Error() != "upstream rejected the call: code -32603" {
		t.Fatalf("err = %v", err)
	}
	if !p.connected("a1", "up") {
		t.Error("an answered tools/list dropped the connection")
	}
}

func TestDialErrorsAreClassified(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := "http://" + l.Addr().String() + "/secret-path"
	_ = l.Close()
	for _, tc := range []struct {
		name string
		d    Def
		want string
	}{
		{"refused", Def{Type: "http", URL: refused, Auth: AuthNone}, `msg="upstream connect failed" session_id=a1 upstream=up error="connection refused"`},
		{"dns", Def{Type: "http", URL: "http://nothing.invalid/secret-path", Auth: AuthNone}, `msg="upstream connect failed" session_id=a1 upstream=up error="DNS lookup failed"`},
		{"command", Def{Command: "gatekeeper-test-no-such-command"}, `msg="upstream dial failed" session_id=a1 upstream=up error="command not found"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := captureLog(t)
			p := newTestPool(t, Options{})
			if _, err := p.Tools(context.Background(), "a1", "up", tc.d); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("err = %v, want ErrUnavailable", err)
			}
			if !strings.Contains(log.String(), tc.want) {
				t.Errorf("log lacks %s:\n%s", tc.want, log)
			}
			assertNoSecrets(t, log.String())
		})
	}
}

func TestAFailingUpstreamIsReportedOnceUntilItRecovers(t *testing.T) {
	for _, fault := range []string{"connect", "list-rpc", "list-http"} {
		t.Run(fault, func(t *testing.T) {
			captureLog(t)
			srv := newFaultyServer(t)
			clk := &clock{t: time.Unix(1_000_000, 0)}
			rec := &recFailing{}
			p := newTestPool(t, Options{Now: clk.Now, OnFailing: rec.record})
			try := func(session string, times int) {
				for range times {
					clk.Add(time.Minute)
					_, _ = p.Tools(context.Background(), session, "up", srv.def())
				}
			}
			srv.fault.Store(fault)
			try("a1", failingAfter-1)
			if got := rec.list(); len(got) != 0 {
				t.Fatalf("reported too early: %v", got)
			}
			try("a2", 1)
			try("a1", 3)
			got := rec.list()
			if len(got) != 1 || !strings.HasPrefix(got[0], "up: ") {
				t.Fatalf("reports = %v, want exactly one", got)
			}
			assertNoSecrets(t, got[0])
			srv.fault.Store("")
			try("a1", 1)
			if len(rec.list()) != 1 {
				t.Fatalf("recovery reported: %v", rec.list())
			}
			srv.fault.Store(fault)
			p.CloseSession("a1")
			try("a1", failingAfter)
			if got := rec.list(); len(got) != 2 {
				t.Fatalf("a new outage is not reported: %v", got)
			}
		})
	}
}

func TestAShortOutageIsNotReported(t *testing.T) {
	captureLog(t)
	srv := newFaultyServer(t)
	srv.fault.Store("list-rpc")
	clk := &clock{t: time.Unix(1_000_000, 0)}
	rec := &recFailing{}
	p := newTestPool(t, Options{Now: clk.Now, OnFailing: rec.record})
	for range failingAfter + 2 {
		_, _ = p.Tools(context.Background(), "a1", "up", srv.def())
	}
	if got := rec.list(); len(got) != 0 {
		t.Fatalf("reported within %s: %v", failingFor, got)
	}
}

func TestAWorkingCallDoesNotHideABrokenToolList(t *testing.T) {
	captureLog(t)
	srv := newFaultyServer(t)
	srv.fault.Store("list-rpc")
	clk := &clock{t: time.Unix(1_000_000, 0)}
	rec := &recFailing{}
	p := newTestPool(t, Options{Now: clk.Now, OnFailing: rec.record})
	for range failingAfter * 2 {
		clk.Add(time.Minute)
		_, _ = p.Tools(context.Background(), "a1", "up", srv.def())
		if _, err := p.Call(context.Background(), "a1", "up", srv.def(), "echo", echoArgs(t, "x")); err != nil {
			t.Fatal(err)
		}
	}
	if got := rec.list(); len(got) != 1 {
		t.Fatalf("reports = %v, want exactly one", got)
	}
}

func TestOurOwnCloseIsNotAnUpstreamFailure(t *testing.T) {
	log := captureLog(t)
	var calls, dials atomic.Int32
	p := newTestPool(t, Options{Dial: fakeDial(echoServer(&calls), &dials)})
	p.testHookBeforeCall = func() { p.CloseSession("a1") }
	if _, err := p.Call(context.Background(), "a1", "up", stdioDef(), "echo", echoArgs(t, "x")); err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(log.String(), "upstream tools/call failed") {
		t.Errorf("logged as an upstream failure:\n%s", log)
	}
}

func TestOneOldListFailureDoesNotCountForLaterCalls(t *testing.T) {
	captureLog(t)
	srv := newFaultyServer(t)
	clk := &clock{t: time.Unix(1_000_000, 0)}
	rec := &recFailing{}
	p := newTestPool(t, Options{Now: clk.Now, OnFailing: rec.record})
	srv.fault.Store("list-rpc")
	_, _ = p.Tools(context.Background(), "a1", "up", srv.def())
	srv.fault.Store("call-http")
	for range failingAfter - 1 {
		clk.Add(time.Minute)
		_, _ = p.Call(context.Background(), "a1", "up", srv.def(), "echo", echoArgs(t, "x"))
	}
	if got := rec.list(); len(got) != 0 {
		t.Fatalf("reports = %v, want none", got)
	}
}

func failingPool(t *testing.T, rec *recFailing) func(times int) {
	t.Helper()
	captureLog(t)
	srv := newFaultyServer(t)
	srv.fault.Store("list-rpc")
	clk := &clock{t: time.Unix(1_000_000, 0)}
	p := newTestPool(t, Options{Now: clk.Now, OnFailing: rec.record})
	return func(times int) {
		for range times {
			clk.Add(time.Minute)
			_, _ = p.Tools(context.Background(), "a1", "up", srv.def())
		}
	}
}

func TestAnUndeliveredReportIsSentAgainLater(t *testing.T) {
	rec := &recFailing{undeliverable: true}
	fail := failingPool(t, rec)
	fail(failingAfter)
	if got := rec.list(); len(got) != 1 {
		t.Fatalf("reports = %v, want the first attempt", got)
	}
	minutes := int(reportRetry / time.Minute)
	fail(minutes - 1)
	if got := rec.list(); len(got) != 1 {
		t.Fatalf("tried again within %s: %v", reportRetry, got)
	}
	rec.set(false)
	fail(1)
	if got := rec.list(); len(got) != 2 {
		t.Fatalf("reports = %v, want a second attempt", got)
	}
	fail(3 * minutes)
	if got := rec.list(); len(got) != 2 {
		t.Fatalf("delivered report sent again: %v", got)
	}
}

func TestNoSecondReportWhileOneIsBeingSent(t *testing.T) {
	rec := &recFailing{pending: true}
	fail := failingPool(t, rec)
	later := failingAfter + 3*int(reportRetry/time.Minute)
	fail(later)
	if got := rec.list(); len(got) != 1 {
		t.Fatalf("reports = %v, want one in flight", got)
	}
	rec.done(false)
	fail(1)
	if got := rec.list(); len(got) != 2 {
		t.Fatalf("reports = %v, want another after the failed send", got)
	}
}

func TestOldOutagesMakeRoomForNewOnes(t *testing.T) {
	captureLog(t)
	clk := &clock{t: time.Unix(1_000_000, 0)}
	rec := &recFailing{}
	p := newTestPool(t, Options{Now: clk.Now, OnFailing: rec.record})
	failing := func(name string) {
		e := &entry{p: p, k: key{session: "a1", name: name}, def: stdioDef()}
		clk.Add(time.Minute)
		e.failed("upstream connect failed", "timeout", false)
	}
	for i := range maxOutages {
		failing("old" + strconv.Itoa(i))
	}
	for range failingAfter {
		failing("new")
	}
	if got := rec.list(); len(got) != 1 {
		t.Fatalf("reports = %v, want the new outage", got)
	}
}
