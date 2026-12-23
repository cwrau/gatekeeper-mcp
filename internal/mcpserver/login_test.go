package mcpserver

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

type noLog struct{}

func (noLog) PutAction(approval.ActionView) {}
func (noLog) DoneAction(string, string)     {}

type raisingOAuth struct {
	reg    *actions.Registry
	mu     sync.Mutex
	token  string
	raised chan string
}

func (o *raisingOAuth) login(token string) {
	o.mu.Lock()
	o.token = token
	o.mu.Unlock()
}

func (o *raisingOAuth) raise(kind actions.Kind, t upstream.OAuthTarget) error {
	a, isNew, err := o.reg.Raise(actions.Request{Kind: kind, Name: t.Name, DedupKey: "oauth:" + t.URL})
	if err != nil {
		return err
	}
	if isNew {
		o.raised <- a.ID
	}
	return a.Needed()
}

func (o *raisingOAuth) Token(_ context.Context, t upstream.OAuthTarget) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.token == "" {
		return "", o.raise(actions.OAuthLogin, t)
	}
	return o.token, nil
}

func (o *raisingOAuth) Unauthorized(_ context.Context, t upstream.OAuthTarget, _, _ string) (string, error) {
	return "", o.raise(actions.OAuthLogin, t)
}

func (o *raisingOAuth) Rejected(_ context.Context, t upstream.OAuthTarget, _ string) error {
	return o.raise(actions.OAuthLogin, t)
}

func (o *raisingOAuth) InsufficientScope(_ context.Context, t upstream.OAuthTarget, _, _ string) error {
	return o.raise(actions.OAuthScope, t)
}

type loginEnv struct {
	*proxyEnv
	o     *raisingOAuth
	reg   *actions.Registry
	wait  func(context.Context, string) (actions.Outcome, error)
	calls *atomic.Int32
	u     *Upstreams
	srv   *httptest.Server
}

func setupLogin(t *testing.T) *loginEnv {
	t.Helper()
	p := setupProxy(t, tier0Echo)
	e := &loginEnv{proxyEnv: p, calls: &atomic.Int32{}}
	e.reg = actions.New(noLog{}, nil, nil)
	t.Cleanup(func() { _ = e.reg.Stop() })
	e.o = &raisingOAuth{reg: e.reg, raised: make(chan string, 100)}
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return p.srvUp }, &mcp.StreamableHTTPOptions{Stateless: true})
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		call := bytes.Contains(b, []byte("tools/call"))
		switch auth := r.Header.Get("Authorization"); {
		case auth == "Bearer less" && call:
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="more"`)
			w.WriteHeader(http.StatusForbidden)
			return
		case auth != "Bearer good" && auth != "Bearer less":
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if call {
			e.calls.Add(1)
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(up.Close)
	pool := upstream.NewPool(upstream.Options{Transport: up.Client().Transport, OAuth: e.o})
	t.Cleanup(pool.Close)
	p.pool = pool
	def := upstream.Def{Type: "http", URL: up.URL + "/mcp"}
	if err := p.store.SetUpstreams(p.sessA.ID, map[string]session.StoredUpstream{
		"fake": {Name: "fake", Definition: def.Canonical(), Hash: def.Hash()},
	}); err != nil {
		t.Fatal(err)
	}
	deps := *p.deps
	deps.Policy = func() *policy.Config { return p.cfg }
	e.wait = e.reg.Wait
	deps.LoginWait = func(ctx context.Context, id string) (actions.Outcome, error) { return e.wait(ctx, id) }
	e.u = NewUpstreams(&deps, p.store, pool)
	e.srv = httptest.NewServer(Handler(&deps, p.store, WithUpstreams(pool)))
	t.Cleanup(e.srv.Close)
	return e
}

type callResult struct {
	res *mcp.CallToolResult
	err error
}

func (e *loginEnv) start(ctx context.Context) chan callResult {
	ch := make(chan callResult, 1)
	go func() {
		res, err := e.u.Call(ctx, e.sessA, "fake", "echo", []byte(`{"text":"x"}`))
		ch <- callResult{res, err}
	}()
	return ch
}

func pending(t *testing.T, ch chan callResult) {
	t.Helper()
	select {
	case r := <-ch:
		t.Fatalf("the call did not wait for the login: %+v %v", r.res, r.err)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestCallsWaitForOneLoginThenRun(t *testing.T) {
	for name, tok := range map[string]string{"no login": "", "login with too few permissions": "less"} {
		t.Run(name, func(t *testing.T) {
			e := setupLogin(t)
			e.o.login(tok)
			first := e.start(context.Background())
			id := recv(t, e.o.raised, "the login action")
			second := e.start(context.Background())
			pending(t, first)
			pending(t, second)
			if n := len(e.reg.Open()); n != 1 {
				t.Fatalf("%d login actions", n)
			}
			e.o.login("good")
			e.reg.Close(id, actions.Done)
			for _, ch := range []chan callResult{first, second} {
				if r := recv(t, ch, "the call after the login"); r.err != nil || r.res.IsError {
					t.Fatalf("%+v %v", r.res, r.err)
				}
			}
			if n := e.calls.Load(); n != 2 {
				t.Fatalf("the upstream ran %d calls, want 2", n)
			}
		})
	}
}

func TestWaitingCallEndsWithoutALogin(t *testing.T) {
	for name, tc := range map[string]struct {
		end  func(e *loginEnv, id string, cancel func())
		want string
	}{
		"denied":   {func(e *loginEnv, id string, _ func()) { e.reg.Close(id, actions.Canceled) }, "refused the login"},
		"expired":  {func(e *loginEnv, id string, _ func()) { e.reg.Close(id, actions.Expired) }, "nobody logged in in time"},
		"canceled": {func(_ *loginEnv, _ string, cancel func()) { cancel() }, "was canceled"},
	} {
		for _, tok := range []string{"", "less"} {
			t.Run(name+" token="+tok, func(t *testing.T) {
				e := setupLogin(t)
				e.o.login(tok)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				ch := e.start(ctx)
				id := recv(t, e.o.raised, "the login action")
				pending(t, ch)
				e.o.login("good")
				tc.end(e, id, cancel)
				if r := recv(t, ch, "the refused call"); r.err == nil || !strings.Contains(r.err.Error(), tc.want) {
					t.Fatalf("%v", r.err)
				}
				if e.calls.Load() != 0 {
					t.Fatal("the call ran")
				}
			})
		}
	}
}

func TestWaitForALoginIsLimited(t *testing.T) {
	e := setupLogin(t)
	e.u.loginBudget = 150 * time.Millisecond
	r := recv(t, e.start(context.Background()), "the limit")
	if r.err == nil || !strings.Contains(r.err.Error(), "nobody logged in in time") || len(e.reg.Open()) != 1 {
		t.Fatalf("%v, %d open", r.err, len(e.reg.Open()))
	}
	if loginBudget >= 10*time.Minute {
		t.Fatalf("budget %s does not fit into aoe's limit of 10 minutes per call", loginBudget)
	}
}

func TestALoginThatNeverHelpsEnds(t *testing.T) {
	e := setupLogin(t)
	ch := e.start(context.Background())
	limit := time.After(5 * time.Second)
	for {
		select {
		case id := <-e.o.raised:
			e.reg.Close(id, actions.Done)
		case r := <-ch:
			if r.err == nil || !strings.Contains(r.err.Error(), "needs a login") {
				t.Fatalf("%v", r.err)
			}
			return
		case <-limit:
			t.Fatal("the call keeps asking for logins")
		}
	}
}

func TestAPanicWhileWaitingForALoginIsContained(t *testing.T) {
	e := setupLogin(t)
	e.wait = func(context.Context, string) (actions.Outcome, error) { panic("s3cret") }
	e.proxyEnv.srv = e.srv
	cs := e.connectPath(t, "/mcp/fake", e.tokA)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "x"}})
	if err != nil || !res.IsError || res.Content[0].(*mcp.TextContent).Text != "internal error" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestListingWithoutALoginDoesNotWaitButACallDoes(t *testing.T) {
	e := setupLogin(t)
	e.proxyEnv.srv = e.srv
	cs := e.connectPath(t, "/mcp/fake", e.tokA)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	l, err := cs.ListTools(ctx, nil)
	if err != nil || len(l.Tools) != 0 {
		t.Fatalf("list %+v %v", l, err)
	}
	id := recv(t, e.o.raised, "the login action")
	done := make(chan callResult, 1)
	go func() {
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "x"}})
		done <- callResult{res, err}
	}()
	pending(t, done)
	e.o.login("good")
	e.reg.Close(id, actions.Done)
	if r := recv(t, done, "the call after the login"); r.err != nil || r.res.IsError {
		t.Fatalf("%+v %v", r.res, r.err)
	}
}
