package upstream

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var errLogin = errors.New("upstream up needs a login; the user was notified")

type fakeOAuth struct {
	mu           sync.Mutex
	token        string
	fresh        string
	login        bool
	tokens       atomic.Int32
	unauthorized atomic.Int32
	targets      []OAuthTarget
	rejected     []string
	scopeAsked   []string
}

func (f *fakeOAuth) Token(_ context.Context, t OAuthTarget) (string, error) {
	f.tokens.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.targets = append(f.targets, t)
	return f.token, nil
}

func (f *fakeOAuth) Unauthorized(_ context.Context, _ OAuthTarget, used, challenge string) (string, error) {
	f.unauthorized.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if challenge == "" {
		return "", errors.New("no challenge")
	}
	if f.login || f.fresh == "" {
		return "", errLogin
	}
	f.token = f.fresh
	return f.fresh, nil
}

func (f *fakeOAuth) Rejected(_ context.Context, _ OAuthTarget, used string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rejected = append(f.rejected, used)
	f.token, f.login = "", true
	return errLogin
}

var errScope = errors.New("upstream up needs a login with more permissions; the user was notified")

func (f *fakeOAuth) InsufficientScope(_ context.Context, _ OAuthTarget, used, challenge string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scopeAsked = append(f.scopeAsked, used+"|"+challenge)
	if !strings.Contains(challenge, "insufficient_scope") {
		return notOAuthErr{}
	}
	return errScope
}

type notOAuthErr struct{}

func (notOAuthErr) Error() string  { return "not OAuth" }
func (notOAuthErr) NotOAuth() bool { return true }

func (f *fakeOAuth) set(token, fresh string, login bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.token, f.fresh, f.login = token, fresh, login
}

type memToolCache struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (c *memToolCache) UpstreamTools(url string) ([]byte, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, ok := c.m[url]
	return b, ok, nil
}

func (c *memToolCache) PutUpstreamTools(url string, b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string][]byte{}
	}
	c.m[url] = b
	return nil
}

func bearerServer(t *testing.T, want string) *httptest.Server {
	t.Helper()
	var calls atomic.Int32
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return echoServer(&calls) }, &mcp.StreamableHTTPOptions{Stateless: true})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+want {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://x.example/.well-known/oauth-protected-resource"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func oauthPool(t *testing.T, srv *httptest.Server, o *fakeOAuth, c *memToolCache) *Pool {
	t.Helper()
	opts := Options{Transport: srv.Client().Transport, OAuth: o}
	if c != nil {
		opts.ToolCache = c
	}
	p := newTestPool(t, opts)
	t.Cleanup(p.Close)
	return p
}

func TestOAuthUpstreamNeedsLogin(t *testing.T) {
	srv := bearerServer(t, "good")
	o := &fakeOAuth{}
	p := oauthPool(t, srv, o, nil)
	d := Def{Type: "http", URL: srv.URL + "/mcp"}
	if _, err := p.Tools(context.Background(), "a1", "up", d); !errors.Is(err, errLogin) {
		t.Fatalf("err %v", err)
	}
	if _, err := p.Call(context.Background(), "a1", "up", d, "echo", echoArgs(t, "x")); !errors.Is(err, errLogin) {
		t.Fatalf("call err %v", err)
	}
	o.set("good", "", false)
	list, err := p.Tools(context.Background(), "a1", "up", d)
	if err != nil || len(list) == 0 {
		t.Fatalf("after login: %v %v", list, err)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if tg := o.targets[0]; tg.Name != "up" || tg.URL != d.URL || tg.Required {
		t.Fatalf("target %+v", tg)
	}
}

func TestOAuthUpstreamRetriesWithRefreshedToken(t *testing.T) {
	srv := bearerServer(t, "good")
	o := &fakeOAuth{}
	o.set("stale", "good", false)
	p := oauthPool(t, srv, o, nil)
	d := Def{Type: "http", URL: srv.URL + "/mcp"}
	res, err := p.Call(context.Background(), "a1", "up", d, "echo", echoArgs(t, "one"))
	if err != nil || textOf(res) != "echo:one" {
		t.Fatalf("%q %v", textOf(res), err)
	}
	if o.unauthorized.Load() != 1 {
		t.Fatalf("unauthorized %d", o.unauthorized.Load())
	}
}

func TestOAuthRefusedFreshTokenAsksForLogin(t *testing.T) {
	srv := bearerServer(t, "good")
	o := &fakeOAuth{}
	o.set("stale", "also-refused", false)
	p := oauthPool(t, srv, o, nil)
	d := Def{Type: "http", URL: srv.URL + "/mcp"}
	if _, err := p.Call(context.Background(), "a1", "up", d, "echo", echoArgs(t, "one")); !errors.Is(err, errLogin) || !IsAuthError(err) {
		t.Fatalf("err %v", err)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.rejected) == 0 || o.rejected[0] != "also-refused" {
		t.Fatalf("rejected %v", o.rejected)
	}
}

func TestOAuthRequiredTarget(t *testing.T) {
	srv := bearerServer(t, "good")
	o := &fakeOAuth{}
	o.set("good", "", false)
	p := oauthPool(t, srv, o, nil)
	d := Def{Type: "http", URL: srv.URL + "/mcp", Auth: "oauth", OAuth: &OAuthDef{ClientID: "c", ClientSecret: "s", Scope: "a"}}
	if _, err := p.Tools(context.Background(), "a1", "up", d); err != nil {
		t.Fatal(err)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if tg := o.targets[0]; !tg.Required || tg.ClientID != "c" || tg.ClientSecret != "s" || tg.Scope != "a" {
		t.Fatalf("target %+v", tg)
	}
}

func TestOAuthToolCacheKeepsToolsListed(t *testing.T) {
	srv := bearerServer(t, "good")
	o := &fakeOAuth{}
	o.set("good", "", false)
	cache := &memToolCache{}
	d := Def{Type: "http", URL: srv.URL + "/mcp"}
	p := oauthPool(t, srv, o, cache)
	if _, err := p.Tools(context.Background(), "a1", "up", d); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := cache.UpstreamTools(d.URL); !ok {
		t.Fatal("tool list not cached")
	}
	o.set("", "", true)
	p2 := oauthPool(t, srv, o, cache)
	list, err := p2.Tools(context.Background(), "a1", "up", d)
	if err != nil || len(list) == 0 || list[0].Name != "echo" {
		t.Fatalf("cached list %v %v", list, err)
	}
	if _, err := p2.Call(context.Background(), "a1", "up", d, "echo", echoArgs(t, "x")); !errors.Is(err, errLogin) {
		t.Fatalf("call err %v", err)
	}
}

func TestStaticAuthSkipsOAuth(t *testing.T) {
	srv := bearerServer(t, "static")
	o := &fakeOAuth{}
	cache := &memToolCache{}
	p := oauthPool(t, srv, o, cache)
	d := Def{Type: "http", URL: srv.URL + "/mcp", Headers: map[string]string{"Authorization": "Bearer static"}}
	if _, err := p.Tools(context.Background(), "a1", "up", d); err != nil {
		t.Fatal(err)
	}
	if o.tokens.Load() != 0 || o.unauthorized.Load() != 0 {
		t.Fatal("OAuth used for a definition with static auth")
	}
	if _, ok, _ := cache.UpstreamTools(d.URL); ok {
		t.Fatal("tool list of a non-OAuth upstream cached")
	}
}

func TestOAuthLoginErrorSkipsBackoff(t *testing.T) {
	srv := bearerServer(t, "good")
	o := &fakeOAuth{}
	now := time.Unix(1800000000, 0)
	p := newTestPool(t, Options{Transport: srv.Client().Transport, OAuth: o, Now: func() time.Time { return now }})
	d := Def{Type: "http", URL: srv.URL + "/mcp"}
	for range 3 {
		if _, err := p.Tools(context.Background(), "a1", "up", d); !errors.Is(err, errLogin) {
			t.Fatalf("err %v", err)
		}
	}
	if n := o.unauthorized.Load(); n < 3 {
		t.Fatalf("login state checked %d times, want every time", n)
	}
}
