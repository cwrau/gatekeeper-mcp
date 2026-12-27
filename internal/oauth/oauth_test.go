package oauth

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

type fakeAS struct {
	t   *testing.T
	srv *httptest.Server

	mu              sync.Mutex
	cimd            bool
	registration    bool
	noS256          bool
	noIss           bool
	issOverride     string
	resource        string
	grantedScope    string
	scopes          []string
	refreshErr      string
	tokenStatus     int
	errorStatus     int
	revokeForm      url.Values
	codes           map[string]codeGrant
	refresh         map[string]bool
	n               int
	registered      int
	refreshRequests atomic.Int32
	revoked         []string
	lastToken       url.Values
	lastAuthHeader  string
}

type codeGrant struct{ challenge, clientID, redirect, resource string }

func newFakeAS(t *testing.T) *fakeAS {
	f := &fakeAS{t: t, cimd: true, codes: map[string]codeGrant{}, refresh: map[string]bool{}, grantedScope: "read"}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAS) url() string { return f.srv.URL }

func (f *fakeAS) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeAS) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/.well-known/oauth-protected-resource/mcp":
		res := f.resource
		if res == "" {
			res = f.url() + "/mcp"
		}
		f.writeJSON(w, 200, map[string]any{"resource": res, "authorization_servers": []string{f.url()}, "scopes_supported": []string{"read", "write"}})
	case "/.well-known/oauth-authorization-server":
		iss := f.url()
		if f.issOverride != "" {
			iss = f.issOverride
		}
		m := map[string]any{
			"issuer": iss, "authorization_endpoint": f.url() + "/authorize", "token_endpoint": f.url() + "/token",
			"revocation_endpoint": f.url() + "/revoke", "authorization_response_iss_parameter_supported": !f.noIss,
			"client_id_metadata_document_supported": f.cimd,
		}
		if f.scopes != nil {
			m["scopes_supported"] = f.scopes
		}
		if !f.noS256 {
			m["code_challenge_methods_supported"] = []string{"S256"}
		}
		if f.registration {
			m["registration_endpoint"] = f.url() + "/register"
		}
		f.writeJSON(w, 200, m)
	case "/register":
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.registered++
		f.writeJSON(w, 201, map[string]any{"client_id": fmt.Sprintf("dyn-%d", f.registered), "redirect_uris": req["redirect_uris"], "token_endpoint_auth_method": "none"})
	case "/token":
		f.token(w, r)
	case "/revoke":
		_ = r.ParseForm()
		f.revoked = append(f.revoked, r.PostForm.Get("token"))
		f.revokeForm = r.PostForm
		w.WriteHeader(http.StatusOK)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeAS) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		f.writeJSON(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	f.lastToken = r.PostForm
	f.lastAuthHeader = r.Header.Get("Authorization")
	if f.tokenStatus != 0 {
		w.WriteHeader(f.tokenStatus)
		return
	}
	f.n++
	issue := func() {
		rt := fmt.Sprintf("rt-%d", f.n)
		f.refresh[rt] = true
		f.writeJSON(w, 200, map[string]any{"access_token": fmt.Sprintf("at-%d", f.n), "token_type": "bearer", "expires_in": 3600, "refresh_token": rt, "scope": f.grantedScope})
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		g, ok := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		cid := r.PostForm.Get("client_id")
		if user, _, basic := r.BasicAuth(); basic {
			cid, _ = url.QueryUnescape(user)
		}
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge || cid != g.clientID ||
			r.PostForm.Get("redirect_uri") != g.redirect || r.PostForm.Get("resource") != g.resource {
			f.writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
			return
		}
		issue()
	case "refresh_token":
		f.refreshRequests.Add(1)
		if f.refreshErr != "" {
			f.writeJSON(w, cmp.Or(f.errorStatus, 400), map[string]string{"error": f.refreshErr})
			return
		}
		rt := r.PostForm.Get("refresh_token")
		if !f.refresh[rt] {
			f.writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
			return
		}
		delete(f.refresh, rt)
		issue()
	default:
		f.writeJSON(w, 400, map[string]string{"error": "unsupported_grant_type"})
	}
}

func (f *fakeAS) authorize(t *testing.T, authURL string) (state, code string) {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(authURL, f.url()+"/authorize?") {
		t.Fatalf("auth url %s", authURL)
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("state") == "" {
		t.Fatalf("auth params %v", q)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	code = fmt.Sprintf("code-%d", len(f.codes)+f.n+1)
	f.codes[code] = codeGrant{challenge: q.Get("code_challenge"), clientID: q.Get("client_id"), redirect: q.Get("redirect_uri"), resource: q.Get("resource")}
	return q.Get("state"), code
}

type nopLog struct{}

func (nopLog) PutAction(approval.ActionView) {}
func (nopLog) DoneAction(string, string)     {}

type memAudit struct {
	mu   sync.Mutex
	recs []audit.Record
}

func (m *memAudit) Write(r audit.Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recs = append(m.recs, r)
	return nil
}

type env struct {
	as       *fakeAS
	gk       *httptest.Server
	store    *session.Store
	acts     *actions.Registry
	audit    *memAudit
	m        *Manager
	now      time.Time
	gkDown   atomic.Bool
	failPut  atomic.Bool
	logins   []string
	loginsMu sync.Mutex
}

type failingStore struct {
	*session.Store
	e *env
}

func (s failingStore) PutOAuthToken(t session.OAuthToken) error {
	if s.e.failPut.Load() {
		return errors.New("disk full")
	}
	return s.Store.PutOAuthToken(t)
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{as: newFakeAS(t), audit: &memAudit{}, now: time.Unix(1800000000, 0)}
	var mgr *Manager
	e.gk = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e.gkDown.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if r.URL.Path == "/oauth/client.json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(mgr.ClientDocument())
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(e.gk.Close)
	st, err := session.Open(filepath.Join(t.TempDir(), "gk.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e.store = st
	e.acts = actions.New(nopLog{}, nil, nil)
	t.Cleanup(func() { _ = e.acts.Stop() })
	mgr, err = New(Config{
		Origin: e.gk.URL, Store: failingStore{st, e}, Actions: e.acts, Audit: e.audit,
		HTTPClient: e.as.srv.Client(), Now: func() time.Time { return e.now },
		OnLogin: func(resource string) {
			e.loginsMu.Lock()
			e.logins = append(e.logins, resource)
			e.loginsMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.m = mgr
	return e
}

func (e *env) up() Upstream { return Upstream{Name: "docs", URL: e.as.url() + "/mcp"} }

func (e *env) challenge() string {
	return `Bearer error="invalid_token", resource_metadata="` + e.as.url() + `/.well-known/oauth-protected-resource/mcp"`
}

func neededKind(t *testing.T, err error) actions.Kind {
	t.Helper()
	ne, ok := errors.AsType[*actions.NeededError](err)
	if !ok {
		t.Fatalf("want NeededError, got %v", err)
	}
	return ne.Kind
}

func (e *env) loginAction(t *testing.T) string {
	t.Helper()
	open := e.acts.Open()
	for _, a := range open {
		if a.Kind == actions.OAuthLogin {
			return a.ID
		}
	}
	t.Fatalf("no oauth_login action open: %+v", open)
	return ""
}

func (e *env) login(t *testing.T, up Upstream) {
	t.Helper()
	if _, err := e.m.Unauthorized(context.Background(), up, "", e.challenge()); neededKind(t, err) != actions.OAuthLogin {
		t.Fatal("no login needed")
	}
	id := e.loginAction(t)
	authURL, cookie, err := e.m.Start(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	state, code := e.as.authorize(t, authURL)
	res, err := e.m.Callback(context.Background(), url.Values{"state": {state}, "code": {code}, "iss": {e.as.url()}}, cookie)
	if err != nil || res.Name != up.Name {
		t.Fatalf("callback %+v %v", res, err)
	}
}

func TestLoginWithClientDocument(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	if tok, err := e.m.Token(context.Background(), up); tok != "" || err != nil {
		t.Fatalf("no token yet: %q %v", tok, err)
	}
	_, err := e.m.Unauthorized(context.Background(), up, "", e.challenge())
	if neededKind(t, err) != actions.OAuthLogin || err.Error() != "upstream docs needs a login; the user was notified" {
		t.Fatalf("err %v", err)
	}
	id := e.loginAction(t)
	if !e.m.IsLogin(id) {
		t.Fatal("action is not a login")
	}
	authURL, cookie, err := e.m.Start(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.Parse(authURL)
	params := q.Query()
	if params.Get("client_id") != e.gk.URL+"/oauth/client.json" || params.Get("redirect_uri") != e.gk.URL+"/oauth/callback" ||
		params.Get("resource") != up.URL || params.Get("scope") != "read write" {
		t.Fatalf("params %v", params)
	}
	state, code := e.as.authorize(t, authURL)
	if _, err := e.m.Callback(context.Background(), url.Values{"state": {state}, "code": {code}}, cookie+"x"); err == nil {
		t.Fatal("wrong flow cookie accepted")
	}
	if _, err := e.m.Callback(context.Background(), url.Values{"state": {state}, "code": {code}}, cookie); err == nil {
		t.Fatal("flow reused after a refused callback")
	}
	e.loginsMu.Lock()
	if len(e.logins) != 0 {
		t.Fatalf("login hook ran for refused callbacks: %v", e.logins)
	}
	e.loginsMu.Unlock()
	if _, ok := e.acts.Lookup(id); !ok {
		t.Fatal("action closed by a refused callback")
	}
	authURL, cookie, err = e.m.Start(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	state, code = e.as.authorize(t, authURL)
	res, err := e.m.Callback(context.Background(), url.Values{"state": {state}, "code": {code}, "iss": {e.as.url()}}, cookie)
	if err != nil || res.Name != "docs" || res.Scope != "read" || res.RequestedScope != "read write" {
		t.Fatalf("callback %+v %v", res, err)
	}
	if _, ok := e.acts.Lookup(id); ok {
		t.Fatal("login action still open")
	}
	e.loginsMu.Lock()
	if len(e.logins) != 1 || e.logins[0] != up.URL {
		t.Fatalf("login hook %v", e.logins)
	}
	e.loginsMu.Unlock()
	if c, ok := e.acts.Closed(id); !ok || c.Outcome != actions.Done {
		t.Fatalf("closed %+v", c)
	}
	got, ok, err := e.store.OAuthToken(up.URL)
	if err != nil || !ok || got.Scope != "read" || got.RequestedScope != "read write" || got.RefreshToken == "" || got.Issuer != e.as.url() {
		t.Fatalf("stored %+v %v %v", got, ok, err)
	}
	tok, err := e.m.Token(context.Background(), up)
	if err != nil || tok != got.AccessToken {
		t.Fatalf("token %q %v", tok, err)
	}
	grants, err := e.m.List()
	if err != nil || len(grants) != 1 || grants[0].Scope != "read" || grants[0].RequestedScope != "read write" {
		t.Fatalf("grants %+v %v", grants, err)
	}
	e.audit.mu.Lock()
	defer e.audit.mu.Unlock()
	var logged bool
	for _, r := range e.audit.recs {
		if r.Phase == "oauth_login" && r.Decision == "done" {
			logged = true
			if r.Facts["scope"] != "read" || r.Facts["requested_scope"] != "read write" || r.Facts["issuer"] != e.as.url() || r.Facts["client_id"] != e.gk.URL+"/oauth/client.json" {
				t.Fatalf("audit facts %v", r.Facts)
			}
			b, _ := json.Marshal(r)
			if strings.Contains(string(b), got.AccessToken) || strings.Contains(string(b), got.RefreshToken) || strings.Contains(string(b), code) {
				t.Fatalf("audit holds a secret: %s", b)
			}
		}
	}
	if !logged {
		t.Fatalf("no oauth_login audit record: %+v", e.audit.recs)
	}
}

func TestRejectedFreshTokenNeedsLogin(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.login(t, up)
	got, _, _ := e.store.OAuthToken(up.URL)
	if err := e.m.Rejected(context.Background(), up, "older-token"); err == nil || errors.As(err, new(*actions.NeededError)) {
		t.Fatalf("a refusal of an older token asked for a login: %v", err)
	}
	if _, ok, _ := e.store.OAuthToken(up.URL); !ok {
		t.Fatal("token dropped for an older token's refusal")
	}
	if err := e.m.Rejected(context.Background(), up, got.AccessToken); neededKind(t, err) != actions.OAuthLogin {
		t.Fatalf("err %v", err)
	}
	if _, ok, _ := e.store.OAuthToken(up.URL); ok {
		t.Fatal("refused token kept")
	}
}

func TestCallbackChecksIssuer(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	_, _ = e.m.Unauthorized(context.Background(), up, "", e.challenge())
	authURL, cookie, err := e.m.Start(context.Background(), e.loginAction(t))
	if err != nil {
		t.Fatal(err)
	}
	state, code := e.as.authorize(t, authURL)
	if _, err := e.m.Callback(context.Background(), url.Values{"state": {state}, "code": {code}, "iss": {"https://evil.example.com"}}, cookie); err == nil {
		t.Fatal("foreign iss accepted")
	}
}

func TestCallbackRequiresIssWhenAdvertised(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	_, _ = e.m.Unauthorized(context.Background(), up, "", e.challenge())
	authURL, cookie, err := e.m.Start(context.Background(), e.loginAction(t))
	if err != nil {
		t.Fatal(err)
	}
	state, code := e.as.authorize(t, authURL)
	if _, err := e.m.Callback(context.Background(), url.Values{"state": {state}, "code": {code}}, cookie); err == nil {
		t.Fatal("missing iss accepted although the server advertises it")
	}
}

func TestCallbackReportsServerError(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	_, _ = e.m.Unauthorized(context.Background(), up, "", e.challenge())
	authURL, cookie, err := e.m.Start(context.Background(), e.loginAction(t))
	if err != nil {
		t.Fatal(err)
	}
	state, _ := e.as.authorize(t, authURL)
	_, err = e.m.Callback(context.Background(), url.Values{"state": {state}, "error": {"access_denied"}, "error_description": {"<script>"}, "iss": {e.as.url()}}, cookie)
	if err == nil || !strings.Contains(err.Error(), "access_denied") || strings.Contains(err.Error(), "<script>") {
		t.Fatalf("err %v", err)
	}
}

func TestPreRegisteredClientWins(t *testing.T) {
	e := newEnv(t)
	e.as.registration = true
	up := e.up()
	up.ClientID, up.ClientSecret, up.Scope = "fixed-id", "fixed-secret", "only"
	e.login(t, up)
	e.as.mu.Lock()
	defer e.as.mu.Unlock()
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("fixed-id:fixed-secret"))
	if e.as.lastAuthHeader != want || e.as.lastToken.Has("client_secret") || e.as.registered != 0 {
		t.Fatalf("token request %v %q, registered %d", e.as.lastToken, e.as.lastAuthHeader, e.as.registered)
	}
	got, _, _ := e.store.OAuthToken(up.URL)
	if got.ClientID != "fixed-id" || got.RequestedScope != "only" {
		t.Fatalf("stored %+v", got)
	}
}

func TestDynamicRegistrationFallback(t *testing.T) {
	e := newEnv(t)
	e.as.cimd, e.as.registration = false, true
	up := e.up()
	e.login(t, up)
	if _, err := e.store.DeleteOAuthToken(up.URL); err != nil {
		t.Fatal(err)
	}
	e.login(t, up)
	e.as.mu.Lock()
	defer e.as.mu.Unlock()
	if e.as.registered != 1 || e.as.lastToken.Get("client_id") != "dyn-1" {
		t.Fatalf("registered %d, client %q", e.as.registered, e.as.lastToken.Get("client_id"))
	}
}

func TestNoClientIdentity(t *testing.T) {
	e := newEnv(t)
	e.as.cimd = false
	up := e.up()
	_, _ = e.m.Unauthorized(context.Background(), up, "", e.challenge())
	_, _, err := e.m.Start(context.Background(), e.loginAction(t))
	if err == nil || !strings.Contains(err.Error(), "client_id") {
		t.Fatalf("err %v", err)
	}
}

func TestDiscoveryRefusals(t *testing.T) {
	for name, mut := range map[string]func(*fakeAS){
		"resource mismatch": func(f *fakeAS) { f.resource = "https://other.example.com/mcp" },
		"no S256":           func(f *fakeAS) { f.noS256 = true },
		"issuer mismatch":   func(f *fakeAS) { f.issOverride = "https://other.example.com" },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			mut(e.as)
			_, _ = e.m.Unauthorized(context.Background(), e.up(), "", e.challenge())
			if _, _, err := e.m.Start(context.Background(), e.loginAction(t)); err == nil {
				t.Fatal("discovery accepted")
			}
		})
	}
}

func TestDiscoveryWithoutChallengeHint(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	up.Required = true
	if _, err := e.m.Token(context.Background(), up); neededKind(t, err) != actions.OAuthLogin {
		t.Fatal("required login not raised")
	}
	if _, _, err := e.m.Start(context.Background(), e.loginAction(t)); err != nil {
		t.Fatal(err)
	}
}

func TestStartUnknownAction(t *testing.T) {
	e := newEnv(t)
	if _, _, err := e.m.Start(context.Background(), "nope"); err == nil {
		t.Fatal("unknown action started")
	}
	if e.m.IsLogin("nope") {
		t.Fatal("unknown action is a login")
	}
}

func TestRefreshRotatesAndPersistsFirst(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.login(t, up)
	first, _, _ := e.store.OAuthToken(up.URL)
	e.now = e.now.Add(3600*time.Second - 30*time.Second)
	tok, err := e.m.Token(context.Background(), up)
	if err != nil || tok == first.AccessToken {
		t.Fatalf("refresh: %q %v", tok, err)
	}
	second, _, _ := e.store.OAuthToken(up.URL)
	if second.AccessToken != tok || second.RefreshToken == first.RefreshToken || second.Scope != "read" {
		t.Fatalf("stored after refresh %+v", second)
	}
	e.now = e.now.Add(3600 * time.Second)
	e.failPut.Store(true)
	tok, err = e.m.Token(context.Background(), up)
	if err == nil || tok != "" {
		t.Fatalf("token used without being persisted: %q %v", tok, err)
	}
}

func TestRefreshSingleFlight(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.login(t, up)
	e.now = e.now.Add(2 * time.Hour)
	var wg sync.WaitGroup
	toks := make([]string, 8)
	errs := make([]error, 8)
	for i := range 8 {
		wg.Go(func() { toks[i], errs[i] = e.m.Token(context.Background(), up) })
	}
	wg.Wait()
	for i := range 8 {
		if errs[i] != nil || toks[i] != toks[0] {
			t.Fatalf("call %d: %q %v (first %q)", i, toks[i], errs[i], toks[0])
		}
	}
	if n := e.as.refreshRequests.Load(); n != 1 {
		t.Fatalf("%d refresh requests", n)
	}
}

func TestUnauthorizedRefreshesOnce(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.login(t, up)
	first, _, _ := e.store.OAuthToken(up.URL)
	tok, err := e.m.Unauthorized(context.Background(), up, first.AccessToken, e.challenge())
	if err != nil || tok == first.AccessToken {
		t.Fatalf("%q %v", tok, err)
	}
	again, err := e.m.Unauthorized(context.Background(), up, first.AccessToken, e.challenge())
	if err != nil || again != tok || e.as.refreshRequests.Load() != 1 {
		t.Fatalf("stale 401 refreshed again: %q %v %d", again, err, e.as.refreshRequests.Load())
	}
}

func TestUnauthorizedIgnoresOtherSchemes(t *testing.T) {
	e := newEnv(t)
	if _, err := e.m.Unauthorized(context.Background(), e.up(), "", `Basic realm="x"`); !errors.Is(err, errNotOAuth) {
		t.Fatalf("err %v", err)
	}
	if len(e.acts.Open()) != 0 {
		t.Fatal("login raised for a Basic challenge")
	}
}

func TestRefreshInvalidGrantNeedsLogin(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.login(t, up)
	e.as.refreshErr = "invalid_grant"
	e.now = e.now.Add(2 * time.Hour)
	if _, err := e.m.Token(context.Background(), up); neededKind(t, err) != actions.OAuthLogin {
		t.Fatal("no login")
	}
	if _, ok, _ := e.store.OAuthToken(up.URL); ok {
		t.Fatal("dead token kept")
	}
}

func TestRefreshClientDocumentUnreachable(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.login(t, up)
	e.as.refreshErr = "invalid_client"
	e.gkDown.Store(true)
	e.now = e.now.Add(2 * time.Hour)
	_, err := e.m.Token(context.Background(), up)
	if neededKind(t, err) != actions.OAuthClientDoc {
		t.Fatalf("err %v", err)
	}
	host, _ := url.Parse(e.gk.URL)
	if !strings.Contains(err.Error(), "client document") || !strings.Contains(err.Error(), host.Hostname()) {
		t.Fatalf("message %q", err)
	}
	if _, ok, _ := e.store.OAuthToken(up.URL); !ok {
		t.Fatal("token dropped although only the client document was unreachable")
	}
	e.gkDown.Store(false)
	e.as.refreshErr = ""
	if tok, err := e.m.Token(context.Background(), up); err != nil || tok == "" {
		t.Fatalf("after recovery: %q %v", tok, err)
	}
}

func TestRefreshInvalidClientWithReachableDocument(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.login(t, up)
	e.as.refreshErr = "invalid_client"
	e.now = e.now.Add(2 * time.Hour)
	if _, err := e.m.Token(context.Background(), up); neededKind(t, err) != actions.OAuthLogin {
		t.Fatal("no login")
	}
}

func TestRefreshServerDownIsNotLogin(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.login(t, up)
	e.as.tokenStatus = http.StatusServiceUnavailable
	e.now = e.now.Add(2 * time.Hour)
	_, err := e.m.Token(context.Background(), up)
	if err == nil {
		t.Fatal("no error")
	}
	if _, ok := errors.AsType[*actions.NeededError](err); ok {
		t.Fatalf("outage turned into a login: %v", err)
	}
	if _, ok, _ := e.store.OAuthToken(up.URL); !ok {
		t.Fatal("token dropped on an outage")
	}
}

func TestRevoke(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.login(t, up)
	got, _, _ := e.store.OAuthToken(up.URL)
	atServer, err := e.m.Revoke(context.Background(), up.URL)
	if err != nil || !atServer {
		t.Fatalf("%v %v", atServer, err)
	}
	if _, ok, _ := e.store.OAuthToken(up.URL); ok {
		t.Fatal("token kept")
	}
	e.as.mu.Lock()
	defer e.as.mu.Unlock()
	if len(e.as.revoked) != 2 || e.as.revoked[0] != got.RefreshToken || e.as.revoked[1] != got.AccessToken {
		t.Fatalf("revoked %v", e.as.revoked)
	}
	if _, err := e.m.Revoke(context.Background(), up.URL); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("second revoke %v", err)
	}
}

func TestClientDocument(t *testing.T) {
	e := newEnv(t)
	var doc map[string]any
	if err := json.Unmarshal(e.m.ClientDocument(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["client_id"] != e.gk.URL+"/oauth/client.json" || doc["token_endpoint_auth_method"] != "none" {
		t.Fatalf("doc %v", doc)
	}
	uris, _ := doc["redirect_uris"].([]any)
	if len(uris) != 1 || uris[0] != e.gk.URL+"/oauth/callback" {
		t.Fatalf("redirect uris %v", uris)
	}
}

func TestNewRefusesBadOrigin(t *testing.T) {
	for _, o := range []string{"", "http://gk.example.com", "https://gk.example.com/path", "https://gk.example.com?x"} {
		if _, err := New(Config{Origin: o}); err == nil {
			t.Fatalf("origin %q accepted", o)
		}
	}
}

func TestParseChallenge(t *testing.T) {
	for _, c := range []struct {
		in       string
		ok       bool
		metadata string
		scope    string
	}{
		{`Bearer resource_metadata="https://r.example.com/.well-known/oauth-protected-resource", scope="a b"`, true, "https://r.example.com/.well-known/oauth-protected-resource", "a b"},
		{`Basic realm="x, y", Bearer scope="files:read"`, true, "", "files:read"},
		{`bearer`, true, "", ""},
		{`Bearer resource_metadata="http://insecure.example.com/x"`, true, "", ""},
		{`Basic realm="Bearer x"`, false, "", ""},
		{``, false, "", ""},
		{`Bearer error="invalid_token", error_description="a \"quoted\", text", scope=plain`, true, "", "plain"},
	} {
		ch, ok := parseChallenge(c.in)
		if ok != c.ok || ch.metadata != c.metadata || ch.scope != c.scope {
			t.Errorf("%q: %+v %v", c.in, ch, ok)
		}
	}
}

func TestClientDocumentNeedsIssuerInTheAnswer(t *testing.T) {
	e := newEnv(t)
	e.as.noIss, e.as.registration = true, true
	up := e.up()
	_, _ = e.m.Unauthorized(context.Background(), up, "", e.challenge())
	authURL, cookie, err := e.m.Start(context.Background(), e.loginAction(t))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	if got := u.Query().Get("client_id"); got != "dyn-1" {
		t.Fatalf("client document used with a login server that does not send iss: %q", got)
	}
	state, code := e.as.authorize(t, authURL)
	if _, err := e.m.Callback(context.Background(), url.Values{"state": {state}, "code": {code}}, cookie); err != nil {
		t.Fatalf("registered client without iss: %v", err)
	}

	e2 := newEnv(t)
	e2.as.noIss = true
	_, _ = e2.m.Unauthorized(context.Background(), e2.up(), "", e2.challenge())
	if _, _, err := e2.m.Start(context.Background(), e2.loginAction(t)); !errors.Is(err, ErrNoClient) {
		t.Fatalf("no registration, no iss: %v", err)
	}
}

func TestMixUpAnswerWithoutIssIsRefused(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	_, _ = e.m.Unauthorized(context.Background(), up, "", e.challenge())
	authURL, cookie, err := e.m.Start(context.Background(), e.loginAction(t))
	if err != nil {
		t.Fatal(err)
	}
	e.m.mu.Lock()
	for _, f := range e.m.flows {
		f.meta.IssParameterSupported = false
	}
	e.m.mu.Unlock()
	state, code := e.as.authorize(t, authURL)
	if _, err := e.m.Callback(context.Background(), url.Values{"state": {state}, "code": {code}}, cookie); err == nil {
		t.Fatal("an answer without iss completed a client document login")
	}
	e.as.mu.Lock()
	defer e.as.mu.Unlock()
	if e.as.lastToken != nil {
		t.Fatal("the code was sent to a token endpoint")
	}
}
