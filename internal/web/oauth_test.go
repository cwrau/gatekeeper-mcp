package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/oauth"
)

type fakeFlow struct {
	logins   map[string]bool
	startErr error
	started  []string
	gotQuery url.Values
	gotCook  string
	cbErr    error
	result   oauth.Result

	stored     []oauth.Login
	listErr    error
	relogins   []string
	reloginErr error
	missing    []string
	denied     []string
}

func (f *fakeFlow) ClientDocument() []byte {
	return []byte(`{"client_id":"` + testOrigin + `/oauth/client.json"}`)
}
func (f *fakeFlow) IsLogin(id string) bool { return f.logins[id] }

func (f *fakeFlow) Start(_ context.Context, id string) (string, string, error) {
	f.started = append(f.started, id)
	if f.startErr != nil {
		return "", "", f.startErr
	}
	return "https://login.example.com/authorize?state=s1&client_id=c&scope=read+%3Cb%3E", "flow-cookie", nil
}

func (f *fakeFlow) Callback(_ context.Context, q url.Values, cookie string) (oauth.Result, error) {
	f.gotQuery, f.gotCook = q, cookie
	if f.cbErr != nil {
		return oauth.Result{}, f.cbErr
	}
	return f.result, nil
}

func (f *fakeFlow) Logins() ([]oauth.Login, error) { return f.stored, f.listErr }

func (f *fakeFlow) Relogin(id string) (string, error) {
	f.relogins = append(f.relogins, id)
	if f.reloginErr != nil {
		return "", f.reloginErr
	}
	return "0123456789ab", nil
}

func (f *fakeFlow) MissingScopes(string) []string { return f.missing }

func (f *fakeFlow) Deny(id string) bool {
	f.denied = append(f.denied, id)
	return f.logins[id]
}

func TestLoginsPageListsAndStartsALogin(t *testing.T) {
	e, f := oauthEnv(t)
	id := strings.Repeat("ab", 16)
	f.stored = []oauth.Login{{
		ID: id, Name: "docs", Server: "https://mcp.example.com/mcp?<b>", Issuer: "https://login.example.com", Scope: "a1 a2 a3 a4 a5 a6 a7",
		RequestedScope: "read <i>", ExpiresAt: e.clk.Now().Add(time.Hour), UpdatedAt: e.clk.Now(),
	}}
	anon := e.browser()
	if r := anon.get("/logins"); r.code != http.StatusSeeOther || !strings.Contains(r.header.Get("Location"), "/login?next=%2Flogins") {
		t.Fatalf("anonymous list: %d %q", r.code, r.header.Get("Location"))
	}
	b, _ := loggedIn(t, e, "phone")
	if r := b.get("/"); !strings.Contains(r.body, `href="/logins"`) {
		t.Fatalf("inbox has no link: %q", r.body)
	}
	page := b.get("/logins")
	for _, want := range []string{"docs", "https://mcp.example.com/mcp?&lt;b&gt;", "7 permissions", "a7", "read &lt;i&gt;", `action="/logins/` + id + `/login"`} {
		if page.code != 200 || !strings.Contains(page.body, want) {
			t.Errorf("list lacks %q: %d %q", want, page.code, page.body)
		}
	}
	csrf := csrfOf(t, page.body)
	path := "/logins/" + id + "/login"
	for name, tc := range map[string]struct {
		b    *browser
		v    url.Values
		hdr  map[string]string
		code int
	}{
		"no csrf":      {b, url.Values{}, nil, http.StatusForbidden},
		"wrong csrf":   {b, url.Values{"csrf": {"x"}}, nil, http.StatusForbidden},
		"cross origin": {b, url.Values{"csrf": {csrf}}, map[string]string{"Origin": "https://evil.example.com"}, http.StatusForbidden},
		"anonymous":    {anon, url.Values{"csrf": {csrf}}, nil, http.StatusUnauthorized},
	} {
		if r := tc.b.postForm(path, tc.v, tc.hdr); r.code != tc.code {
			t.Errorf("%s: %d", name, r.code)
		}
	}
	for _, bad := range []string{"/logins/x/login", "/logins/" + strings.Repeat("AB", 16) + "/login", "/logins/" + id} {
		if r := b.postForm(bad, url.Values{"csrf": {csrf}}, nil); r.code != http.StatusNotFound {
			t.Errorf("%s: %d", bad, r.code)
		}
	}
	if len(f.relogins) != 0 {
		t.Fatalf("logins started: %v", f.relogins)
	}
	r := b.postForm(path, url.Values{"csrf": {csrf}}, nil)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/act/0123456789ab" || len(f.relogins) != 1 || f.relogins[0] != id {
		t.Fatalf("%d %q %v", r.code, r.header.Get("Location"), f.relogins)
	}
	f.reloginErr = oauth.ErrNoGrant
	if r := b.postForm(path, url.Values{"csrf": {csrf}}, nil); r.code != http.StatusNotFound {
		t.Fatalf("unknown login: %d", r.code)
	}
	f.reloginErr = oauth.ErrNoDefinition
	if r := b.postForm(path, url.Values{"csrf": {csrf}}, nil); r.code != http.StatusConflict || !strings.Contains(r.body, "start a session") {
		t.Fatalf("no definition: %d %q", r.code, r.body)
	}
}

func TestActionPageShowsMissingScopesAndCanRefuse(t *testing.T) {
	e, f := oauthEnv(t)
	f.missing = []string{"dns.write", "<b>"}
	b, _ := loggedIn(t, e, "phone")
	id := "0123456789ab"
	putAction(e, id, "oauth_scope", "upstream docs needs a login with more permissions")
	page := b.get("/act/" + id)
	if !strings.Contains(page.body, "dns.write &lt;b&gt;") || !strings.Contains(page.body, `action="/act/`+id+`/cancel"`) {
		t.Fatalf("%q", page.body)
	}
	csrf := csrfOf(t, page.body)
	if r := b.postForm("/act/"+id+"/cancel", url.Values{"csrf": {"x"}}, nil); r.code != http.StatusForbidden || len(f.denied) != 0 {
		t.Fatalf("wrong csrf: %d %v", r.code, f.denied)
	}
	if r := b.postForm("/act/"+id+"/cancel", url.Values{"csrf": {csrf}}, nil); r.code != 200 || len(f.denied) != 1 || f.denied[0] != id {
		t.Fatalf("%d %v", r.code, f.denied)
	}
}

func oauthEnv(t *testing.T) (*env, *fakeFlow) {
	f := &fakeFlow{logins: map[string]bool{"0123456789ab": true}, result: oauth.Result{Name: "docs", Scope: "read", RequestedScope: "read write"}}
	return newEnv(t, func(c *Config) { c.OAuth = f }), f
}

func TestOAuthClientDocumentIsPublic(t *testing.T) {
	e, _ := oauthEnv(t)
	r := e.browser().get("/oauth/client.json")
	if r.code != 200 || r.header.Get("Content-Type") != "application/json" || !strings.Contains(r.body, "/oauth/client.json") {
		t.Fatalf("%d %q %q", r.code, r.header.Get("Content-Type"), r.body)
	}
	if r := newEnv(t).browser().get("/oauth/client.json"); r.code != 404 {
		t.Fatalf("without OAuth: %d", r.code)
	}
}

func TestOAuthLoginButtonAndStart(t *testing.T) {
	e, f := oauthEnv(t)
	b, _ := loggedIn(t, e, "phone")
	id := "0123456789ab"
	putAction(e, id, "oauth_login", "upstream docs needs a login")
	page := b.get("/act/" + id)
	if page.code != 200 || !strings.Contains(page.body, `action="/act/`+id+`/login"`) {
		t.Fatalf("action page: %d %q", page.code, page.body)
	}
	csrf := csrfOf(t, page.body)
	for name, tc := range map[string]struct {
		v   url.Values
		hdr map[string]string
	}{
		"no csrf":      {url.Values{}, nil},
		"wrong csrf":   {url.Values{"csrf": {"x"}}, nil},
		"cross origin": {url.Values{"csrf": {csrf}}, map[string]string{"Origin": "https://evil.example.com"}},
	} {
		if r := b.postForm("/act/"+id+"/login", tc.v, tc.hdr); r.code != http.StatusForbidden {
			t.Errorf("%s: %d", name, r.code)
		}
	}
	if len(f.started) != 0 {
		t.Fatal("login started without csrf")
	}
	r := b.postForm("/act/"+id+"/login", url.Values{"csrf": {csrf}}, nil)
	if r.code != 200 || !strings.Contains(r.body, `href="https://login.example.com/authorize?state=s1&amp;client_id=c&amp;`) {
		t.Fatalf("start: %d %q", r.code, r.body)
	}
	if !strings.Contains(r.body, "Login server login.example.com<") || !strings.Contains(r.body, "<p>read &lt;b&gt; </p>") {
		t.Fatalf("the page does not show where the login goes and what it asks for: %q", r.body)
	}
	var flow *http.Cookie
	for _, c := range r.raw.Cookies() {
		if c.Name == "__Host-gk_oauth" {
			flow = c
		}
	}
	if flow == nil || flow.Value != "flow-cookie" || !flow.Secure || !flow.HttpOnly || flow.Path != "/" || flow.SameSite != http.SameSiteLaxMode || flow.MaxAge <= 0 {
		t.Fatalf("flow cookie %+v", flow)
	}
	if r.header.Get("Referrer-Policy") != "same-origin" {
		t.Fatalf("referrer policy %q", r.header.Get("Referrer-Policy"))
	}
	anon := e.browser()
	if r := anon.postForm("/act/"+id+"/login", url.Values{"csrf": {csrf}}, nil); r.code != http.StatusUnauthorized {
		t.Fatalf("anonymous start: %d", r.code)
	}
}

func TestOAuthStartErrorIsShown(t *testing.T) {
	e, f := oauthEnv(t)
	f.startErr = errors.New("the login server supports neither client documents nor dynamic registration")
	b, _ := loggedIn(t, e, "phone")
	id := "0123456789ab"
	putAction(e, id, "oauth_login", "upstream docs needs a login")
	csrf := csrfOf(t, b.get("/act/"+id).body)
	r := b.postForm("/act/"+id+"/login", url.Values{"csrf": {csrf}}, nil)
	if r.code != http.StatusBadGateway || !strings.Contains(r.body, "neither client documents") {
		t.Fatalf("%d %q", r.code, r.body)
	}
}

func TestOAuthNoButtonForOtherActions(t *testing.T) {
	e, _ := oauthEnv(t)
	b, _ := loggedIn(t, e, "phone")
	putAction(e, "ba9876543210", "oauth_login", "upstream x needs a login")
	if page := b.get("/act/ba9876543210"); strings.Contains(page.body, "/login\"") {
		t.Fatalf("button for an action the flow does not know: %q", page.body)
	}
}

func TestOAuthCallback(t *testing.T) {
	e, f := oauthEnv(t)
	b := e.browser()
	b.cookies["__Host-gk_oauth"] = &http.Cookie{Name: "__Host-gk_oauth", Value: "flow-cookie"}
	r := b.get("/oauth/callback?state=s1&code=c1&iss=https%3A%2F%2Flogin.example.com")
	if r.code != 200 || !strings.Contains(r.body, "docs") || f.gotCook != "flow-cookie" || f.gotQuery.Get("code") != "c1" {
		t.Fatalf("%d %q %q %v", r.code, r.body, f.gotCook, f.gotQuery)
	}
	if !strings.Contains(r.body, "Granted scope: read (asked for: read write)") {
		t.Fatalf("scope not shown: %q", r.body)
	}
	f.result = oauth.Result{Name: "docs", Scope: "read", RequestedScope: "read"}
	b.cookies["__Host-gk_oauth"] = &http.Cookie{Name: "__Host-gk_oauth", Value: "flow-cookie"}
	if r := b.get("/oauth/callback?state=s1&code=c1"); !strings.Contains(r.body, "Granted scope: read.") || strings.Contains(r.body, "asked for") {
		t.Fatalf("same scope: %q", r.body)
	}
	f.result = oauth.Result{Name: "docs"}
	b.cookies["__Host-gk_oauth"] = &http.Cookie{Name: "__Host-gk_oauth", Value: "flow-cookie"}
	if r := b.get("/oauth/callback?state=s1&code=c1"); !strings.Contains(r.body, "No scope was asked for or granted.") {
		t.Fatalf("no scope: %q", r.body)
	}
	if _, ok := b.cookies["__Host-gk_oauth"]; ok {
		t.Fatal("flow cookie kept")
	}
	if r.header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("referrer policy %q", r.header.Get("Referrer-Policy"))
	}
	f.cbErr = errors.New("the login server refused the login: access_denied")
	if r := e.browser().get("/oauth/callback?state=s1&error=access_denied"); r.code != http.StatusBadRequest || !strings.Contains(r.body, "access_denied") {
		t.Fatalf("refused: %d %q", r.code, r.body)
	}
	if r := e.browser().do(http.MethodPost, "/oauth/callback", "", "", nil); r.code != 404 {
		t.Fatalf("POST callback: %d", r.code)
	}
}
