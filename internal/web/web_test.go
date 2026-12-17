package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const (
	testOrigin = "https://gate.example.com"
	testHost   = "gate.example.com"
	loopHost   = "127.0.0.1:8788"
)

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

type recNotifier struct {
	mu   sync.Mutex
	list []approval.Notification
}

func (r *recNotifier) Notify(_ context.Context, n approval.Notification) error {
	r.mu.Lock()
	r.list = append(r.list, n)
	r.mu.Unlock()
	return nil
}

func (r *recNotifier) waitFor(t *testing.T, id string) approval.Notification {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		for _, n := range r.list {
			if n.ID == id {
				r.mu.Unlock()
				return n
			}
		}
		r.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("no notification for %s", id)
	return approval.Notification{}
}

type env struct {
	t     *testing.T
	s     *Server
	m     *approval.Manager
	store *session.Store
	clk   *clock
	notif *recNotifier
	ips   int
}

func newEnv(t *testing.T, mut ...func(*Config)) *env {
	t.Helper()
	store, err := session.Open(filepath.Join(t.TempDir(), "state", "gatekeeper.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	n := &recNotifier{}
	m := approval.NewManager(10*time.Minute, testOrigin, n)
	t.Cleanup(func() { _ = m.Close() })
	cfg := Config{Origin: testOrigin, SessionIdle: 15 * time.Minute, SessionMax: time.Hour, ClientIPHeader: "CF-Connecting-IP", RateLimit: 1000}
	for _, f := range mut {
		f(&cfg)
	}
	s, err := New(cfg, m, store)
	if err != nil {
		t.Fatal(err)
	}
	clk := &clock{t: time.Now()}
	s.now = clk.Now
	return &env{t: t, s: s, m: m, store: store, clk: clk, notif: n}
}

type browser struct {
	e       *env
	host    string
	origin  string
	ip      string
	cookies map[string]*http.Cookie
}

func (e *env) browser() *browser {
	e.ips++
	return &browser{e: e, host: testHost, origin: testOrigin, ip: fmt.Sprintf("198.51.100.%d", e.ips), cookies: map[string]*http.Cookie{}}
}

type resp struct {
	code   int
	body   string
	header http.Header
	raw    *http.Response
}

func (b *browser) do(method, target, ctype, body string, hdr map[string]string) resp {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, target, rd)
	r.Host = b.host
	r.RemoteAddr = "127.0.0.1:40000"
	r.Header.Set("CF-Connecting-IP", b.ip)
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	if method == http.MethodPost && b.origin != "" {
		r.Header.Set("Origin", b.origin)
	}
	for k, v := range hdr {
		if v == "" {
			r.Header.Del(k)
		} else {
			r.Header.Set(k, v)
		}
	}
	for _, c := range b.cookies {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	b.e.s.ServeHTTP(rec, r)
	res := rec.Result()
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = &http.Cookie{Name: c.Name, Value: c.Value}
		}
	}
	data, _ := io.ReadAll(res.Body)
	return resp{code: res.StatusCode, body: string(data), header: res.Header, raw: res}
}

func (b *browser) get(target string) resp { return b.do(http.MethodGet, target, "", "", nil) }

func (b *browser) postJSON(target, body string) resp {
	return b.do(http.MethodPost, target, "application/json", body, nil)
}

func (b *browser) postForm(target string, v url.Values, hdr map[string]string) resp {
	return b.do(http.MethodPost, target, "application/x-www-form-urlencoded", v.Encode(), hdr)
}

func (e *env) enroll(t *testing.T, name string, a *softAuth) {
	t.Helper()
	link, _, err := e.s.CreateEnrollment(name)
	if err != nil {
		t.Fatal(err)
	}
	p := strings.TrimPrefix(link, testOrigin)
	b := e.browser()
	if r := b.get(p); r.code != 200 || !strings.Contains(r.body, "webauthn.js") {
		t.Fatalf("enroll page: %d %q", r.code, r.body)
	}
	begin := b.postJSON(p+"/begin", "{}")
	if begin.code != 200 {
		t.Fatalf("enroll begin: %d %q", begin.code, begin.body)
	}
	if !strings.Contains(begin.body, `"userVerification":"required"`) || !strings.Contains(begin.body, `"residentKey":"preferred"`) {
		t.Fatalf("creation options: %s", begin.body)
	}
	fin := b.postJSON(p+"/finish", string(a.create(t, []byte(begin.body))))
	if fin.code != 200 {
		t.Fatalf("enroll finish: %d %q", fin.code, fin.body)
	}
}

func (b *browser) login(t *testing.T, a *softAuth, next string) resp {
	t.Helper()
	begin := b.postJSON("/login/begin", "{}")
	if begin.code != 200 {
		return begin
	}
	if !strings.Contains(begin.body, `"userVerification":"required"`) {
		t.Fatalf("request options without UV: %s", begin.body)
	}
	target := "/login/finish"
	if next != "" {
		target += "?" + url.Values{"next": {next}}.Encode()
	}
	return b.postJSON(target, string(a.get(t, []byte(begin.body))))
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func csrfOf(t *testing.T, body string) string {
	t.Helper()
	m := csrfRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no csrf field in %q", body)
	}
	return m[1]
}

func waitResult(t *testing.T, h *approval.Handle) approval.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return h.Wait(ctx)
}

func TestEnrollLoginAndDecideOnTheApprovalPage(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, testHost, testOrigin)
	e.enroll(t, "yubikey", a)
	creds, err := e.s.Credentials()
	if err != nil || len(creds) != 1 || creds[0].Name != "yubikey" || creds[0].BackupEligible {
		t.Fatalf("credentials %+v %v", creds, err)
	}
	h := e.m.Create("sess-1", 2, approval.Desc{Tool: "git_push", Facts: map[string]string{"repo": "github.com/example/repo"}})
	b := e.browser()
	r := b.get("/p/" + h.ID)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/login?next=%2Fp%2F"+h.ID {
		t.Fatalf("anonymous approval page: %d %q", r.code, r.header.Get("Location"))
	}
	if r := b.get(r.header.Get("Location")); r.code != 200 || !strings.Contains(r.body, `data-finish="/login/finish?next=%2Fp%2F`+h.ID+`"`) {
		t.Fatalf("login page: %d %q", r.code, r.body)
	}
	fin := b.login(t, a, "/p/"+h.ID)
	if fin.code != 200 || !strings.Contains(fin.body, `"redirect":"/p/`+h.ID+`"`) {
		t.Fatalf("login finish: %d %q", fin.code, fin.body)
	}
	var sc *http.Cookie
	for _, c := range fin.raw.Cookies() {
		if c.Name == sessionCookie {
			sc = c
		}
	}
	if sc == nil || !sc.Secure || !sc.HttpOnly || sc.SameSite != http.SameSiteStrictMode || sc.Path != "/" || sc.Domain != "" || sc.MaxAge != 3600 {
		t.Fatalf("session cookie %+v", sc)
	}
	page := b.get("/p/" + h.ID)
	if page.code != 200 || !strings.Contains(page.body, "git_push") || !strings.Contains(page.body, "github.com/example/repo") {
		t.Fatalf("approval page: %d %q", page.code, page.body)
	}
	inbox := b.get("/")
	if inbox.code != 200 || !strings.Contains(inbox.body, `href="/p/`+h.ID+`"`) || !strings.Contains(inbox.body, "yubikey") {
		t.Fatalf("inbox: %d %q", inbox.code, inbox.body)
	}
	d := b.postForm("/p/"+h.ID, url.Values{"csrf": {csrfOf(t, page.body)}, "decision": {"approve"}, "reason": {""}}, nil)
	if d.code != 200 || !strings.Contains(d.body, "Approved.") {
		t.Fatalf("decide: %d %q", d.code, d.body)
	}
	if res := waitResult(t, h); res.Outcome != approval.Approved || res.Channel != "web:yubikey" {
		t.Fatalf("result %+v", res)
	}
	if r := b.get("/p/" + h.ID); r.code != 404 {
		t.Fatalf("decided approval page: %d", r.code)
	}
	creds, _ = e.s.Credentials()
	if creds[0].LastUsedAt == nil {
		t.Fatal("last use not recorded")
	}
}

func TestDenyWithReason(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, testHost, testOrigin)
	e.enroll(t, "phone", a)
	b := e.browser()
	if r := b.login(t, a, ""); r.code != 200 {
		t.Fatalf("login %d %q", r.code, r.body)
	}
	h := e.m.Create("sess-1", 2, approval.Desc{Tool: "git_push"})
	csrf := csrfOf(t, b.get("/p/"+h.ID).body)
	if r := b.postForm("/p/"+h.ID, url.Values{"csrf": {csrf}, "decision": {"approve"}, "reason": {"no"}}, nil); r.code != 400 {
		t.Fatalf("approve with reason: %d", r.code)
	}
	if r := b.postForm("/p/"+h.ID, url.Values{"csrf": {csrf}, "decision": {"deny"}, "reason": {strings.Repeat("x", 201)}}, nil); r.code != 400 {
		t.Fatalf("overlong reason: %d", r.code)
	}
	if r := b.postForm("/p/"+h.ID, url.Values{"csrf": {csrf}, "decision": {"deny"}, "reason": {"wrong\u202ebranch"}}, nil); r.code != 200 {
		t.Fatalf("deny: %d %q", r.code, r.body)
	}
	if res := waitResult(t, h); res.Outcome != approval.Denied || res.Reason != "wrong branch" || res.Channel != "web:phone" {
		t.Fatalf("result %+v", res)
	}
}

func loggedIn(t *testing.T, e *env, name string) (*browser, *softAuth) {
	t.Helper()
	a := newSoftAuth(t, testHost, testOrigin)
	e.enroll(t, name, a)
	b := e.browser()
	if r := b.login(t, a, ""); r.code != 200 {
		t.Fatalf("login %d %q", r.code, r.body)
	}
	return b, a
}

func TestDecisionNeedsSessionCSRFAndOrigin(t *testing.T) {
	e := newEnv(t)
	b, _ := loggedIn(t, e, "yubikey")
	h := e.m.Create("sess-1", 2, approval.Desc{Tool: "git_push"})
	csrf := csrfOf(t, b.get("/p/"+h.ID).body)
	good := url.Values{"csrf": {csrf}, "decision": {"approve"}}
	cases := []struct {
		name string
		v    url.Values
		hdr  map[string]string
		want int
	}{
		{"no csrf", url.Values{"decision": {"approve"}}, nil, 400},
		{"wrong csrf", url.Values{"csrf": {"x" + csrf[1:]}, "decision": {"approve"}}, nil, 403},
		{"empty csrf", url.Values{"csrf": {""}, "decision": {"approve"}}, nil, 403},
		{"no origin", good, map[string]string{"Origin": ""}, 403},
		{"other origin", good, map[string]string{"Origin": "https://evil.example"}, 403},
		{"null origin", good, map[string]string{"Origin": "null"}, 403},
		{"http origin", good, map[string]string{"Origin": "http://gate.example.com"}, 403},
		{"extra field", url.Values{"csrf": {csrf}, "decision": {"approve"}, "x": {"1"}}, nil, 400},
		{"twice", url.Values{"csrf": {csrf}, "decision": {"approve", "deny"}}, nil, 400},
		{"bad decision", url.Values{"csrf": {csrf}, "decision": {"Approve"}}, nil, 400},
		{"json body", good, map[string]string{"Content-Type": "application/json"}, 415},
	}
	for _, tc := range cases {
		if r := b.postForm("/p/"+h.ID, tc.v, tc.hdr); r.code != tc.want {
			t.Errorf("%s: %d %q, want %d", tc.name, r.code, r.body, tc.want)
		}
	}
	anon := e.browser()
	if r := anon.postForm("/p/"+h.ID, good, nil); r.code != 401 {
		t.Fatalf("anonymous decision: %d", r.code)
	}
	if _, ok := e.m.LookupID(h.ID); !ok {
		t.Fatal("approval decided by a refused request")
	}
	if r := b.postForm("/p/"+h.ID, url.Values{"csrf": {csrf}, "decision": {"approve"}, "pad": {strings.Repeat("a", maxFormBody)}}, nil); r.code != 413 {
		t.Fatalf("oversized form: %d", r.code)
	}
	other := e.browser()
	other.cookies = b.cookies
	other.ip = "203.0.113.9"
	if r := other.postForm("/p/"+h.ID, good, nil); r.code != 200 {
		t.Fatalf("decision with the right session from another address: %d %q", r.code, r.body)
	}
}

func TestLoginRefusals(t *testing.T) {
	cases := []struct {
		name string
		mut  func(a *softAuth)
	}{
		{"no user verification", func(a *softAuth) { a.noUV = true }},
		{"other origin", func(a *softAuth) { a.origin = "https://gate.example.com.evil.example" }},
		{"other rp id", func(a *softAuth) { a.rpID = "evil.example" }},
		{"create type on get", func(a *softAuth) { a.typ = "webauthn.create" }},
		{"loopback origin", func(a *softAuth) { a.origin = "http://127.0.0.1:8788" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			a := newSoftAuth(t, testHost, testOrigin)
			e.enroll(t, "yubikey", a)
			tc.mut(a)
			b := e.browser()
			if r := b.login(t, a, ""); r.code != 401 {
				t.Fatalf("login: %d %q", r.code, r.body)
			}
			if _, ok := b.cookies[sessionCookie]; ok {
				t.Fatal("session cookie set")
			}
		})
	}
	t.Run("unknown credential", func(t *testing.T) {
		e := newEnv(t)
		e.enroll(t, "yubikey", newSoftAuth(t, testHost, testOrigin))
		if r := e.browser().login(t, newSoftAuth(t, testHost, testOrigin), ""); r.code != 401 {
			t.Fatalf("login: %d", r.code)
		}
	})
	t.Run("nothing enrolled", func(t *testing.T) {
		e := newEnv(t)
		if r := e.browser().postJSON("/login/begin", "{}"); r.code != 401 {
			t.Fatalf("begin: %d", r.code)
		}
	})
}

func TestEnrollRequiresUserVerification(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, testHost, testOrigin)
	a.noUV = true
	link, _, err := e.s.CreateEnrollment("yubikey")
	if err != nil {
		t.Fatal(err)
	}
	p := strings.TrimPrefix(link, testOrigin)
	b := e.browser()
	begin := b.postJSON(p+"/begin", "{}")
	if r := b.postJSON(p+"/finish", string(a.create(t, []byte(begin.body)))); r.code != 400 {
		t.Fatalf("finish without UV: %d %q", r.code, r.body)
	}
	if creds, _ := e.s.Credentials(); len(creds) != 0 {
		t.Fatalf("stored %+v", creds)
	}
}

func TestLoginCeremonyIsSingleUse(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, testHost, testOrigin)
	a.step = 0
	e.enroll(t, "yubikey", a)
	b := e.browser()
	begin := b.postJSON("/login/begin", "{}")
	loginCookieValue := b.cookies[loginCookie]
	assertion := string(a.get(t, []byte(begin.body)))
	if r := b.postJSON("/login/finish", assertion); r.code != 200 {
		t.Fatalf("first: %d %q", r.code, r.body)
	}
	b2 := e.browser()
	b2.cookies[loginCookie] = loginCookieValue
	if r := b2.postJSON("/login/finish", assertion); r.code != 401 {
		t.Fatalf("replay with the used ceremony: %d", r.code)
	}
	b3 := e.browser()
	b3.postJSON("/login/begin", "{}")
	if r := b3.postJSON("/login/finish", assertion); r.code != 401 {
		t.Fatalf("replay into a fresh ceremony: %d", r.code)
	}
	b4 := e.browser()
	begin = b4.postJSON("/login/begin", "{}")
	e.clk.Add(loginTTL)
	if r := b4.postJSON("/login/finish", string(a.get(t, []byte(begin.body)))); r.code != 401 {
		t.Fatalf("expired ceremony: %d", r.code)
	}
}

func TestSignCounterGoingBackIsRefused(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, testHost, testOrigin)
	a.counter = 10
	e.enroll(t, "yubikey", a)
	if r := e.browser().login(t, a, ""); r.code != 200 {
		t.Fatalf("login: %d", r.code)
	}
	a.counter = 3
	if r := e.browser().login(t, a, ""); r.code != 401 {
		t.Fatalf("counter went back: %d", r.code)
	}
	z := newSoftAuth(t, testHost, testOrigin)
	z.step = 0
	e.enroll(t, "phone", z)
	for i := range 2 {
		if r := e.browser().login(t, z, ""); r.code != 200 {
			t.Fatalf("zero counter login %d: %d", i, r.code)
		}
	}
}

func TestSessionIdleAndAbsoluteExpiry(t *testing.T) {
	e := newEnv(t)
	b, _ := loggedIn(t, e, "yubikey")
	e.clk.Add(14 * time.Minute)
	if r := b.get("/"); r.code != 200 {
		t.Fatalf("within idle: %d", r.code)
	}
	e.clk.Add(15 * time.Minute)
	if r := b.get("/"); r.code != http.StatusSeeOther {
		t.Fatalf("after idle: %d", r.code)
	}
	b, _ = loggedIn(t, e, "phone")
	for i := range 5 {
		e.clk.Add(10 * time.Minute)
		if r := b.get("/"); r.code != 200 {
			t.Fatalf("active at %d min: %d", (i+1)*10, r.code)
		}
	}
	e.clk.Add(10 * time.Minute)
	if r := b.get("/"); r.code != http.StatusSeeOther {
		t.Fatalf("after the absolute limit: %d", r.code)
	}
}

func TestRevokeEndsSessionsAndLogins(t *testing.T) {
	e := newEnv(t)
	b, a := loggedIn(t, e, "yubikey")
	other, _ := loggedIn(t, e, "phone")
	if ok, err := e.s.RevokeCredential("yubikey"); !ok || err != nil {
		t.Fatalf("revoke %v %v", ok, err)
	}
	if r := b.get("/"); r.code != http.StatusSeeOther {
		t.Fatalf("revoked session: %d", r.code)
	}
	if r := other.get("/"); r.code != 200 {
		t.Fatalf("other credential's session: %d", r.code)
	}
	if r := e.browser().login(t, a, ""); r.code != 401 {
		t.Fatalf("login with the revoked passkey: %d", r.code)
	}
}

func TestLogout(t *testing.T) {
	e := newEnv(t)
	b, _ := loggedIn(t, e, "yubikey")
	csrf := csrfOf(t, b.get("/").body)
	stolen := b.cookies[sessionCookie]
	if r := b.postForm("/logout", url.Values{"csrf": {"nope"}}, nil); r.code != 403 {
		t.Fatalf("logout with a bad csrf: %d", r.code)
	}
	if r := b.postForm("/logout", url.Values{"csrf": {csrf}}, nil); r.code != http.StatusSeeOther {
		t.Fatalf("logout: %d", r.code)
	}
	c := e.browser()
	c.cookies[sessionCookie] = stolen
	if r := c.get("/"); r.code != http.StatusSeeOther {
		t.Fatalf("session after logout: %d", r.code)
	}
}

func TestHostCheckAndUniform404(t *testing.T) {
	e := newEnv(t)
	b, _ := loggedIn(t, e, "yubikey")
	h := e.m.Create("sess-1", 2, approval.Desc{Tool: "git_push"})
	n := e.notif.waitFor(t, h.ID)
	secretPath := strings.TrimPrefix(n.URL, testOrigin)
	link, _, _ := e.s.CreateEnrollment("phone")
	enrollPath := strings.TrimPrefix(link, testOrigin)
	ref := b.get("/nope")
	if ref.code != 404 {
		t.Fatalf("unknown path: %d", ref.code)
	}
	for _, host := range []string{loopHost, "localhost:8788", "gate.example.com.evil.example", "", "evil.example"} {
		lb := e.browser()
		lb.host = host
		lb.cookies = b.cookies
		for _, p := range []string{"/", "/login", "/p/" + h.ID, enrollPath, "/static/webauthn.js"} {
			if r := lb.get(p); r.code != 404 || r.body != ref.body {
				t.Errorf("host %q path %s: %d %q", host, p, r.code, r.body)
			}
		}
		for _, p := range []string{"/login/begin", "/p/" + h.ID, enrollPath + "/begin"} {
			if r := lb.postJSON(p, "{}"); r.code != 404 {
				t.Errorf("host %q POST %s: %d", host, p, r.code)
			}
		}
		if r := lb.get("/healthz"); r.code != 200 {
			t.Errorf("healthz on %q: %d", host, r.code)
		}
	}
	for _, p := range []string{"/p/000000000000", "/p/zz", "/p/" + h.ID + "/x", "/p//" + h.ID, "/p/./" + h.ID, "/enroll/" + strings.Repeat("0", 64), "/enroll/x", "/login/x"} {
		if r := b.get(p); r.code != 404 || r.body != ref.body {
			t.Errorf("logged-in %s: %d %q", p, r.code, r.body)
		}
	}
	lb := e.browser()
	lb.host = loopHost
	lb.origin = "http://" + loopHost
	if r := lb.get(secretPath); r.code != 200 || !strings.Contains(r.body, "git_push") {
		t.Fatalf("secret link on loopback: %d %q", r.code, r.body)
	}
	if r := lb.postForm(secretPath, url.Values{"decision": {"approve"}}, map[string]string{"Origin": testOrigin}); r.code != 403 {
		t.Fatalf("secret link with the public origin on loopback: %d", r.code)
	}
	if r := lb.postForm(secretPath, url.Values{"decision": {"approve"}}, nil); r.code != 200 {
		t.Fatalf("secret link decision on loopback: %d %q", r.code, r.body)
	}
	if res := waitResult(t, h); res.Outcome != approval.Approved || res.Channel != "approval-page" {
		t.Fatalf("result %+v", res)
	}
}

func TestSecretLinkOnThePublicHost(t *testing.T) {
	e := newEnv(t)
	h := e.m.Create("sess-1", 2, approval.Desc{Tool: "git_push"})
	n := e.notif.waitFor(t, h.ID)
	if !strings.HasPrefix(n.URL, testOrigin+"/a/") {
		t.Fatalf("notification url %q", n.URL)
	}
	b := e.browser()
	p := strings.TrimPrefix(n.URL, testOrigin)
	if r := b.postForm(p, url.Values{"decision": {"deny"}}, nil); r.code != 200 {
		t.Fatalf("decide: %d %q", r.code, r.body)
	}
	if res := waitResult(t, h); res.Outcome != approval.Denied {
		t.Fatalf("result %+v", res)
	}
}

func TestEnrollmentLinks(t *testing.T) {
	e := newEnv(t)
	if _, _, err := e.s.CreateEnrollment("Bad Name"); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("bad name: %v", err)
	}
	link, exp, err := e.s.CreateEnrollment("yubikey")
	if err != nil || !strings.HasPrefix(link, testOrigin+"/enroll/") || !exp.Equal(e.clk.Now().Add(enrollTTL)) {
		t.Fatalf("link %q exp %s err %v", link, exp, err)
	}
	if _, _, err := e.s.CreateEnrollment("yubikey"); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("pending name reused: %v", err)
	}
	p := strings.TrimPrefix(link, testOrigin)
	a := newSoftAuth(t, testHost, testOrigin)
	b := e.browser()
	if r := b.postJSON(p+"/finish", "{}"); r.code != 400 {
		t.Fatalf("finish before begin: %d", r.code)
	}
	begin := b.postJSON(p+"/begin", "{}")
	if r := b.postJSON(p+"/finish", string(a.create(t, []byte(begin.body)))); r.code != 200 {
		t.Fatalf("finish: %d %q", r.code, r.body)
	}
	if r := b.get(p); r.code != 404 {
		t.Fatalf("used link: %d", r.code)
	}
	if r := b.postJSON(p+"/begin", "{}"); r.code != 404 {
		t.Fatalf("used link begin: %d", r.code)
	}
	if _, _, err := e.s.CreateEnrollment("yubikey"); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("enrolled name reused: %v", err)
	}
	link2, _, _ := e.s.CreateEnrollment("phone")
	e.clk.Add(enrollTTL)
	if r := b.get(strings.TrimPrefix(link2, testOrigin)); r.code != 404 {
		t.Fatalf("expired link: %d", r.code)
	}
	link3, _, _ := e.s.CreateEnrollment("tablet")
	p3 := strings.TrimPrefix(link3, testOrigin)
	again := newSoftAuth(t, testHost, testOrigin)
	again.credID = a.credID
	begin = b.postJSON(p3+"/begin", "{}")
	if !strings.Contains(begin.body, b64.EncodeToString(a.credID)) {
		t.Fatalf("excludeCredentials misses the existing passkey: %s", begin.body)
	}
	if r := b.postJSON(p3+"/finish", string(again.create(t, []byte(begin.body)))); r.code != 409 {
		t.Fatalf("enrolling an existing credential id: %d", r.code)
	}
	for range maxEnrollTries {
		b.postJSON(p3+"/begin", "{}")
		b.postJSON(p3+"/finish", "{}")
	}
	if r := b.get(p3); r.code != 404 {
		t.Fatalf("link after too many tries: %d", r.code)
	}
}

func TestCeremonyPostsNeedTheOrigin(t *testing.T) {
	e := newEnv(t)
	e.enroll(t, "yubikey", newSoftAuth(t, testHost, testOrigin))
	b := e.browser()
	b.origin = "https://evil.example"
	for _, p := range []string{"/login/begin", "/login/finish"} {
		if r := b.postJSON(p, "{}"); r.code != 403 {
			t.Errorf("%s: %d", p, r.code)
		}
	}
	b.origin = testOrigin
	if r := b.do(http.MethodPost, "/login/begin", "text/plain", "{}", nil); r.code != 415 {
		t.Fatalf("begin with text/plain: %d", r.code)
	}
}

func TestLoginNextIsOnlyALocalPage(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, testHost, testOrigin)
	e.enroll(t, "yubikey", a)
	for _, next := range []string{"https://evil.example/", "//evil.example", "/p/../x", "/enroll/x", "/p/ABCDEF012345"} {
		r := e.browser().login(t, a, next)
		if r.code != 200 || !strings.Contains(r.body, `"redirect":"/"`) {
			t.Errorf("next %q: %d %q", next, r.code, r.body)
		}
	}
	if r := e.browser().get("/login?next=" + url.QueryEscape("https://evil.example/")); !strings.Contains(r.body, `data-finish="/login/finish?next=%2F"`) {
		t.Errorf("login page kept a foreign next: %q", r.body)
	}
}

func TestRateLimits(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.RateLimit = 3 })
	b := e.browser()
	for i := range 3 {
		if r := b.get("/nope"); r.code != 404 {
			t.Fatalf("request %d: %d", i, r.code)
		}
	}
	if r := b.get("/login"); r.code != 429 {
		t.Fatalf("over the limit: %d", r.code)
	}
	lb := e.browser()
	lb.host = loopHost
	lb.ip = b.ip
	if r := lb.get("/x"); r.code != 429 {
		t.Fatalf("wrong host is counted under the same key: %d", r.code)
	}
	other := e.browser()
	other.ip = "203.0.113.1"
	if r := other.get("/login"); r.code != 200 {
		t.Fatalf("another client: %d", r.code)
	}
	if r := b.get("/healthz"); r.code != 200 {
		t.Fatalf("healthz: %d", r.code)
	}

	e = newEnv(t)
	b = e.browser()
	for range ceremonyLimit {
		b.postJSON("/login/begin", "{}")
	}
	if r := b.postJSON("/login/begin", "{}"); r.code != 429 {
		t.Fatalf("ceremony limit: %d", r.code)
	}
}

func TestOversizedCeremonyBodies(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, testHost, testOrigin)
	e.enroll(t, "yubikey", a)
	b := e.browser()
	b.postJSON("/login/begin", "{}")
	if r := b.postJSON("/login/finish", `{"x":"`+strings.Repeat("a", maxJSONBody)+`"}`); r.code != 413 {
		t.Fatalf("oversized finish: %d", r.code)
	}
}

func TestSecurityHeadersAndScriptOnlyOnCeremonyPages(t *testing.T) {
	e := newEnv(t)
	b, _ := loggedIn(t, e, "yubikey")
	login := e.browser().get("/login")
	if csp := login.header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe") {
		t.Fatalf("login csp %q", csp)
	}
	inbox := b.get("/")
	if csp := inbox.header.Get("Content-Security-Policy"); strings.Contains(csp, "script-src") {
		t.Fatalf("inbox allows scripts: %q", csp)
	}
	for _, r := range []resp{login, inbox, b.get("/nope")} {
		for k, want := range map[string]string{"Cache-Control": "no-store", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin", "X-Content-Type-Options": "nosniff"} {
			if got := r.header.Get(k); got != want {
				t.Errorf("%s = %q, want %q", k, got, want)
			}
		}
	}
	if strings.Contains(inbox.body, "<script") || strings.Contains(b.get("/").body, " on") {
		t.Fatalf("inbox has script or handler: %q", inbox.body)
	}
}

func TestApprovalPageEscapesUntrustedText(t *testing.T) {
	e := newEnv(t)
	b, _ := loggedIn(t, e, "yubikey")
	h := e.m.ReserveMeta("sess-<b>1</b>", 2, approval.Desc{Tool: "git_push", Facts: map[string]string{"<k>": "<script>alert(1)</script>\u202e"}}, approval.Meta{SessionLabel: "<i>x</i>", Rule: "<r>"})
	r := b.get("/p/" + h.ID)
	for _, bad := range []string{"<script>alert", "<b>1", "<i>x", "<k>", "<r>", "\u202e"} {
		if strings.Contains(r.body, bad) {
			t.Errorf("page contains %q", bad)
		}
	}
	if !strings.Contains(r.body, "⟦U+202E⟧") {
		t.Errorf("bidi override not marked: %q", r.body)
	}
	if i := b.get("/"); strings.Contains(i.body, "<i>x") {
		t.Errorf("inbox renders the label raw")
	}
}

func TestWithoutOriginOnlySecretLinksAnswer(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.Origin = "" })
	if _, _, err := e.s.CreateEnrollment("yubikey"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("enrollment without origin: %v", err)
	}
	b := e.browser()
	for _, p := range []string{"/", "/login", "/p/000000000000", "/static/webauthn.js"} {
		if r := b.get(p); r.code != 404 {
			t.Errorf("%s: %d", p, r.code)
		}
	}
	if r := b.postJSON("/login/begin", "{}"); r.code != 404 {
		t.Errorf("login begin: %d", r.code)
	}
	if e.s.ApprovalURL("abc") != "" {
		t.Error("approval url without origin")
	}
}

func TestCrossSiteNavigationIsBouncedOnce(t *testing.T) {
	e := newEnv(t)
	b, _ := loggedIn(t, e, "yubikey")
	h := e.m.Create("sess-1", 2, approval.Desc{Tool: "git_push"})
	stolen := b.cookies[sessionCookie]
	delete(b.cookies, sessionCookie)
	for _, site := range []string{"cross-site", "same-site"} {
		for _, p := range []string{"/p/" + h.ID, "/"} {
			r := b.do(http.MethodGet, p, "", "", map[string]string{"Sec-Fetch-Site": site, "Sec-Fetch-Mode": "navigate"})
			want := `<meta http-equiv="refresh" content="0;url=` + p + `">`
			if r.code != 200 || !strings.Contains(r.body, want) {
				t.Fatalf("%s %s: %d %q", site, p, r.code, r.body)
			}
			if r.header.Get("Cache-Control") != "no-store" || strings.Contains(r.body, "git_push") {
				t.Fatalf("bounce page leaks or caches: %q", r.body)
			}
		}
	}
	if r := b.do(http.MethodGet, "/p/"+h.ID, "", "", map[string]string{"Sec-Fetch-Site": "same-origin"}); r.code != http.StatusSeeOther {
		t.Fatalf("same-origin follow-up without a cookie must go to the login, not bounce again: %d %q", r.code, r.body)
	}
	b.cookies[sessionCookie] = stolen
	if r := b.do(http.MethodGet, "/p/"+h.ID, "", "", map[string]string{"Sec-Fetch-Site": "same-origin"}); r.code != 200 || !strings.Contains(r.body, "git_push") {
		t.Fatalf("same-origin follow-up with the cookie: %d", r.code)
	}
	if r := b.do(http.MethodGet, "/p/"+h.ID, "", "", map[string]string{"Sec-Fetch-Site": "cross-site"}); r.code != 200 || !strings.Contains(r.body, "git_push") {
		t.Fatalf("cross-site with the cookie (Lax-like client) must not bounce: %d %q", r.code, r.body)
	}
	delete(b.cookies, sessionCookie)
	for _, hdr := range []map[string]string{{"Sec-Fetch-Site": "none"}, {"Sec-Fetch-Site": ""}} {
		if r := b.do(http.MethodGet, "/p/"+h.ID, "", "", hdr); r.code != http.StatusSeeOther {
			t.Fatalf("%v: %d", hdr, r.code)
		}
	}
	for _, p := range []string{"/p/000000000000x", "/login", "/nope", "/enroll/" + strings.Repeat("0", 64)} {
		r := b.do(http.MethodGet, p, "", "", map[string]string{"Sec-Fetch-Site": "cross-site"})
		if strings.Contains(r.body, "http-equiv") {
			t.Fatalf("%s bounced: %q", p, r.body)
		}
	}
	lb := e.browser()
	lb.host = loopHost
	if r := lb.do(http.MethodGet, "/p/"+h.ID, "", "", map[string]string{"Sec-Fetch-Site": "cross-site"}); r.code != 404 {
		t.Fatalf("bounce on the wrong host: %d", r.code)
	}
	if r := b.do(http.MethodPost, "/p/"+h.ID, "application/x-www-form-urlencoded", "decision=approve", map[string]string{"Sec-Fetch-Site": "cross-site"}); strings.Contains(r.body, "http-equiv") || r.code != 401 {
		t.Fatalf("POST bounced: %d %q", r.code, r.body)
	}
}

func TestCredentialsShowBackupStateAndAuthenticatorName(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, testHost, testOrigin)
	a.be = true
	e.enroll(t, "phone", a)
	list, err := e.s.Credentials()
	if err != nil || len(list) != 1 {
		t.Fatalf("%+v %v", list, err)
	}
	if c := list[0]; !c.BackupEligible || c.BackupState || c.AAGUID != "00000000-0000-0000-0000-000000000000" || c.Authenticator != "" {
		t.Fatalf("%+v", c)
	}
	if got := authenticatorName("531126d6-e717-415c-9320-3d9aa6981239"); got != "Dashlane" {
		t.Fatalf("dashlane: %q", got)
	}
}

func putAction(e *env, id, kind, summary string) {
	now := e.clk.Now()
	e.m.PutAction(approval.ActionView{ID: id, Kind: kind, Summary: summary, CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute)})
}

func TestHumanActionPagesNeedTheLogin(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, testHost, testOrigin)
	e.enroll(t, "phone", a)
	id := "0123456789ab"
	putAction(e, id, "browser_login", "kubectl-oidc_login needs a browser login at login.example.com")
	if got := e.s.ActionURL(id); got != testOrigin+"/act/"+id {
		t.Fatalf("action url %q", got)
	}

	b := e.browser()
	r := b.get("/act/" + id)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/login?next=%2Fact%2F"+id {
		t.Fatalf("anonymous action page: %d %q", r.code, r.header.Get("Location"))
	}
	if r := b.do(http.MethodGet, "/act/"+id, "", "", map[string]string{"Sec-Fetch-Site": "cross-site"}); r.code != 200 ||
		!strings.Contains(r.body, `content="0;url=/act/`+id+`"`) || strings.Contains(r.body, "kubectl") {
		t.Fatalf("cross-site bounce: %d %q", r.code, r.body)
	}
	fin := b.login(t, a, "/act/"+id)
	if fin.code != 200 || !strings.Contains(fin.body, `"redirect":"/act/`+id+`"`) {
		t.Fatalf("login with next=/act: %d %q", fin.code, fin.body)
	}
	page := b.get("/act/" + id)
	if page.code != 200 || !strings.Contains(page.body, "kubectl-oidc_login needs a browser login at login.example.com") ||
		!strings.Contains(page.body, "browser_login") || strings.Contains(page.body, "<form method=\"post\">") {
		t.Fatalf("action page: %d %q", page.code, page.body)
	}
	inbox := b.get("/")
	if inbox.code != 200 || !strings.Contains(inbox.body, `href="/act/`+id+`"`) || !strings.Contains(inbox.body, "needs a browser login") {
		t.Fatalf("inbox: %d %q", inbox.code, inbox.body)
	}
	if r := b.postForm("/act/"+id, url.Values{"csrf": {csrfOf(t, inbox.body)}}, nil); r.code != 404 {
		t.Fatalf("POST to an action page: %d", r.code)
	}

	e.m.DoneAction(id, "done")
	for _, p := range []string{"/act/" + id, "/act/000000000000"} {
		if r := b.get(p); r.code != 404 || !strings.Contains(r.body, "no longer waiting") || !strings.Contains(r.body, `href="/"`) {
			t.Errorf("%s: %d %q", p, r.code, r.body)
		}
	}
	for _, p := range []string{"/act/zz", "/act/" + id + "/x", "/act//" + id} {
		if r := b.get(p); r.code != 404 || strings.Contains(r.body, "no longer waiting") {
			t.Errorf("%s: %d %q", p, r.code, r.body)
		}
	}
	putAction(e, "ba9876543210", "card_missing", "the OpenPGP card is not connected")
	lb := e.browser()
	lb.host = loopHost
	lb.cookies = b.cookies
	if r := lb.get("/act/ba9876543210"); r.code != 404 {
		t.Fatalf("action page on the loopback host: %d", r.code)
	}
}

func TestExpiredActionIsGone(t *testing.T) {
	e := newEnv(t)
	b, _ := loggedIn(t, e, "phone")
	putAction(e, "0123456789ab", "pin_needed", "the OpenPGP card needs its PIN")
	if r := b.get("/act/0123456789ab"); r.code != 200 {
		t.Fatalf("open action: %d", r.code)
	}
	past := time.Now().Add(-time.Minute)
	e.m.PutAction(approval.ActionView{ID: "0123456789ab", Kind: "pin_needed", Summary: "s", CreatedAt: past.Add(-time.Minute), ExpiresAt: past})
	if r := b.get("/act/0123456789ab"); r.code != 404 {
		t.Fatalf("expired action: %d", r.code)
	}
	if r := b.get("/"); strings.Contains(r.body, "/act/") {
		t.Fatalf("inbox lists an expired action: %q", r.body)
	}
}

func TestClosedActionPageFollowsOrExplains(t *testing.T) {
	type closed struct{ outcome, next string }
	ends := map[string]closed{
		"000000000001": {"exited", "0123456789ab"},
		"000000000002": {"exited", ""},
		"000000000003": {"replaced", "ffffffffffff"},
		"000000000004": {"expired", ""},
		"000000000005": {"done", ""},
		"000000000006": {"canceled", ""},
		"000000000007": {"exited", "../../logout"},
	}
	e := newEnv(t, func(c *Config) {
		c.ActionClosed = func(id string) (string, string, bool) { x, ok := ends[id]; return x.outcome, x.next, ok }
	})
	a := newSoftAuth(t, testHost, testOrigin)
	e.enroll(t, "phone", a)
	putAction(e, "0123456789ab", "browser_login", "kubelogin needs a browser login at login.example.com")
	b := e.browser()
	if r := b.get("/act/000000000001"); r.code != http.StatusSeeOther || r.header.Get("Location") != "/login?next=%2Fact%2F000000000001" {
		t.Fatalf("anonymous closed action: %d %q", r.code, r.header.Get("Location"))
	}
	b.login(t, a, "/")
	if r := b.get("/act/000000000001"); r.code != http.StatusSeeOther || r.header.Get("Location") != "/act/0123456789ab" {
		t.Fatalf("closed action with an open successor: %d %q", r.code, r.header.Get("Location"))
	}
	for id, want := range map[string]string{
		"000000000002": "has stopped",
		"000000000003": "newer request replaced it",
		"000000000004": "expired",
		"000000000005": "finished",
		"000000000006": "canceled",
		"000000000007": "has stopped",
	} {
		r := b.get("/act/" + id)
		if r.code != http.StatusGone || !strings.Contains(r.body, "no longer waiting") || !strings.Contains(r.body, want) || r.header.Get("Location") != "" {
			t.Errorf("%s: %d %q", id, r.code, r.body)
		}
	}
	if r := b.get("/act/0000000000ff"); r.code != http.StatusNotFound || !strings.Contains(r.body, "no longer waiting") {
		t.Fatalf("unknown action: %d %q", r.code, r.body)
	}
}

func TestActionURLWithoutOrigin(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.Origin = "" })
	if got := e.s.ActionURL("0123456789ab"); got != "" {
		t.Fatalf("action url without origin %q", got)
	}
}

func TestActionPageEscapesText(t *testing.T) {
	e := newEnv(t)
	b, _ := loggedIn(t, e, "phone")
	putAction(e, "0123456789ab", "<b>k</b>", "<script>alert(1)</script>\u202e")
	for _, p := range []string{"/act/0123456789ab", "/"} {
		r := b.get(p)
		for _, bad := range []string{"<script>alert", "<b>k", "\u202e"} {
			if strings.Contains(r.body, bad) {
				t.Errorf("%s contains %q", p, bad)
			}
		}
	}
}

func TestActionPageShowsDetail(t *testing.T) {
	details := map[string][2]string{
		"0123456789ab": {"https://login.example.com/device?user_code=WXYZ", "Confirm the login on that page."},
		"ba9876543210": {"", "Finish it in the laptop's browser."},
		"aaaaaaaaaaaa": {"javascript:alert(1)", ""},
	}
	e := newEnv(t, func(c *Config) {
		c.ActionDetail = func(id string) (string, string) { d := details[id]; return d[0], d[1] }
	})
	a := newSoftAuth(t, testHost, testOrigin)
	e.enroll(t, "phone", a)
	putAction(e, "0123456789ab", "device_code", "kubectl-oidc_login needs a device login at login.example.com")
	putAction(e, "ba9876543210", "browser_login", "kubectl-oidc_login needs a browser login at login.example.com")
	putAction(e, "aaaaaaaaaaaa", "browser_login", "x needs a browser login at login.example.com")
	b := e.browser()
	b.login(t, a, "/")
	dc := b.get("/act/0123456789ab")
	if dc.code != 200 || !strings.Contains(dc.body, `href="https://login.example.com/device?user_code=WXYZ"`) || !strings.Contains(dc.body, `rel="noreferrer noopener"`) || !strings.Contains(dc.body, "Confirm the login on that page.") {
		t.Fatalf("device code page: %q", dc.body)
	}
	bl := b.get("/act/ba9876543210")
	if bl.code != 200 || strings.Contains(bl.body, "Open the login page") || !strings.Contains(bl.body, "Finish it in the laptop&#39;s browser.") {
		t.Fatalf("browser login page: %q", bl.body)
	}
	js := b.get("/act/aaaaaaaaaaaa")
	if strings.Contains(js.body, "javascript:") {
		t.Fatalf("unsafe link rendered: %q", js.body)
	}
	if inbox := b.get("/"); strings.Contains(inbox.body, "user_code") {
		t.Fatalf("inbox leaks the link: %q", inbox.body)
	}
}

func TestDeviceRoutesOnlyOnThePublicHost(t *testing.T) {
	var hits []string
	dev := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.URL.Path)
		w.WriteHeader(http.StatusTeapot)
	})
	e := newEnv(t, func(c *Config) { c.Devices = dev })
	b := e.browser()
	if r := b.get("/device/v1/queue"); r.code != http.StatusTeapot || r.header.Get("Strict-Transport-Security") == "" {
		t.Fatalf("public host: %d %v", r.code, r.header)
	}
	lb := e.browser()
	lb.host = loopHost
	if r := lb.get("/device/v1/queue"); r.code != 404 {
		t.Fatalf("loopback host: %d", r.code)
	}
	if r := b.get("/device/v1/../v1/queue"); r.code != 404 {
		t.Fatalf("unclean path: %d", r.code)
	}
	if len(hits) != 1 || hits[0] != "/device/v1/queue" {
		t.Fatalf("hits %v", hits)
	}
	plain := newEnv(t)
	if r := plain.browser().get("/device/v1/queue"); r.code != 404 {
		t.Fatalf("without devices: %d", r.code)
	}
}
