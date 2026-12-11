package approval

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
)

const (
	pageBase   = "https://g"
	formType   = "application/x-www-form-urlencoded"
	unknownSec = "00000000-0000-4000-8000-000000000000"
)

// snap is a response reduced to what must be identical across 404 causes.
// Date is excluded: it is set by net/http from the wall clock.
type snap struct {
	Status int
	Header string
	Body   string
}

func snapOf(rec *httptest.ResponseRecorder) snap {
	res := rec.Result()
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		panic(err)
	}
	keys := make([]string, 0, len(res.Header))
	for k := range res.Header {
		if k != "Date" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s: %q\n", k, res.Header.Values(k))
	}
	return snap{Status: res.StatusCode, Header: b.String(), Body: string(body)}
}

type req struct {
	method, path, body, ctype string
	remote                    string
	header                    map[string]string
}

func serve(h http.Handler, r req) *httptest.ResponseRecorder {
	var body io.Reader
	if r.body != "" {
		body = strings.NewReader(r.body)
	}
	hr := httptest.NewRequest(r.method, r.path, body)
	if r.remote != "" {
		hr.RemoteAddr = r.remote
	}
	if r.ctype != "" {
		hr.Header.Set("Content-Type", r.ctype)
	}
	if r.header == nil && r.method == http.MethodPost {
		hr.Header.Set("Origin", "http://"+hr.Host)
	}
	for k, v := range r.header {
		hr.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, hr)
	return rec
}

func getReq(path string) req { return req{method: "GET", path: path} }

func postReq(path, body string) req {
	return req{method: "POST", path: path, body: body, ctype: formType}
}

func TestPostChecksOriginAgainstTheServedHost(t *testing.T) {
	e := newPageEnv(t, 1000)
	_, secret, path := e.create(t, Desc{Tool: "git_push"})
	for _, origin := range []string{"", "null", "http://evil.example", "http://example.com.evil", "https://example.com:8443", "ftp://example.com", "http://user@example.com", "http://example.com/x"} {
		r := postReq(path, approveBody("approve"))
		r.header = map[string]string{}
		if origin != "" {
			r.header["Origin"] = origin
		}
		rec := serve(e.h, r)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("origin %q: status %d, want 403", origin, rec.Code)
		}
		mustPending(t, e.m, secret)
	}
	r := postReq(path, approveBody("deny"))
	r.header = map[string]string{"Origin": "HTTPS://EXAMPLE.COM"}
	if rec := serve(e.h, r); rec.Code != http.StatusOK {
		t.Fatalf("matching origin with other case and scheme: %d %q", rec.Code, rec.Body.String())
	}
}

func TestPostOriginCheckFollowsTheHost(t *testing.T) {
	e := newPageEnv(t, 1000)
	_, _, path := e.create(t, Desc{Tool: "git_push"})
	hr := httptest.NewRequest("POST", path, strings.NewReader(approveBody("approve")))
	hr.Host = "127.0.0.1:8788"
	hr.Header.Set("Content-Type", formType)
	hr.Header.Set("Origin", "https://gate.example.com")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, hr)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("public origin on the loopback host: %d", rec.Code)
	}
	hr = httptest.NewRequest("POST", path, strings.NewReader(approveBody("approve")))
	hr.Host = "127.0.0.1:8788"
	hr.Header.Set("Content-Type", formType)
	hr.Header.Set("Origin", "http://127.0.0.1:8788")
	rec = httptest.NewRecorder()
	e.h.ServeHTTP(rec, hr)
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback origin on the loopback host: %d %q", rec.Code, rec.Body.String())
	}
}

func approveBody(d string) string { return url.Values{"decision": {d}}.Encode() }

type pageEnv struct {
	m     *Manager
	fn    *fakeNotifier
	clock *fakeClock
	h     http.Handler
}

func newPageEnv(t *testing.T, limit int) *pageEnv {
	t.Helper()
	fn := &fakeNotifier{}
	m := NewManager(time.Minute, pageBase, fn)
	clock := newFakeClock()
	m.now = clock.Now
	return &pageEnv{m: m, fn: fn, clock: clock, h: m.PageHandler(NewRateLimiter(limit, time.Hour), "")}
}

// create registers an approval and returns its handle and URL path.
func (e *pageEnv) create(t *testing.T, d Desc) (*Handle, string, string) {
	t.Helper()
	e.fn.mu.Lock()
	before := len(e.fn.list)
	e.fn.mu.Unlock()
	h := e.m.Create("sess-1", 2, d)
	deadline := time.Now().Add(2 * time.Second)
	for {
		e.fn.mu.Lock()
		n := len(e.fn.list)
		e.fn.mu.Unlock()
		if n > before {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no notification within 2s")
		}
		time.Sleep(time.Millisecond)
	}
	e.fn.mu.Lock()
	notif := e.fn.list[len(e.fn.list)-1]
	e.fn.mu.Unlock()
	secret := secretOf(t, notif, pageBase)
	return h, secret, "/a/" + secret
}

func mustPending(t *testing.T, m *Manager, secret string) {
	t.Helper()
	if _, ok := m.LookupSecret(secret); !ok {
		t.Fatal("approval is no longer pending")
	}
}

func resultOf(t *testing.T, h *Handle) Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return recvResult(t, waitAsync(h, ctx))
}

var securityHeaders = map[string]string{
	"Cache-Control":           "no-store",
	"Referrer-Policy":         "same-origin",
	"X-Frame-Options":         "DENY",
	"X-Content-Type-Options":  "nosniff",
	"Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
	"X-Robots-Tag":            "noindex",
}

func assertSecurityHeaders(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	for k, want := range securityHeaders {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("%s: header %s = %q, want %q", what, k, got, want)
		}
	}
}

func TestPageRendersFullDescEscaped(t *testing.T) {
	e := newPageEnv(t, 1000)
	long := strings.Repeat("0123456789abcdef", 6400) // 100 KiB, far past Summarize caps
	d := Desc{Tool: "git_push<b>", Facts: map[string]string{
		"branch":               "<script>alert(1)</script>",
		"quote":                `"><img src=x onerror=alert(1)> 'single'`,
		"multi":                "line1\nline2\r\n<end>",
		"long":                 long,
		"key<with>\"markup\"&": "v",
	}}
	h, secret, path := e.create(t, d)
	rec := serve(e.h, getReq(path))
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(strings.ReplaceAll(body, "<wbr>", ""), long) {
		t.Error("long value not rendered complete")
	}
	assertSecurityHeaders(t, "200 page", rec)
	if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("content-type = %q", ct)
	}
	for _, raw := range []string{"<script>", "<img", "<b>", "<with>", "<end>", `"markup"`} {
		if strings.Contains(body, raw) {
			t.Errorf("unescaped %q in body", raw)
		}
	}
	for _, want := range []string{
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"&lt;img src=x onerror=alert(1)&gt;",
		"&#39;single&#39;",
		"&#34;&gt;&lt;img",
		"line1<br>line2⟦U+000D⟧<br>&lt;end&gt;",
		"git_push&lt;b&gt;",
		"key&lt;with&gt;&#34;markup&#34;&amp;",
		"long (102400 chars)",
		"Approval " + h.ID,
		"Session sess-1",
		e.clock.Now().Add(time.Minute).UTC().Format(time.RFC3339),
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q", want[:min(len(want), 60)])
		}
	}
	if strings.Contains(body, secret) {
		t.Error("page echoes the secret")
	}
}

func TestPageHasNoInlineScriptStyleOrHandlers(t *testing.T) {
	e := newPageEnv(t, 1000)
	_, _, path := e.create(t, desc())
	body := serve(e.h, getReq(path)).Body.String()
	if !strings.Contains(body, "<form method=\"post\">") {
		t.Fatalf("form missing: %s", body)
	}
	for _, re := range []string{`(?i)<script`, `(?i)<style`, `(?i)\sstyle=`, `(?i)<[^>]*\son[a-z]+\s*=`, `(?i)javascript:`, `(?i)<link`, `(?i)<iframe`} {
		if regexp.MustCompile(re).MatchString(body) {
			t.Errorf("body matches %s", re)
		}
	}
}

func TestGetAndHeadNeverDecide(t *testing.T) {
	e := newPageEnv(t, 1000)
	h, secret, path := e.create(t, desc())
	for i := 0; i < 3; i++ {
		if rec := serve(e.h, getReq(path)); rec.Code != 200 {
			t.Fatalf("GET status = %d", rec.Code)
		}
		head := serve(e.h, req{method: "HEAD", path: path})
		if head.Code != 200 {
			t.Fatalf("HEAD status = %d", head.Code)
		}
	}
	// Query-string decisions on GET must be ignored too.
	for _, q := range []string{"?decision=approve", "?decision=deny"} {
		serve(e.h, getReq(path+q))
	}
	mustPending(t, e.m, secret)
	h.Cancel()
	if res := resultOf(t, h); res.Outcome != Canceled {
		t.Fatalf("outcome = %v, want Canceled (GET/HEAD must not decide)", res.Outcome)
	}
}

func TestPostDecides(t *testing.T) {
	for _, tc := range []struct {
		decision string
		want     Outcome
		body     string
	}{{"approve", Approved, "approved\n"}, {"deny", Denied, "denied\n"}} {
		t.Run(tc.decision, func(t *testing.T) {
			e := newPageEnv(t, 1000)
			h, _, path := e.create(t, desc())
			ch := waitAsync(h, context.Background())
			rec := serve(e.h, postReq(path, approveBody(tc.decision)))
			if rec.Code != 200 || rec.Body.String() != tc.body {
				t.Fatalf("post = %d %q", rec.Code, rec.Body.String())
			}
			assertSecurityHeaders(t, "post", rec)
			if res := recvResult(t, ch); res.Outcome != tc.want || res.Channel != "approval-page" {
				t.Fatalf("res = %+v", res)
			}
			if rec := serve(e.h, postReq(path, approveBody("approve"))); rec.Code != 404 {
				t.Fatalf("second post = %d", rec.Code)
			}
		})
	}
}

func TestPostRejectsMalformedWithoutDeciding(t *testing.T) {
	e := newPageEnv(t, 10000)
	_, secret, path := e.create(t, desc())
	big := "decision=approve&pad=" + strings.Repeat("a", maxPostBody)
	exact := "decision=approve&pad=" + strings.Repeat("a", maxPostBody-len("decision=approve&pad="))
	if len(exact) != maxPostBody {
		t.Fatalf("test bug: exact len = %d", len(exact))
	}
	cases := []struct {
		name string
		r    req
		want int
	}{
		{"json content type", req{method: "POST", path: path, body: approveBody("approve"), ctype: "application/json"}, 415},
		{"text content type", req{method: "POST", path: path, body: "decision=approve", ctype: "text/plain"}, 415},
		{"multipart content type", req{method: "POST", path: path, body: "decision=approve", ctype: "multipart/form-data; boundary=x"}, 415},
		{"no content type", req{method: "POST", path: path, body: "decision=approve"}, 415},
		{"garbage content type", req{method: "POST", path: path, body: "decision=approve", ctype: ";;;"}, 415},
		{"empty body", postReq(path, ""), 400},
		{"missing decision", postReq(path, "foo=approve"), 400},
		{"empty decision", postReq(path, "decision="), 400},
		{"unknown decision", postReq(path, "decision=maybe"), 400},
		{"case variant", postReq(path, "decision=Approve"), 400},
		{"duplicate same", postReq(path, "decision=approve&decision=approve"), 400},
		{"duplicate conflicting", postReq(path, "decision=approve&decision=deny"), 400},
		{"extra field", postReq(path, "decision=approve&x=1"), 400},
		{"bad escape", postReq(path, "decision=%zz"), 400},
		{"decision only in query", postReq(path+"?decision=approve", ""), 400},
		{"query approve body deny extra", postReq(path+"?decision=approve", "foo=bar"), 400},
		{"4KiB+1 body", postReq(path, big), 413},
		{"huge body", postReq(path, "decision=approve&pad="+strings.Repeat("a", 1<<20)), 413},
		{"exactly 4KiB but extra field", postReq(path, exact), 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := serve(e.h, tc.r)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (body %q)", rec.Code, tc.want, rec.Body.String())
			}
			assertSecurityHeaders(t, tc.name, rec)
			mustPending(t, e.m, secret)
		})
	}
	// A POST with the query carrying the other decision must follow the body only.
	rec := serve(e.h, postReq(path+"?decision=approve", approveBody("deny")))
	if rec.Code != 200 || rec.Body.String() != "denied\n" {
		t.Fatalf("body must win over query: %d %q", rec.Code, rec.Body.String())
	}
}

func TestPostWithBodyReaderErrorDoesNotDecide(t *testing.T) {
	e := newPageEnv(t, 1000)
	_, secret, path := e.create(t, desc())
	hr := httptest.NewRequest("POST", path, io.MultiReader(strings.NewReader("decision="), errReader{}))
	hr.Header.Set("Content-Type", formType)
	hr.Header.Set("Origin", "http://"+hr.Host)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, hr)
	if rec.Code != 400 {
		t.Fatalf("status = %d", rec.Code)
	}
	mustPending(t, e.m, secret)
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestBadPostsOnUnknownSecretStay404(t *testing.T) {
	e := newPageEnv(t, 1000)
	want := snapOf(serve(e.h, getReq("/a/"+unknownSec)))
	for name, r := range map[string]req{
		"wrong content type": {method: "POST", path: "/a/" + unknownSec, body: "x", ctype: "text/plain"},
		"oversized":          postReq("/a/"+unknownSec, strings.Repeat("a", 3*maxPostBody)),
		"bad decision":       postReq("/a/"+unknownSec, "decision=maybe"),
		"duplicate":          postReq("/a/"+unknownSec, "decision=approve&decision=deny"),
	} {
		if got := snapOf(serve(e.h, r)); got != want {
			t.Errorf("%s: got %+v, want %+v", name, got, want)
		}
	}
}

// deadPaths returns a path for every way a secret can be non-live.
func deadPaths(t *testing.T, e *pageEnv) map[string]string {
	t.Helper()
	paths := map[string]string{}

	hc, _, pc := e.create(t, desc())
	hc.Cancel()
	paths["canceled"] = pc

	_, sd, pd := e.create(t, desc())
	if err := e.m.DecideSecret(sd, true, "test"); err != nil {
		t.Fatal(err)
	}
	paths["decided"] = pd

	ht, _, pt := e.create(t, desc())
	paths["timed-out"] = pt

	e.clock.Advance(2 * time.Minute)
	if res := resultOf(t, ht); res.Outcome != TimedOut {
		t.Fatalf("setup: outcome = %v, want TimedOut", res.Outcome)
	}
	_, _, pe := e.create(t, desc())
	e.clock.Advance(2 * time.Minute) // expired but never swept or waited
	paths["expired-not-swept"] = pe

	paths["unknown-wellformed"] = "/a/" + unknownSec
	paths["too-short"] = "/a/garbage"
	paths["empty"] = "/a/"
	paths["upper-case-uuid"] = "/a/" + strings.ToUpper(strings.TrimPrefix(pd, "/a/"))
	paths["65-chars"] = "/a/" + strings.Repeat("a", 65)
	paths["64-chars"] = "/a/" + strings.Repeat("a", 64)
	paths["oversized"] = "/a/" + strings.Repeat("a", 100000)
	paths["bad-charset"] = "/a/" + strings.Repeat("z", 36)
	paths["unicode"] = "/a/" + strings.Repeat("é", 18)
	paths["encoded-slash"] = "/a/00000000-0000-4000-8000%2F000000000000"
	paths["nul"] = "/a/00000000-0000-4000-8000-00000000000%00"
	paths["extra-segment"] = "/a/" + unknownSec + "/x"
	paths["trailing-slash"] = "/a/" + unknownSec + "/"
	paths["other-prefix"] = "/b/" + unknownSec
	paths["root"] = "/"
	return paths
}

func TestUniform404(t *testing.T) {
	e := newPageEnv(t, 100000)
	paths := deadPaths(t, e)
	_, _, livePath := e.create(t, desc())
	for _, tc := range []struct {
		name string
		mk   func(path string) req
	}{
		{"GET", getReq},
		{"HEAD", func(p string) req { return req{method: "HEAD", path: p} }},
		{"POST", func(p string) req { return postReq(p, approveBody("approve")) }},
		{"POST deny", func(p string) req { return postReq(p, approveBody("deny")) }},
		{"POST wrong type", func(p string) req { return req{method: "POST", path: p, body: "x", ctype: "text/plain"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := snapOf(serve(e.h, tc.mk("/a/"+unknownSec)))
			if tc.name != "HEAD" && (ref.Status != 404 || ref.Body != "not found\n") {
				t.Fatalf("reference = %+v", ref)
			}
			if tc.name == "HEAD" && ref.Status != 404 {
				t.Fatalf("HEAD reference status = %d", ref.Status)
			}
			if !strings.Contains(ref.Header, `Content-Length: ["`) || !strings.Contains(ref.Header, "Content-Type") {
				t.Fatalf("reference lacks Content-Length/Content-Type: %s", ref.Header)
			}
			for _, k := range []string{"Cache-Control", "Referrer-Policy", "X-Frame-Options", "X-Content-Type-Options", "Content-Security-Policy", "X-Robots-Tag"} {
				if !strings.Contains(ref.Header, k+":") {
					t.Fatalf("reference lacks %s", k)
				}
			}
			for name, p := range paths {
				// "/" has no secret slot, "/a/<unknown>/x" etc. must also be uniform.
				got := snapOf(serve(e.h, tc.mk(p)))
				if got != ref {
					t.Errorf("%s: %+v\nwant %+v", name, got, ref)
				}
			}
		})
	}
	// None of the dead POSTs may have touched the live approval.
	mustPending(t, e.m, strings.TrimPrefix(livePath, "/a/"))
}

func TestOtherMethodsUniformAndHarmless(t *testing.T) {
	e := newPageEnv(t, 100000)
	h, secret, path := e.create(t, desc())
	for _, method := range []string{"PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "CONNECT", "PROPFIND"} {
		known := snapOf(serve(e.h, req{method: method, path: path, body: approveBody("approve"), ctype: formType}))
		unknown := snapOf(serve(e.h, req{method: method, path: "/a/" + unknownSec, body: approveBody("approve"), ctype: formType}))
		garbage := snapOf(serve(e.h, req{method: method, path: "/a/garbage"}))
		if known != unknown || known != garbage {
			t.Errorf("%s: known=%+v unknown=%+v garbage=%+v", method, known, unknown, garbage)
		}
		if known.Status != 405 {
			t.Errorf("%s: status = %d, want 405", method, known.Status)
		}
		if !strings.Contains(known.Header, `Allow: ["GET, HEAD, POST"]`) {
			t.Errorf("%s: Allow header missing: %s", method, known.Header)
		}
	}
	mustPending(t, e.m, secret)
	h.Cancel()
}

func TestRateLimitCountsEveryRequestBeforeLookup(t *testing.T) {
	e := newPageEnv(t, 4)
	_, secret, path := e.create(t, desc())
	// Four requests that never match a secret exhaust the budget.
	for _, p := range []string{"/a/garbage", "/a/" + unknownSec, "/", "/a/" + strings.Repeat("a", 500)} {
		if rec := serve(e.h, getReq(p)); rec.Code != 404 {
			t.Fatalf("%s: status = %d", p, rec.Code)
		}
	}
	// A live secret and a decision are now refused before any lookup.
	got := serve(e.h, getReq(path))
	if got.Code != 429 {
		t.Fatalf("live GET after budget = %d, want 429", got.Code)
	}
	post := serve(e.h, postReq(path, approveBody("approve")))
	if post.Code != 429 {
		t.Fatalf("live POST after budget = %d, want 429", post.Code)
	}
	unknown := serve(e.h, getReq("/a/"+unknownSec))
	if s := snapOf(got); s != snapOf(unknown) {
		t.Errorf("429 differs between live and unknown secret:\n%+v\n%+v", s, snapOf(unknown))
	}
	assertSecurityHeaders(t, "429", got)
	if b := got.Body.String(); strings.Contains(strings.ToLower(b), "secret") || strings.Contains(b, secret) {
		t.Errorf("429 body mentions secrets: %q", b)
	}
	mustPending(t, e.m, secret)
}

func TestRateLimitKeys(t *testing.T) {
	newH := func(header string) http.Handler {
		return newPageEnv(t, 2).m.PageHandler(NewRateLimiter(2, time.Hour), header)
	}
	status := func(h http.Handler, remote string, hdr map[string]string) int {
		return serve(h, req{method: "GET", path: "/a/garbage", remote: remote, header: hdr}).Code
	}
	t.Run("remote host ignores port", func(t *testing.T) {
		h := newH("")
		got := []int{
			status(h, "192.0.2.1:1000", nil), status(h, "192.0.2.1:2000", nil),
			status(h, "192.0.2.1:3000", nil), status(h, "192.0.2.2:1000", nil),
		}
		want := []int{404, 404, 429, 404}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("statuses = %v, want %v", got, want)
			}
		}
	})
	t.Run("unconfigured header is ignored", func(t *testing.T) {
		h := newH("")
		var last int
		for i := 0; i < 5; i++ {
			last = status(h, "192.0.2.1:1", map[string]string{"CF-Connecting-IP": strconv.Itoa(i)})
		}
		if last != 429 {
			t.Fatalf("spoofed header evaded the limiter: %d", last)
		}
	})
	t.Run("configured header keys the limiter", func(t *testing.T) {
		h := newH("CF-Connecting-IP")
		a := map[string]string{"CF-Connecting-IP": "198.51.100.1"}
		b := map[string]string{"CF-Connecting-IP": "198.51.100.2"}
		got := []int{
			status(h, "10.0.0.1:1", a), status(h, "10.0.0.2:1", a), status(h, "10.0.0.3:1", a),
			status(h, "10.0.0.1:1", b),
		}
		want := []int{404, 404, 429, 404}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("statuses = %v, want %v", got, want)
			}
		}
	})
	t.Run("empty header falls back to remote host", func(t *testing.T) {
		h := newH("CF-Connecting-IP")
		empty := map[string]string{"CF-Connecting-IP": ""}
		got := []int{status(h, "10.0.0.1:1", empty), status(h, "10.0.0.1:2", nil), status(h, "10.0.0.1:3", empty), status(h, "10.0.0.9:1", empty)}
		want := []int{404, 404, 429, 404}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("statuses = %v, want %v", got, want)
			}
		}
	})
	t.Run("overlong header values keep limiter memory bounded", func(t *testing.T) {
		l := NewRateLimiter(1000, time.Hour)
		h := newPageEnv(t, 1).m.PageHandler(l, "CF-Connecting-IP")
		for i := 0; i < 20; i++ {
			big := strings.Repeat("x", 100000) + strconv.Itoa(i)
			status(h, "10.0.0.1:1", map[string]string{"CF-Connecting-IP": big})
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		if len(l.entries) != 20 {
			t.Fatalf("entries = %d, want 20 distinct hashed keys", len(l.entries))
		}
		for k := range l.entries {
			if len(k) > maxKeyBytes {
				t.Fatalf("stored key of %d bytes", len(k))
			}
		}
	})
}

func TestSecurityHeadersOnEveryStatus(t *testing.T) {
	e := newPageEnv(t, 100000)
	_, _, path := e.create(t, desc())
	for name, r := range map[string]req{
		"200":      getReq(path),
		"404":      getReq("/a/" + unknownSec),
		"405":      {method: "PUT", path: path},
		"415":      {method: "POST", path: path, body: "x", ctype: "text/plain"},
		"400":      postReq(path, "decision=maybe"),
		"413":      postReq(path, strings.Repeat("a", 2*maxPostBody)),
		"200 post": postReq(path, approveBody("deny")),
	} {
		assertSecurityHeaders(t, name, serve(e.h, r))
	}
	limited := newPageEnv(t, 1).h
	serve(limited, getReq("/"))
	rec := serve(limited, getReq("/"))
	if rec.Code != 429 {
		t.Fatalf("status = %d", rec.Code)
	}
	assertSecurityHeaders(t, "429", rec)
}

func TestDecideAfterEndIsUniform404AndKeepsOutcome(t *testing.T) {
	t.Run("canceled", func(t *testing.T) {
		e := newPageEnv(t, 1000)
		h, _, path := e.create(t, desc())
		h.Cancel()
		if rec := serve(e.h, postReq(path, approveBody("approve"))); rec.Code != 404 || rec.Body.String() != "not found\n" {
			t.Fatalf("post = %d %q", rec.Code, rec.Body.String())
		}
		if res := resultOf(t, h); res.Outcome != Canceled || res.Channel != "" {
			t.Fatalf("res = %+v", res)
		}
	})
	t.Run("timed out", func(t *testing.T) {
		e := newPageEnv(t, 1000)
		h, _, path := e.create(t, desc())
		e.clock.Advance(2 * time.Minute)
		if rec := serve(e.h, postReq(path, approveBody("approve"))); rec.Code != 404 {
			t.Fatalf("post = %d", rec.Code)
		}
		if res := resultOf(t, h); res.Outcome != TimedOut {
			t.Fatalf("res = %+v", res)
		}
	})
	t.Run("decided elsewhere", func(t *testing.T) {
		e := newPageEnv(t, 1000)
		h, _, path := e.create(t, desc())
		if err := e.m.DecideID(h.ID, false, "chat"); err != nil {
			t.Fatal(err)
		}
		if rec := serve(e.h, postReq(path, approveBody("approve"))); rec.Code != 404 {
			t.Fatalf("post = %d", rec.Code)
		}
		if res := resultOf(t, h); res.Outcome != Denied || res.Channel != "chat" {
			t.Fatalf("res = %+v", res)
		}
	})
	t.Run("after wait returned", func(t *testing.T) {
		e := newPageEnv(t, 1000)
		h, _, path := e.create(t, desc())
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if res := h.Wait(ctx); res.Outcome != Canceled {
			t.Fatalf("res = %+v", res)
		}
		if rec := serve(e.h, postReq(path, approveBody("approve"))); rec.Code != 404 {
			t.Fatalf("post = %d", rec.Code)
		}
		if res := resultOf(t, h); res.Outcome != Canceled {
			t.Fatalf("outcome changed: %+v", res)
		}
	})
}

func TestConcurrentPostsExactlyOneWins(t *testing.T) {
	const iterations = 300
	for i := 0; i < iterations; i++ {
		e := newPageEnv(t, 1000000)
		h, _, path := e.create(t, desc())
		bodies := []string{"approve", "deny", "approve", "deny"}
		type outcome struct {
			code int
			body string
			dec  string
		}
		results := make([]outcome, len(bodies))
		start := make(chan struct{})
		var wg sync.WaitGroup
		for j, d := range bodies {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				rec := serve(e.h, postReq(path, approveBody(d)))
				results[j] = outcome{rec.Code, rec.Body.String(), d}
			}()
		}
		close(start)
		wg.Wait()
		var winners []outcome
		for _, r := range results {
			switch r.code {
			case 200:
				winners = append(winners, r)
			case 404:
				if r.body != "not found\n" {
					t.Fatalf("iter %d: loser body = %q", i, r.body)
				}
			default:
				t.Fatalf("iter %d: unexpected status %d", i, r.code)
			}
		}
		if len(winners) != 1 {
			t.Fatalf("iter %d: %d winners: %+v", i, len(winners), results)
		}
		want := Approved
		if winners[0].dec == "deny" {
			want = Denied
		}
		if res := resultOf(t, h); res.Outcome != want || res.Channel != "approval-page" {
			t.Fatalf("iter %d: result %+v does not match winner %q", i, res, winners[0].dec)
		}
	}
}

func TestNothingLoggedOrEchoed(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })

	e := newPageEnv(t, 1000)
	_, secret, path := e.create(t, desc())
	reqs := []req{
		getReq(path), {method: "HEAD", path: path}, {method: "PUT", path: path},
		postReq(path, "decision=maybe"),
		{method: "POST", path: path, body: "x", ctype: "text/plain"},
		postReq(path, strings.Repeat("a", 2*maxPostBody)),
		postReq(path, approveBody("approve")),
		postReq(path, approveBody("approve")), // now 404
		getReq(path),
	}
	for i, r := range reqs {
		rec := serve(e.h, r)
		if strings.Contains(rec.Body.String(), secret) {
			t.Errorf("request %d: body echoes secret", i)
		}
		for k, v := range rec.Header() {
			if strings.Contains(strings.Join(v, ","), secret) {
				t.Errorf("request %d: header %s echoes secret", i, k)
			}
		}
	}
	limited := newPageEnv(t, 1)
	_, s2, p2 := limited.create(t, desc())
	serve(limited.h, getReq(p2))
	if rec := serve(limited.h, getReq(p2)); strings.Contains(rec.Body.String(), s2) {
		t.Error("429 echoes secret")
	}
	if strings.Contains(logs.String(), secret) || strings.Contains(logs.String(), s2) {
		t.Errorf("secret logged: %s", logs.String())
	}
	if strings.Contains(logs.String(), "/a/") {
		t.Errorf("request path logged: %s", logs.String())
	}
}

func TestPageHandlerRejectsNilLimiter(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic for nil limiter")
		}
	}()
	NewManager(time.Minute, pageBase, nil).PageHandler(nil, "")
}

func TestEndToEndOverHTTP(t *testing.T) {
	e := newPageEnv(t, 1000)
	srv := httptest.NewServer(e.m.PageHandler(NewRateLimiter(1000, time.Minute), ""))
	t.Cleanup(srv.Close)
	h, _, path := e.create(t, desc())
	resp, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || !strings.Contains(string(body), "git_push") {
		t.Fatalf("get: %d %v %q", resp.StatusCode, err, body)
	}
	if resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
		t.Errorf("content-length %q vs %d", resp.Header.Get("Content-Length"), len(body))
	}
	preq, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(approveBody("approve")))
	if err != nil {
		t.Fatal(err)
	}
	preq.Header.Set("Content-Type", formType)
	preq.Header.Set("Origin", srv.URL)
	resp, err = http.DefaultClient.Do(preq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("post status = %d", resp.StatusCode)
	}
	if res := resultOf(t, h); res.Outcome != Approved {
		t.Fatalf("res = %+v", res)
	}
	// Oversized body over a real connection: rejected, server stays healthy.
	_, _, p2 := e.create(t, desc())
	big, err := http.NewRequest(http.MethodPost, srv.URL+p2, strings.NewReader("decision=approve&pad="+strings.Repeat("a", 1<<20)))
	if err != nil {
		t.Fatal(err)
	}
	big.Header.Set("Content-Type", formType)
	big.Header.Set("Origin", srv.URL)
	resp, err = http.DefaultClient.Do(big)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != 413 {
			t.Fatalf("oversized status = %d", resp.StatusCode)
		}
	}
	mustPending(t, e.m, strings.TrimPrefix(p2, "/a/"))
}

func TestRateLimiterWindow(t *testing.T) {
	l := NewRateLimiter(1, time.Minute)
	now := time.Now()
	l.now = func() time.Time { return now }
	if !l.Allow("k") || l.Allow("k") {
		t.Fatal("limit not enforced")
	}
	l.now = func() time.Time { return now.Add(2 * time.Minute) }
	if !l.Allow("k") {
		t.Fatal("window did not reset")
	}
	if l.Allow("k") {
		t.Fatal("limit not enforced in new window")
	}
}

func TestRateLimiterOddInputs(t *testing.T) {
	if NewRateLimiter(0, time.Minute).Allow("k") || NewRateLimiter(-3, time.Minute).Allow("k") {
		t.Fatal("limit <= 0 must deny")
	}
	l := NewRateLimiter(1, 0)
	if l.window != time.Minute {
		t.Fatalf("window = %v, want default", l.window)
	}
	if !l.Allow("k") || l.Allow("k") {
		t.Fatal("window <= 0 must not disable limiting")
	}
}

func TestRateLimiterConcurrentExactCounts(t *testing.T) {
	const keys, goroutines, limit = 50, 20, 7
	l := NewRateLimiter(limit, time.Hour)
	var wg sync.WaitGroup
	allowed := make([]int, keys)
	var mu sync.Mutex
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]int, keys)
			for round := 0; round < 3; round++ {
				for k := 0; k < keys; k++ {
					if l.Allow("key-" + strconv.Itoa(k)) {
						local[k]++
					}
				}
			}
			mu.Lock()
			for k, n := range local {
				allowed[k] += n
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	for k, n := range allowed {
		if n != limit {
			t.Errorf("key %d allowed %d times, want exactly %d", k, n, limit)
		}
	}
}

func TestRateLimiterBoundedFailsClosedForNewKeys(t *testing.T) {
	l := NewRateLimiter(1, time.Hour)
	for i := 0; i < maxLimiterKeys; i++ {
		if !l.Allow("k" + strconv.Itoa(i)) {
			t.Fatalf("key %d denied below capacity", i)
		}
	}
	if l.Allow("one-too-many") {
		t.Fatal("new key allowed at capacity")
	}
	if n := len(l.entries); n != maxLimiterKeys {
		t.Fatalf("entries = %d, want %d", n, maxLimiterKeys)
	}
	// Tracked keys keep their counters (not wiped): a second hit is denied.
	if l.Allow("k0") {
		t.Fatal("counter of a tracked key was wiped")
	}
}

func TestRateLimiterSweepsOnlyExpiredWindows(t *testing.T) {
	l := NewRateLimiter(1, time.Minute)
	l.maxKeys = 3
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return t0 }
	if !l.Allow("A") || l.Allow("A") {
		t.Fatal("A not limited")
	}
	l.now = func() time.Time { return t0.Add(30 * time.Second) }
	if !l.Allow("B") || !l.Allow("C") {
		t.Fatal("B/C first request denied")
	}
	// Full. A expired at t0+61s, B and C still live.
	l.now = func() time.Time { return t0.Add(61 * time.Second) }
	if !l.Allow("D") {
		t.Fatal("D denied although expired A could be swept")
	}
	if _, kept := l.entries["A"]; kept {
		t.Error("expired A not swept")
	}
	if len(l.entries) != 3 {
		t.Errorf("entries = %d, want 3", len(l.entries))
	}
	if l.Allow("B") || l.Allow("C") {
		t.Error("live counters of B/C were wiped by the sweep")
	}
	// Still full of live windows: a new key is refused, not admitted by wiping.
	if l.Allow("E") {
		t.Error("E admitted while table is full of live windows")
	}
	// Once the windows expire, everything is admissible again.
	l.now = func() time.Time { return t0.Add(3 * time.Minute) }
	if !l.Allow("E") || !l.Allow("B") {
		t.Error("expired windows not reclaimed")
	}
}

func TestValidSecret(t *testing.T) {
	good := newUUID()
	if !validSecret(good) {
		t.Fatalf("generated UUID %q rejected", good)
	}
	for _, bad := range []string{"", "x", strings.ToUpper(good), good + "0", good[:35], strings.Replace(good, "-", "_", 1), strings.Repeat("a", 65), strings.Repeat("é", 18)} {
		if validSecret(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestValueHTMLEscapesAttackerMarkup(t *testing.T) {
	in := "<wbr><br></td></table><script>alert(1)</script>&amp;\"'"
	got := string(valueHTML(in))
	want := "&lt;wbr&gt;&lt;br&gt;&lt;/td&gt;&lt;/table&gt;&lt;script&gt;alert(1)&lt;/script&gt;&amp;amp;&#34;&#39;"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	for _, raw := range []string{"<wbr>", "<br>", "</td>", "<script>"} {
		if strings.Contains(got, raw) {
			t.Errorf("raw %q survived", raw)
		}
	}
}

func TestValueHTMLMarkersForDangerousRunes(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"RLO", "a\u202etxt.exe", "a⟦U+202E⟧txt.exe"},
		{"LRI", "\u2066", "⟦U+2066⟧"},
		{"RLI", "\u2067", "⟦U+2067⟧"},
		{"FSI", "\u2068", "⟦U+2068⟧"},
		{"PDI", "\u2069", "⟦U+2069⟧"},
		{"ZWSP", "a\u200bb", "a⟦U+200B⟧b"},
		{"ZWJ", "a\u200db", "a⟦U+200D⟧b"},
		{"BOM", "\ufeffx", "⟦U+FEFF⟧x"},
		{"LS", "a\u2028b", "a⟦U+2028⟧b"},
		{"PS", "a\u2029b", "a⟦U+2029⟧b"},
		{"ESC", "\x1b[2J", "⟦U+001B⟧[2J"},
		{"NUL", "a\x00b", "a⟦U+0000⟧b"},
		{"DEL", "a\x7fb", "a⟦U+007F⟧b"},
		{"CR", "a\rb", "a⟦U+000D⟧b"},
		{"tab", "a\tb", "a⟦TAB⟧b"},
		{"NBSP", "a\u00a0b", "a⟦U+00A0⟧b"},
		{"ideographic space", "a\u3000b", "a⟦U+3000⟧b"},
		{"invalid byte", "a\xffb", "a⟦0xFF⟧b"},
		{"encoded surrogate", "\xed\xa0\x80", "⟦0xED⟧⟦0xA0⟧⟦0x80⟧"},
		{"truncated sequence", "\xe2\x82", "⟦0xE2⟧⟦0x82⟧"},
		{"private use", "\ue000", "⟦U+E000⟧"},
		{"unassigned", "\U000e0080", "⟦U+E0080⟧"},
		{"forged marker brackets", "⟦U+202E⟧", "⟦U+27E6⟧U+202E⟦U+27E7⟧"},
		{"combining kept", "e\u0301 a\u0308", "e\u0301 a\u0308"},
		{"CJK kept", "日本語", "日本語"},
		{"emoji kept", "🚀✅", "🚀✅"},
		{"newline is br", "a\nb", "a<br>b"},
		{"spaces", "a   b", "a&nbsp;&nbsp;&nbsp;b"},
		{"single space kept", "a b", "a b"},
		{"edge spaces", " a ", "&nbsp;a&nbsp;"},
		{"space before newline", "a \nb", "a&nbsp;<br>b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(valueHTML(tc.in)); got != tc.want {
				t.Fatalf("valueHTML(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
	// The same function renders keys, tool, ids on one line: newline is a marker there.
	if got := string(inlineHTML("a\nb\u202e")); got != "a⟦U+000A⟧b⟦U+202E⟧" {
		t.Fatalf("inlineHTML = %q", got)
	}
}

func TestPageNeverContainsRawDangerousRunes(t *testing.T) {
	e := newPageEnv(t, 1000)
	evil := "a\u202etxt.exe\u200b\u200d\ufeff\u2028\u2029\u2066\u2067\u2068\u2069\x1b[2J\x00\x7f\xffend"
	d := Desc{Tool: "tool" + evil, Facts: map[string]string{"key" + evil: "val" + evil}}
	e.m.Create("sess"+evil, 1, d)
	secret := secretOf(t, e.fn.last(t), pageBase)
	rec := serve(e.h, getReq("/a/"+secret))
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	for _, r := range "\u202e\u200b\u200d\ufeff\u2028\u2029\u2066\u2067\u2068\u2069\x1b\x00\x7f\xff" {
		if strings.ContainsRune(body, r) {
			t.Errorf("raw %U in body", r)
		}
	}
	for _, b := range []byte{0x1b, 0x00, 0x7f, 0xff} {
		if strings.IndexByte(body, b) >= 0 {
			t.Errorf("raw byte 0x%02X in body", b)
		}
	}
	marked := "a⟦U+202E⟧txt.exe⟦U+200B⟧⟦U+200D⟧⟦U+FEFF⟧⟦U+2028⟧⟦U+2029⟧⟦U+2066⟧⟦U+2067⟧⟦U+2068⟧⟦U+2069⟧⟦U+001B⟧[2J⟦U+0000⟧⟦U+007F⟧⟦0xFF⟧end"
	flat := strings.ReplaceAll(body, "<wbr>", "")
	for _, want := range []string{"<h1>tool" + marked + "</h1>", "Session sess" + marked + "</p>", "<th>key" + marked + " (", "<td>val" + marked + "</td>"} {
		if !strings.Contains(flat, want) {
			t.Errorf("body lacks %q", want)
		}
	}
}

func TestLongValueIsChunkedCompleteAndAfterFormOrder(t *testing.T) {
	e := newPageEnv(t, 1000)
	const n = 100 << 10
	long := strings.Repeat("abcdefghij", n/10) // one 100 KiB token
	_, _, path := e.create(t, Desc{Tool: "t", Facts: map[string]string{"big": long, "z-last": "tail"}})
	body := serve(e.h, getReq(path)).Body.String()
	if strings.Contains(body, "<pre") {
		t.Error("<pre> in page")
	}
	if !strings.Contains(body, "big (102400 chars)") || !strings.Contains(body, "z-last (4 chars)") {
		t.Error("length display missing")
	}
	start := strings.Index(body, "<td>abcdefghij")
	end := strings.Index(body[start:], "</td>")
	if start < 0 || end < 0 {
		t.Fatal("value cell not found")
	}
	cell := body[start+len("<td>") : start+end]
	chunks := strings.Split(cell, "<wbr>")
	total := 0
	for i, c := range chunks {
		l := len([]rune(c))
		if l > chunkRunes {
			t.Fatalf("chunk %d has %d runes", i, l)
		}
		total += l
	}
	if total != n || strings.Join(chunks, "") != long {
		t.Fatalf("rendered %d runes, want %d complete", total, n)
	}
	if want := (n + chunkRunes - 1) / chunkRunes; len(chunks) != want {
		t.Fatalf("chunks = %d, want %d", len(chunks), want)
	}
	form := strings.Index(body, "<form")
	if form < strings.LastIndex(body, "</td>") || form < strings.Index(body, "tail") {
		t.Error("form is not rendered after all facts")
	}
}

func TestChunkingNeverSplitsMarkerOrEscape(t *testing.T) {
	in := strings.Repeat("a", 79) + "\u202e" + strings.Repeat("<", 79) + "&"
	got := string(valueHTML(in))
	for _, c := range strings.Split(got, "<wbr>") {
		if strings.Count(c, "⟦") != strings.Count(c, "⟧") {
			t.Errorf("marker split across chunks: %q", c)
		}
		if strings.Contains(c, "&") && !regexp.MustCompile(`^(?:[^&]|&(?:lt|gt|amp|#34|#39|nbsp);)*$`).MatchString(c) {
			t.Errorf("entity split: %q", c)
		}
	}
	if !strings.Contains(got, "<wbr>") {
		t.Fatal("no chunking happened")
	}
}

func TestRateLimiterSweepIsThrottledButReclaims(t *testing.T) {
	l := NewRateLimiter(1, 80*time.Second) // window/8 = 10s
	l.maxKeys = 2
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(d time.Duration) { l.now = func() time.Time { return t0.Add(d) } }
	at(0)
	if !l.Allow("A") || !l.Allow("B") {
		t.Fatal("setup")
	}
	at(75 * time.Second)
	if l.Allow("C") { // full of live windows; sweeps (first), frees nothing
		t.Fatal("C admitted while full")
	}
	at(81 * time.Second) // A, B expired, but last sweep was only 6s ago
	if l.Allow("C") {
		t.Fatal("sweep was not throttled")
	}
	if len(l.entries) != 2 {
		t.Fatalf("entries = %d, want 2 (no sweep yet)", len(l.entries))
	}
	at(86 * time.Second) // 11s since last sweep: reclaimed
	if !l.Allow("C") {
		t.Fatal("expired windows not reclaimed after throttle interval")
	}
	if _, kept := l.entries["A"]; kept || len(l.entries) != 1 {
		t.Fatalf("entries after sweep = %v", l.entries)
	}
}

func TestRateLimitKeyHeaderListIsUsedAsGiven(t *testing.T) {
	h := newPageEnv(t, 1).m.PageHandler(NewRateLimiter(1, time.Hour), "X-Forwarded-For")
	do := func(remote, xff string) int {
		return serve(h, req{method: "GET", path: "/a/garbage", remote: remote, header: map[string]string{"X-Forwarded-For": xff}}).Code
	}
	if c := do("10.0.0.1:1", "1.2.3.4, 5.6.7.8"); c != 404 {
		t.Fatalf("first = %d", c)
	}
	if c := do("10.0.0.2:1", "1.2.3.4, 5.6.7.8"); c != 429 {
		t.Fatalf("same list, other remote = %d, want 429 (keyed as given)", c)
	}
	if c := do("10.0.0.1:1", "1.2.3.4"); c != 404 {
		t.Fatalf("list element alone shares bucket with list: %d (value must not be split)", c)
	}
	if c := do("10.0.0.1:1", "1.2.3.4, 9.9.9.9"); c != 404 {
		t.Fatalf("different list = %d", c)
	}
}

func cellBetween(t *testing.T, body, open, close string) string {
	t.Helper()
	i := strings.Index(body, open)
	if i < 0 {
		t.Fatalf("%q not found", open)
	}
	i += len(open)
	j := strings.Index(body[i:], close)
	if j < 0 {
		t.Fatalf("%q not found after %q", close, open)
	}
	return body[i : i+j]
}

func assertChunked(t *testing.T, what, cell, want string) {
	t.Helper()
	chunks := strings.Split(cell, "<wbr>")
	for i, c := range chunks {
		if n := len([]rune(c)); n > chunkRunes {
			t.Fatalf("%s: chunk %d has %d runes", what, i, n)
		}
	}
	if strings.Join(chunks, "") != want {
		t.Fatalf("%s: rendered text is not the complete input (%d chunks)", what, len(chunks))
	}
}

func TestInlineHTMLEscapesAndNeverBreaksLines(t *testing.T) {
	got := string(inlineHTML("<script></th><wbr><br>&nbsp;\"'"))
	want := "&lt;script&gt;&lt;/th&gt;&lt;wbr&gt;&lt;br&gt;&amp;nbsp;&#34;&#39;"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if got := string(inlineHTML("a\nb")); got != "a⟦U+000A⟧b" || strings.Contains(got, "<br>") {
		t.Fatalf("newline in key: %q", got)
	}
	if a, b := inlineHTML("a b"), inlineHTML("a  b"); a == b || string(b) != "a&nbsp;&nbsp;b" || string(a) != "a b" {
		t.Fatalf("spaces not distinguishable: %q vs %q", a, b)
	}
}

func TestLongKeyToolAndSessionAreChunked(t *testing.T) {
	const n = 100 << 10
	key := strings.Repeat("x", n)
	tool := strings.Repeat("t", 5000)
	sess := strings.Repeat("s", 5000)
	body, err := renderView(View{ID: "id1", SessionID: sess, Desc: Desc{Tool: tool, Facts: map[string]string{key: "valuetail"}}, ExpiresAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	assertChunked(t, "key", cellBetween(t, s, "<th>", " (9 chars)</th>"), key)
	assertChunked(t, "tool", cellBetween(t, s, "<h1>", "</h1>"), tool)
	assertChunked(t, "session", cellBetween(t, s, "<p>Session ", "</p>"), sess)
	if !strings.Contains(s, "<td>valuetail</td>") {
		t.Error("value cell missing")
	}
	if !strings.Contains(s, "<wbr>") || strings.Count(s, "<wbr>") < n/chunkRunes {
		t.Error("key not chunked")
	}
}

func TestInvisibleRunesAreMarked(t *testing.T) {
	var all []rune
	all = append(all, 0x3164, 0xFFA0, 0x115F, 0x1160, 0x2800, 0x034F, 0x17B4, 0x17B5, 0xFE0F)
	for r := rune(0x180B); r <= 0x180F; r++ {
		all = append(all, r)
	}
	for r := rune(0xFE00); r <= 0xFE0F; r++ {
		all = append(all, r)
	}
	for r := rune(0xE0100); r <= 0xE01EF; r++ {
		all = append(all, r)
	}
	for _, rng := range unicode.Other_Default_Ignorable_Code_Point.R16 {
		for r := rune(rng.Lo); r <= rune(rng.Hi); r += rune(rng.Stride) {
			all = append(all, r)
		}
	}
	for _, rng := range unicode.Other_Default_Ignorable_Code_Point.R32 {
		for r := rune(rng.Lo); r <= rune(rng.Hi); r += rune(rng.Stride) {
			all = append(all, r)
		}
	}
	for _, r := range all {
		want := fmt.Sprintf("⟦U+%04X⟧", r)
		for name, got := range map[string]string{
			"value": string(valueHTML("a" + string(r) + "b")),
			"key":   string(inlineHTML("a" + string(r) + "b")),
		} {
			if got != "a"+want+"b" {
				t.Errorf("%s: U+%04X rendered %q, want %q", name, r, got, "a"+want+"b")
			}
		}
	}
	for _, kept := range []string{"日本語", "e" + string(rune(0x301)), "🚀", "-_.:/"} {
		if got := string(valueHTML(kept)); got != kept {
			t.Errorf("%q altered to %q", kept, got)
		}
	}
}

func TestFactsAreRenderedInSortedKeyOrder(t *testing.T) {
	body, err := renderView(View{ID: "i", SessionID: "s", Desc: Desc{Tool: "t", Facts: map[string]string{"b": "2", "c": "3", "a": "1", "A": "0"}}, ExpiresAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	last := -1
	for _, k := range []string{"<th>A (", "<th>a (", "<th>b (", "<th>c ("} {
		i := strings.Index(s, k)
		if i < 0 || i <= last {
			t.Fatalf("row %q at %d not after previous %d", k, i, last)
		}
		last = i
	}
}

func TestLengthDisplayCountsRunesNotBytes(t *testing.T) {
	v := strings.Repeat("日", 3) // 3 runes, 9 bytes
	body, err := renderView(View{ID: "i", SessionID: "s", Desc: Desc{Tool: "t", Facts: map[string]string{"k": v}}, ExpiresAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "<th>k (3 chars)</th>") {
		t.Fatalf("length display wrong: %s", body)
	}
}

func TestIdentifiersAreSanitized(t *testing.T) {
	rlo := string(rune(0x202e))
	body, err := renderView(View{ID: "ab" + rlo + "cd", SessionID: "se" + rlo + "ss", Desc: Desc{Tool: "to" + rlo + "ol"}, ExpiresAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	for _, want := range []string{"<p>Approval ab⟦U+202E⟧cd</p>", "<p>Session se⟦U+202E⟧ss</p>", "<h1>to⟦U+202E⟧ol</h1>"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(s, rlo) {
		t.Error("raw RLO in page")
	}
}

func TestInvisibleExported(t *testing.T) {
	for _, r := range []rune{0x3164, 0x2800, 0xFE0F, 0x180B} {
		if !Invisible(r) {
			t.Fatalf("Invisible(%U) = false", r)
		}
	}
	for _, r := range []rune{'a', ' ', 'ä', 0x4E2D} {
		if Invisible(r) {
			t.Fatalf("Invisible(%U) = true", r)
		}
	}
}
