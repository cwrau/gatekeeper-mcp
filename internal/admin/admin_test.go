package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

func openStore(t *testing.T) (*session.Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sessions.db")
	store, err := session.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, path
}

func newAPI(t *testing.T) (*Client, *session.Store, *approval.Manager) {
	t.Helper()
	store, _ := openStore(t)
	mgr := approval.NewManager(time.Second, "https://g", nil)
	srv := httptest.NewServer((&API{Sessions: store, Approvals: mgr}).Handler())
	t.Cleanup(srv.Close)
	return &Client{Base: srv.URL, HTTP: srv.Client()}, store, mgr
}

func newHandlerAt(t *testing.T) (http.Handler, *session.Store, *approval.Manager, string) {
	t.Helper()
	store, path := openStore(t)
	mgr := approval.NewManager(time.Second, "https://g", nil)
	return (&API{Sessions: store, Approvals: mgr, ForbiddenRoots: []string{filepath.Dir(path)}}).Handler(), store, mgr, path
}

func newHandler(t *testing.T) (http.Handler, *session.Store, *approval.Manager) {
	t.Helper()
	h, store, mgr, _ := newHandlerAt(t)
	return h, store, mgr
}

func do(h http.Handler, method, path, ctype, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func errText(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var e map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("error body is not JSON: %q: %v", rec.Body.String(), err)
	}
	if len(e) != 1 || e["error"] == "" {
		t.Fatalf("error body = %v, want exactly one non-empty error key", e)
	}
	return e["error"]
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func validReq(t *testing.T) RegisterRequest {
	t.Helper()
	return RegisterRequest{Label: "a", Profile: "p", PathMap: []session.PathPair{{Container: "/w", Host: t.TempDir()}}, ExpiresIn: "1h"}
}

func TestRegisterListRevoke(t *testing.T) {
	c, store, _ := newAPI(t)
	req := validReq(t)
	resp, err := c.Register(req)
	if err != nil || resp.ID == "" || len(resp.Token) != 64 {
		t.Fatalf("%+v %v", resp, err)
	}
	sess, ok := store.Lookup(resp.Token)
	if !ok || sess.ID != resp.ID {
		t.Fatal("registered token not usable")
	}
	list, err := c.Sessions()
	if err != nil || len(list) != 1 || list[0].ID != resp.ID || list[0].Label != "a" || list[0].Profile != "p" ||
		list[0].ExpiresAt == nil || len(list[0].PathMap) != 1 || list[0].PathMap[0] != req.PathMap[0] {
		t.Fatalf("%+v %v", list, err)
	}
	if err := c.Revoke(resp.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Lookup(resp.Token); ok {
		t.Fatal("revoked token still usable")
	}
	var apiErr *Error
	if err := c.Revoke(resp.ID); !errors.As(err, &apiErr) || apiErr.Status != 404 {
		t.Fatalf("double revoke err = %v, want 404 *Error", err)
	}
}

func TestRegisterNoExpiryWhenEmpty(t *testing.T) {
	c, _, _ := newAPI(t)
	req := validReq(t)
	req.ExpiresIn = ""
	if _, err := c.Register(req); err != nil {
		t.Fatal(err)
	}
	list, err := c.Sessions()
	if err != nil || len(list) != 1 || list[0].ExpiresAt != nil {
		t.Fatalf("%+v %v", list, err)
	}
}

func TestRegisterValidationMatrix(t *testing.T) {
	file := filepath.Join(t.TempDir(), "afile")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	many := func(n int) func(*RegisterRequest) {
		return func(r *RegisterRequest) {
			host := r.PathMap[0].Host
			r.PathMap = nil
			for i := 0; i < n; i++ {
				r.PathMap = append(r.PathMap, session.PathPair{Container: "/w" + string(rune('a'+i)), Host: host})
			}
		}
	}
	bad := []struct {
		name string
		mod  func(*RegisterRequest)
		want string
	}{
		{"empty label", func(r *RegisterRequest) { r.Label = "" }, "label is required"},
		{"label too long", func(r *RegisterRequest) { r.Label = strings.Repeat("é", 129) }, "label is too long"},
		{"label zero-width space", func(r *RegisterRequest) { r.Label = "a\u200bb" }, "label contains invalid"},
		{"label bidi override", func(r *RegisterRequest) { r.Label = "a\u202eb" }, "label contains invalid"},
		{"label line separator", func(r *RegisterRequest) { r.Label = "a\u2028b" }, "label contains invalid"},
		{"label paragraph separator", func(r *RegisterRequest) { r.Label = "a\u2029b" }, "label contains invalid"},
		{"label C1 control", func(r *RegisterRequest) { r.Label = "a\u0085b" }, "label contains invalid"},
		{"label no-break space", func(r *RegisterRequest) { r.Label = "a\u00a0b" }, "label contains invalid"},
		{"label newline", func(r *RegisterRequest) { r.Label = "a\nb" }, "label contains invalid"},
		{"label escape", func(r *RegisterRequest) { r.Label = "a\x1b[31m" }, "label contains invalid"},
		{"profile too long", func(r *RegisterRequest) { r.Profile = strings.Repeat("p", 65) }, "profile is too long"},
		{"profile space", func(r *RegisterRequest) { r.Profile = "a b" }, "profile may only"},
		{"profile slash", func(r *RegisterRequest) { r.Profile = "a/b" }, "profile may only"},
		{"profile control", func(r *RegisterRequest) { r.Profile = "a\tb" }, "profile may only"},
		{"empty path map", func(r *RegisterRequest) { r.PathMap = nil }, "path_map must not be empty"},
		{"17 entries", many(17), "too many entries"},
		{"relative container", func(r *RegisterRequest) { r.PathMap[0].Container = "w" }, "path_map[0].container must be an absolute"},
		{"relative host", func(r *RegisterRequest) { r.PathMap[0].Host = "h" }, "path_map[0].host must be an absolute"},
		{"empty host", func(r *RegisterRequest) { r.PathMap[0].Host = "" }, "path_map[0].host must be an absolute"},
		{"unclean dotdot", func(r *RegisterRequest) { r.PathMap[0].Container = "/w/../x" }, "path_map[0].container must be a clean"},
		{"unclean trailing slash", func(r *RegisterRequest) { r.PathMap[0].Container = "/w/" }, "path_map[0].container must be a clean"},
		{"unclean host", func(r *RegisterRequest) { r.PathMap[0].Host = r.PathMap[0].Host + "/." }, "path_map[0].host must be a clean"},
		{"NUL in container", func(r *RegisterRequest) { r.PathMap[0].Container = "/w\x00x" }, "path_map[0].container contains invalid"},
		{"newline in host", func(r *RegisterRequest) { r.PathMap[0].Host = "/h\nx" }, "path_map[0].host contains invalid"},
		{"path too long", func(r *RegisterRequest) { r.PathMap[0].Container = "/" + strings.Repeat("a", 4096) }, "path_map[0].container is too long"},
		{"duplicate container", func(r *RegisterRequest) {
			r.PathMap = append(r.PathMap, session.PathPair{Container: "/w", Host: r.PathMap[0].Host})
		}, "path_map[1].container is a duplicate"},
		{"missing host dir", func(r *RegisterRequest) { r.PathMap[0].Host = filepath.Join(r.PathMap[0].Host, "nope") }, "path_map[0].host is not an existing directory"},
		{"host is a file", func(r *RegisterRequest) { r.PathMap[0].Host = file }, "path_map[0].host is not an existing directory"},
		{"expires garbage", func(r *RegisterRequest) { r.ExpiresIn = "soon" }, "expires_in is not a valid duration"},
		{"expires negative", func(r *RegisterRequest) { r.ExpiresIn = "-1h" }, "expires_in must be greater than zero"},
		{"expires zero", func(r *RegisterRequest) { r.ExpiresIn = "0s" }, "expires_in must be greater than zero"},
		{"expires bare zero", func(r *RegisterRequest) { r.ExpiresIn = "0" }, "expires_in must be greater than zero"},
		{"expires over 30d", func(r *RegisterRequest) { r.ExpiresIn = "720h1s" }, "expires_in must not exceed"},
		{"expires overflow", func(r *RegisterRequest) { r.ExpiresIn = "9999999h" }, "expires_in"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			h, store, _ := newHandler(t)
			req := validReq(t)
			tc.mod(&req)
			rec := do(h, "POST", "/sessions", "application/json", mustJSON(t, req))
			if rec.Code != 400 {
				t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
			}
			if msg := errText(t, rec); !strings.Contains(msg, tc.want) {
				t.Fatalf("message = %q, want it to contain %q", msg, tc.want)
			}
			if n := len(store.List()); n != 0 {
				t.Fatalf("%d sessions registered despite rejection", n)
			}
		})
	}

	good := []struct {
		name string
		mod  func(*RegisterRequest)
	}{
		{"label unicode and spaces", func(r *RegisterRequest) { r.Label = "日本語 é agent 1" }},
		{"label 128 chars", func(r *RegisterRequest) { r.Label = strings.Repeat("é", 128) }},
		{"profile 64 chars", func(r *RegisterRequest) { r.Profile = strings.Repeat("p", 64) }},
		{"profile charset", func(r *RegisterRequest) { r.Profile = "Aa0._-" }},
		{"empty profile", func(r *RegisterRequest) { r.Profile = "" }},
		{"16 entries", many(16)},
		{"expires exactly 30d", func(r *RegisterRequest) { r.ExpiresIn = "720h" }},
		{"expires one nanosecond", func(r *RegisterRequest) { r.ExpiresIn = "1ns" }},
	}
	for _, tc := range good {
		t.Run(tc.name, func(t *testing.T) {
			h, store, _ := newHandler(t)
			req := validReq(t)
			tc.mod(&req)
			rec := do(h, "POST", "/sessions", "application/json", mustJSON(t, req))
			if rec.Code != 200 {
				t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
			}
			if n := len(store.List()); n != 1 {
				t.Fatalf("%d sessions registered, want 1", n)
			}
		})
	}
}

func TestRegisterBodyHardening(t *testing.T) {
	valid := mustJSON(t, validReq(t))
	big := `{"label":"` + strings.Repeat("a", 64*1024+10) + `"}`
	cases := []struct {
		name, ctype, body string
		code              int
	}{
		{"missing content type", "", valid, 415},
		{"text/plain", "text/plain", valid, 415},
		{"form", "application/x-www-form-urlencoded", valid, 415},
		{"json suffix type", "application/jsonx", valid, 415},
		{"unknown field", "application/json", strings.Replace(valid, `"label"`, `"admin":true,"label"`, 1), 400},
		{"trailing garbage", "application/json", valid + " garbage", 400},
		{"trailing second value", "application/json", valid + valid, 400},
		{"not json", "application/json", "nope", 400},
		{"empty body", "application/json", "", 400},
		{"oversized body", "application/json", big, 413},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, store, _ := newHandler(t)
			rec := do(h, "POST", "/sessions", tc.ctype, tc.body)
			if rec.Code != tc.code {
				t.Fatalf("status = %d, want %d, body %s", rec.Code, tc.code, rec.Body)
			}
			errText(t, rec)
			if n := len(store.List()); n != 0 {
				t.Fatalf("%d sessions registered despite rejection", n)
			}
		})
	}

	for _, ctype := range []string{"application/json", "application/json; charset=utf-8", "Application/JSON"} {
		h, store, _ := newHandler(t)
		rec := do(h, "POST", "/sessions", ctype, valid+"\n")
		if rec.Code != 200 || len(store.List()) != 1 {
			t.Fatalf("content type %q: status %d body %s", ctype, rec.Code, rec.Body)
		}
	}
}

func TestResponsesNeverCachedAndErrorsGeneric(t *testing.T) {
	h, _, _ := newHandler(t)
	for _, tc := range []struct {
		method, path string
		code         int
	}{
		{"GET", "/sessions", 200},
		{"GET", "/pending", 200},
		{"GET", "/secret-probe-path", 404},
		{"GET", "/sessions/secret-probe-id", 405},
		{"PUT", "/sessions", 405},
		{"GET", "/pending/secret-probe-id/approve", 405},
		{"DELETE", "/pending", 405},
		{"POST", "/sessions/secret-probe-id", 405},
		{"DELETE", "/sessions/secret-probe-id", 404},
		{"POST", "/pending/secret-probe-id/approve", 404},
		{"POST", "/pending/secret-probe-id/deny", 404},
	} {
		rec := do(h, tc.method, tc.path, "", "")
		if rec.Code != tc.code {
			t.Errorf("%s %s: status = %d, want %d", tc.method, tc.path, rec.Code, tc.code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s %s: Cache-Control = %q", tc.method, tc.path, got)
		}
		if rec.Code >= 400 {
			errText(t, rec)
			if strings.Contains(rec.Body.String(), "secret-probe") {
				t.Errorf("%s %s: error body echoes input: %s", tc.method, tc.path, rec.Body)
			}
		}
		if rec.Code == 405 && rec.Header().Get("Allow") == "" {
			t.Errorf("%s %s: 405 without Allow header", tc.method, tc.path)
		}
	}
}

func TestHardenRecoversPanics(t *testing.T) {
	h := harden(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("sensitive internal detail") }))
	rec := do(h, "GET", "/x", "", "")
	if rec.Code != 500 || errText(t, rec) != "internal error" || strings.Contains(rec.Body.String(), "sensitive") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}

	abort := harden(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	defer func() {
		if rec := recover(); rec != http.ErrAbortHandler {
			t.Fatalf("recovered %v, want http.ErrAbortHandler re-panicked", rec)
		}
	}()
	do(abort, "GET", "/x", "", "")
	t.Fatal("ErrAbortHandler was swallowed")
}

func TestListOutputHasNoTokenOrHash(t *testing.T) {
	h, store, _ := newHandler(t)
	rec := do(h, "POST", "/sessions", "application/json", mustJSON(t, validReq(t)))
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	var resp RegisterResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	sess, ok := store.Lookup(resp.Token)
	if !ok {
		t.Fatal("token not usable")
	}
	if sess.TokenHash == "" || sess.TokenHash != session.HashToken(resp.Token) {
		t.Fatalf("test premise broken: hash %q", sess.TokenHash)
	}
	list := do(h, "GET", "/sessions", "", "")
	body := list.Body.String()
	for _, needle := range []string{resp.Token, sess.TokenHash, "token", "hash"} {
		if strings.Contains(body, needle) {
			t.Errorf("list output contains %q: %s", needle, body)
		}
	}
	if !strings.Contains(body, resp.ID) {
		t.Fatalf("list output lacks the session: %s", body)
	}
}

func TestEmptyListsAreArrays(t *testing.T) {
	h, _, _ := newHandler(t)
	for _, p := range []string{"/sessions", "/pending"} {
		if got := strings.TrimSpace(do(h, "GET", p, "", "").Body.String()); got != "[]" {
			t.Errorf("GET %s = %q, want []", p, got)
		}
	}
}

func TestRevokePersistFailureIs500AndSessionStaysValid(t *testing.T) {
	h, store, _, storePath := newHandlerAt(t)
	var resp RegisterResponse
	rec := do(h, "POST", "/sessions", "application/json", mustJSON(t, validReq(t)))
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s %v", rec.Code, rec.Body, err)
	}
	if err := store.Close(); err != nil { // every later write now fails
		t.Fatal(err)
	}

	del := do(h, "DELETE", "/sessions/"+resp.ID, "", "")
	if del.Code != 500 || errText(t, del) != "internal error" {
		t.Fatalf("status %d body %s", del.Code, del.Body)
	}
	reopened, err := session.Open(storePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	if _, ok := reopened.Lookup(resp.Token); !ok {
		t.Fatal("session lost after a failed revoke")
	}

	reg := do(h, "POST", "/sessions", "application/json", mustJSON(t, validReq(t)))
	if reg.Code != 500 || errText(t, reg) != "internal error" {
		t.Fatalf("register on failing store: status %d body %s", reg.Code, reg.Body)
	}
	if n := len(reopened.List()); n != 1 {
		t.Fatalf("%d sessions after failed register, want 1", n)
	}
}

func TestPendingApproveDeny(t *testing.T) {
	c, _, mgr := newAPI(t)
	long := strings.Repeat("x", 5000)
	h := mgr.Create("s1", 2, approval.Desc{Tool: "git_push", Facts: map[string]string{"branch": "main", "long": long}})
	pend, err := c.Pending()
	if err != nil || len(pend) != 1 || pend[0].ID != h.ID || pend[0].SessionID != "s1" || pend[0].Tool != "git_push" ||
		pend[0].Facts["branch"] != "main" || pend[0].Facts["long"] != long || pend[0].ExpiresAt.IsZero() {
		t.Fatalf("%+v %v", pend, err)
	}
	res := make(chan approval.Result, 1)
	go func() { res <- h.Wait(context.Background()) }()
	if err := c.Decide(h.ID, true); err != nil {
		t.Fatal(err)
	}
	if r := <-res; r.Outcome != approval.Approved || r.Channel != "admin-cli" {
		t.Fatalf("%+v", r)
	}
	var apiErr *Error
	if err := c.Decide(h.ID, true); !errors.As(err, &apiErr) || apiErr.Status != 404 {
		t.Fatalf("second decision err = %v, want 404 *Error", err)
	}
	if pend, err := c.Pending(); err != nil || len(pend) != 0 {
		t.Fatalf("decided approval still pending: %+v %v", pend, err)
	}

	d := mgr.Create("s2", 2, approval.Desc{Tool: "git_push"})
	go func() { res <- d.Wait(context.Background()) }()
	if err := c.Decide(d.ID, false); err != nil {
		t.Fatal(err)
	}
	if r := <-res; r.Outcome != approval.Denied || r.Channel != "admin-cli" {
		t.Fatalf("%+v", r)
	}
}

func TestDecideUnknownAndExpired(t *testing.T) {
	store, _ := openStore(t)
	mgr := approval.NewManager(200*time.Millisecond, "https://g", nil)
	h := (&API{Sessions: store, Approvals: mgr}).Handler()

	unknown := do(h, "POST", "/pending/deadbeef/approve", "", "")
	if unknown.Code != 404 || errText(t, unknown) != "no such pending approval" {
		t.Fatalf("%d %s", unknown.Code, unknown.Body)
	}

	hd := mgr.Create("s1", 2, approval.Desc{Tool: "git_push"})
	// Wait blocks until the approval expires, so no sleeping or clock guessing is needed.
	if r := hd.Wait(context.Background()); r.Outcome != approval.TimedOut {
		t.Fatalf("expired approval outcome = %v, want TimedOut", r.Outcome)
	}
	if v := do(h, "GET", "/pending", "", "").Body.String(); strings.Contains(v, hd.ID) {
		t.Fatalf("expired approval listed: %s", v)
	}
	expired := do(h, "POST", "/pending/"+hd.ID+"/approve", "", "")
	if expired.Code != 404 || errText(t, expired) != "no such pending approval" {
		t.Fatalf("%d %s", expired.Code, expired.Body)
	}
}

func TestValidateRegisterRejectsInvalidUTF8(t *testing.T) {
	// JSON decoding already replaces invalid bytes, so this guards direct callers of the validator.
	req := validReq(t)
	req.Label = "a\xffb"
	if _, _, msg := (&API{}).validateRegister(req); !strings.Contains(msg, "label contains invalid") {
		t.Fatalf("msg = %q", msg)
	}
	req = validReq(t)
	req.PathMap[0].Container = "/w\xff"
	if _, _, msg := (&API{}).validateRegister(req); !strings.Contains(msg, "container contains invalid") {
		t.Fatalf("msg = %q", msg)
	}
}

func TestUncleanPathsGetGenericJSON404BeforeTheMux(t *testing.T) {
	h, store, mgr := newHandler(t)
	reg := do(h, "POST", "/sessions", "application/json", mustJSON(t, validReq(t)))
	var resp RegisterResponse
	if err := json.Unmarshal(reg.Body.Bytes(), &resp); err != nil || reg.Code != 200 {
		t.Fatalf("%d %s %v", reg.Code, reg.Body, err)
	}
	pend := mgr.Create("s1", 2, approval.Desc{Tool: "git_push"})

	paths := []string{
		"/a/../sessions",
		"//sessions",
		"/./sessions",
		"/sessions/",
		"/sessions/secret-probe/../y",
		"/sessions/" + resp.ID + "/../" + resp.ID,
		"/sessions/" + resp.ID + "%2F",
		"/sessions/secret-probe%2Fy",
		"/sessions/secret-probe%2fy",
		"/sessions/secret-probe%5Cy",
		"/sessions/secret-probe%5cy",
		`/sessions/secret-probe\y`,
		"/sessions/%2e%2e/secret-probe",
		"/pending/",
		"/pending/secret-probe/../y/approve",
		"/pending//secret-probe/approve",
		"/pending/./secret-probe/deny",
		"/pending/" + pend.ID + "%2F/approve",
		"/pending/" + pend.ID + "/../" + pend.ID + "/approve",
		"/pending/secret-probe%2F../deny",
	}
	for _, p := range paths {
		for _, method := range []string{"GET", "POST", "DELETE", "PUT"} {
			rec := do(h, method, p, "application/json", "")
			if rec.Code != 404 {
				t.Errorf("%s %s: status = %d, want 404 (body %q)", method, p, rec.Code, rec.Body)
				continue
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
				t.Errorf("%s %s: Content-Type = %q", method, p, ct)
			}
			if loc := rec.Header().Get("Location"); loc != "" {
				t.Errorf("%s %s: redirect to %q", method, p, loc)
			}
			if msg := errText(t, rec); msg != "not found" || strings.Contains(rec.Body.String(), "secret-probe") {
				t.Errorf("%s %s: body %s", method, p, rec.Body)
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s %s: missing no-store", method, p)
			}
		}
	}
	if _, ok := store.Lookup(resp.Token); !ok {
		t.Fatal("an unclean path revoked the session")
	}
	if v := mgr.PendingViews(); len(v) != 1 {
		t.Fatalf("an unclean path decided the approval: %d pending", len(v))
	}
}

func TestRegisterHostPathHardening(t *testing.T) {
	h, store, _, storePath := newHandlerAt(t)
	storeDir := filepath.Dir(storePath)
	sockDir := t.TempDir()
	api := &API{Sessions: store, Approvals: approval.NewManager(time.Second, "https://g", nil), ForbiddenRoots: []string{storeDir, sockDir}}
	h = api.Handler()

	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	resolvedReal, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	toStore := filepath.Join(base, "tostore")
	if err := os.Symlink(storeDir, toStore); err != nil {
		t.Fatal(err)
	}
	register := func(host string) *httptest.ResponseRecorder {
		req := validReq(t)
		req.PathMap[0].Host = host
		return do(h, "POST", "/sessions", "application/json", mustJSON(t, req))
	}

	if rec := register(link); rec.Code != 200 {
		t.Fatalf("symlinked host rejected: %d %s", rec.Code, rec.Body)
	}
	list := store.List()
	if len(list) != 1 || list[0].PathMap[0].Host != resolvedReal {
		t.Fatalf("recorded host = %+v, want the resolved %q", list, resolvedReal)
	}
	if rec := register(base); rec.Code != 200 {
		t.Fatalf("unrelated host rejected: %d %s", rec.Code, rec.Body)
	}

	for name, host := range map[string]string{
		"filesystem root":      "/",
		"store dir":            storeDir,
		"parent of store dir":  filepath.Dir(storeDir),
		"grandparent of store": filepath.Dir(filepath.Dir(storeDir)),
		"socket dir":           sockDir,
		"parent of socket dir": filepath.Dir(sockDir),
		"symlink to the store": toStore,
	} {
		rec := register(host)
		if rec.Code != 400 || !strings.Contains(errText(t, rec), "contain gatekeeper state") {
			t.Errorf("%s: status %d body %s", name, rec.Code, rec.Body)
		}
	}
	if n := len(store.List()); n != 2 {
		t.Fatalf("%d sessions after rejections, want 2", n)
	}
}

// ForbiddenRoots keep their old semantics: only a path equal to or containing
// a root is refused. A config, audit or db file directly in a home-like
// directory must not make every project below it unmappable.
func TestRegisterHostPathBelowAFileDirectoryIsAccepted(t *testing.T) {
	_, store, _, _ := newHandlerAt(t)
	home := t.TempDir()
	project := mkdirIn(t, mkdirIn(t, home, "projects"), "x")
	h := (&API{Sessions: store, Approvals: approval.NewManager(time.Second, "https://g", nil), ForbiddenRoots: []string{home}}).Handler()
	register := func(host string) int {
		req := validReq(t)
		req.PathMap[0].Host = host
		return do(h, "POST", "/sessions", "application/json", mustJSON(t, req)).Code
	}
	if code := register(project); code != 200 {
		t.Fatalf("project below the config directory = %d, want 200", code)
	}
	if code := register(home); code != 400 {
		t.Fatalf("the config directory itself = %d, want 400", code)
	}
	if code := register(filepath.Dir(home)); code != 400 {
		t.Fatalf("a parent of the config directory = %d, want 400", code)
	}
}

// A forbidden tree is refused when equal, containing or inside; a sibling is fine.
func TestRegisterHostPathForbiddenTree(t *testing.T) {
	_, store, _, _ := newHandlerAt(t)
	dbDir := t.TempDir()
	tree := mkdirIn(t, dbDir, "upstream")
	inside := mkdirIn(t, mkdirIn(t, tree, "some"), "subdir")
	sibling := mkdirIn(t, dbDir, "other")
	link := symlinkTo(t, filepath.Join(t.TempDir(), "link"), inside)
	h := (&API{Sessions: store, Approvals: approval.NewManager(time.Second, "https://g", nil), ForbiddenTrees: []string{tree}}).Handler()
	register := func(host string) int {
		req := validReq(t)
		req.PathMap[0].Host = host
		return do(h, "POST", "/sessions", "application/json", mustJSON(t, req)).Code
	}
	for name, host := range map[string]string{
		"the tree": tree, "inside it": inside, "containing it": dbDir, "symlink into it": link,
	} {
		if code := register(host); code != 400 {
			t.Errorf("%s: status %d, want 400", name, code)
		}
	}
	if code := register(sibling); code != 200 {
		t.Errorf("sibling: status %d, want 200", code)
	}
	// A tree that does not exist yet is still enforced.
	h = (&API{Sessions: store, Approvals: approval.NewManager(time.Second, "https://g", nil), ForbiddenTrees: []string{filepath.Join(sibling, "later")}}).Handler()
	if code := register(sibling); code != 400 {
		t.Errorf("parent of a not yet existing tree: status %d, want 400", code)
	}
}

func mkdirIn(t *testing.T, parent, name string) string {
	t.Helper()
	d := filepath.Join(parent, name)
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func symlinkTo(t *testing.T, link, target string) string {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	return link
}

func TestRevokeCancelsTheSessionsPendingApprovals(t *testing.T) {
	c, store, mgr := newAPI(t)
	host := t.TempDir()
	a, err := c.Register(RegisterRequest{Label: "a", PathMap: []session.PathPair{{Container: "/w", Host: host}}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.Register(RegisterRequest{Label: "b", PathMap: []session.PathPair{{Container: "/w", Host: host}}})
	if err != nil {
		t.Fatal(err)
	}
	ha := mgr.Reserve(a.ID, 2, approval.Desc{Tool: "git_push"})
	hb := mgr.Reserve(b.ID, 2, approval.Desc{Tool: "git_push"})
	if err := c.Revoke(a.ID); err != nil {
		t.Fatal(err)
	}
	if r := ha.Wait(context.Background()); r.Outcome != approval.Canceled || r.Channel != "session-revoked" {
		t.Fatalf("revoked session's approval = %+v, want canceled", r)
	}
	if _, ok := store.Lookup(a.Token); ok {
		t.Fatal("session still valid")
	}
	views := mgr.PendingViews()
	if len(views) != 1 || views[0].ID != hb.ID {
		t.Fatalf("pending = %+v, want only the other session's", views)
	}
}

func putJSON(t *testing.T, h http.Handler, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	return do(h, "PUT", path, "application/json", body)
}

func registerSession(t *testing.T, store *session.Store) session.Session {
	t.Helper()
	dir := t.TempDir()
	sess, _, err := store.Register("t", "", []session.PathPair{{Container: "/w", Host: dir}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

const upstreamSecret = "ADMIN-SECRET-VALUE"

func TestSetAndListUpstreams(t *testing.T) {
	h, store, _ := newHandler(t)
	sess := registerSession(t, store)
	body := `{"ha":{"command":"npx","args":["x"],"env":{"TOKEN":"` + upstreamSecret + `"}},"docs":{"type":"http","url":"https://e.example/mcp","headers":{"Authorization":"Bearer ` + upstreamSecret + `"}}}`
	rec := putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", body)
	if rec.Code != 200 {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), upstreamSecret) {
		t.Fatalf("PUT response leaks a secret: %s", rec.Body)
	}
	var views []UpstreamView
	if err := json.Unmarshal(rec.Body.Bytes(), &views); err != nil || len(views) != 2 || views[0].Name != "docs" || views[0].Type != "http" || views[1].Name != "ha" || views[1].Type != "stdio" || len(views[0].Hash) != 12 {
		t.Fatalf("views = %+v, %v", views, err)
	}
	get := httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest("GET", "/sessions/"+sess.ID+"/upstreams", nil))
	if get.Code != 200 || strings.Contains(get.Body.String(), upstreamSecret) {
		t.Fatalf("GET = %d %s", get.Code, get.Body)
	}
	stored, err := store.Upstreams(sess.ID)
	if err != nil || len(stored) != 2 {
		t.Fatalf("stored = %+v, %v", stored, err)
	}
}

func TestSetUpstreamsReplacesTheWholeSet(t *testing.T) {
	h, store, _ := newHandler(t)
	sess := registerSession(t, store)
	_ = putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", `{"a":{"command":"c"},"b":{"command":"d"}}`)
	rec := putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", `{"c":{"command":"e"}}`)
	if rec.Code != 200 {
		t.Fatalf("PUT = %d", rec.Code)
	}
	stored, _ := store.Upstreams(sess.ID)
	if len(stored) != 1 || stored[0].Name != "c" {
		t.Fatalf("stored = %+v", stored)
	}
	empty := putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", `{}`)
	if empty.Code != 200 {
		t.Fatalf("empty PUT = %d", empty.Code)
	}
	if stored, _ := store.Upstreams(sess.ID); len(stored) != 0 {
		t.Fatalf("an empty set must clear the upstreams: %+v", stored)
	}
}

func TestSetUpstreamsRejectsInvalidInputWithoutEchoingValues(t *testing.T) {
	h, store, _ := newHandler(t)
	sess := registerSession(t, store)
	if rec := putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", `{"keep":{"command":"c"}}`); rec.Code != 200 {
		t.Fatalf("seed PUT = %d", rec.Code)
	}
	tooMany := "{"
	for i := 0; i < 65; i++ {
		if i > 0 {
			tooMany += ","
		}
		tooMany += fmt.Sprintf(`"u%d":{"command":"c"}`, i)
	}
	tooMany += "}"
	cases := map[string]string{
		"bad name":              `{"Bad":{"command":"c"}}`,
		"bad name with secret":  `{"` + upstreamSecret + `":{"command":"c"}}`,
		"bad definition":        `{"a":{"command":"c","url":"https://` + upstreamSecret + `"}}`,
		"unknown field":         `{"a":{"command":"c","bogus":"` + upstreamSecret + `"}}`,
		"valid then invalid":    `{"a":{"command":"c"},"b":{"command":"c","url":"https://` + upstreamSecret + `"}}`,
		"not an object":         `[1]`,
		"definition not object": `{"a":"` + upstreamSecret + `"}`,
		"too many upstreams":    tooMany,
		"trailing data":         `{"a":{"command":"c"}} {}`,
	}
	for name, body := range cases {
		rec := putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", body)
		if rec.Code != 400 {
			t.Errorf("%s: status = %d, want 400 (%s)", name, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), upstreamSecret) {
			t.Errorf("%s: the error echoes a value: %s", name, rec.Body)
		}
	}
	if stored, _ := store.Upstreams(sess.ID); len(stored) != 1 || stored[0].Name != "keep" {
		t.Fatalf("a rejected request must not change the set: %+v", stored)
	}
}

func TestSetUpstreamsBodyTooLargeIs413(t *testing.T) {
	h, store, _ := newHandler(t)
	sess := registerSession(t, store)
	body := `{"a":{"command":"` + strings.Repeat("x", maxBodyBytes) + `"}}`
	rec := putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", body)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413 (%.100s)", rec.Code, rec.Body)
	}
	if stored, _ := store.Upstreams(sess.ID); len(stored) != 0 {
		t.Fatalf("stored = %+v", stored)
	}
}

func TestUpstreamsUnknownSessionAndWrongContentType(t *testing.T) {
	h, _, _ := newHandler(t)
	if rec := putJSON(t, h, "/sessions/nope/upstreams", `{}`); rec.Code != 404 {
		t.Fatalf("unknown session PUT = %d", rec.Code)
	}
	get := httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest("GET", "/sessions/nope/upstreams", nil))
	if get.Code != 404 {
		t.Fatalf("unknown session GET = %d", get.Code)
	}
	if rec := do(h, "PUT", "/sessions/x/upstreams", "text/plain", `{}`); rec.Code != 415 {
		t.Fatalf("wrong content type = %d", rec.Code)
	}
}

func TestRevokeCallsOnRevoke(t *testing.T) {
	store, _ := openStore(t)
	var got []string
	api := &API{Sessions: store, Approvals: approval.NewManager(time.Minute, "https://g", nil), OnRevoke: func(id string) { got = append(got, id) }}
	h := api.Handler()
	sess := registerSession(t, store)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("DELETE", "/sessions/"+sess.ID, nil))
	if rec.Code != 200 || len(got) != 1 || got[0] != sess.ID {
		t.Fatalf("status = %d, OnRevoke calls = %v", rec.Code, got)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("DELETE", "/sessions/"+sess.ID, nil))
	if rec.Code != 404 || len(got) != 1 {
		t.Fatalf("second revoke: status = %d, calls = %v", rec.Code, got)
	}
}

func TestSetUpstreamsRejectsNullAndKeepsTheSet(t *testing.T) {
	h, store, _ := newHandler(t)
	sess := registerSession(t, store)
	if rec := putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", `{"keep":{"command":"c"}}`); rec.Code != 200 {
		t.Fatalf("seed PUT = %d", rec.Code)
	}
	rec := putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", `null`)
	if rec.Code != 400 {
		t.Fatalf("null PUT = %d, want 400 (%s)", rec.Code, rec.Body)
	}
	if stored, _ := store.Upstreams(sess.ID); len(stored) != 1 || stored[0].Name != "keep" {
		t.Fatalf("null must not change the set: %+v", stored)
	}
}

func TestSetUpstreamsStoresTheCanonicalForm(t *testing.T) {
	h, store, _ := newHandler(t)
	sess := registerSession(t, store)
	// Keys out of canonical order and an implicit stdio type.
	body := json.RawMessage(`{"env":{"B":"2","A":"1"},"args":["x"],"command":"npx"}`)
	if rec := putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", `{"a":`+string(body)+`}`); rec.Code != 200 {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body)
	}
	def, err := upstream.ParseDef(body)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := store.Upstreams(sess.ID)
	if err != nil || len(stored) != 1 {
		t.Fatalf("stored = %+v, %v", stored, err)
	}
	if string(stored[0].Definition) != string(def.Canonical()) || stored[0].Hash != def.Hash() {
		t.Fatalf("stored %s (hash %s), want canonical %s (hash %s)", stored[0].Definition, stored[0].Hash, def.Canonical(), def.Hash())
	}
	if string(stored[0].Definition) == string(body) {
		t.Fatal("test input must differ from its canonical form")
	}
}

func TestSetUpstreamsLimitIsExactly64(t *testing.T) {
	h, store, _ := newHandler(t)
	sess := registerSession(t, store)
	build := func(n int) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = fmt.Sprintf(`"u%d":{"command":"c"}`, i)
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	if rec := putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", build(64)); rec.Code != 200 {
		t.Fatalf("64 upstreams = %d, want 200 (%s)", rec.Code, rec.Body)
	}
	if stored, _ := store.Upstreams(sess.ID); len(stored) != 64 {
		t.Fatalf("stored %d, want 64", len(stored))
	}
	if rec := putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", build(65)); rec.Code != 400 {
		t.Fatalf("65 upstreams = %d, want 400", rec.Code)
	}
	if stored, _ := store.Upstreams(sess.ID); len(stored) != 64 {
		t.Fatalf("rejected request changed the set: %d", len(stored))
	}
}

func TestPanickingOnRevokeStillRevokes(t *testing.T) {
	store, _ := openStore(t)
	api := &API{Sessions: store, Approvals: approval.NewManager(time.Minute, "https://g", nil), OnRevoke: func(string) { panic("boom") }}
	h := api.Handler()
	sess := registerSession(t, store)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("DELETE", "/sessions/"+sess.ID, nil))
	if rec.Code != 200 {
		t.Fatalf("revoke = %d, want 200 (%s)", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("DELETE", "/sessions/"+sess.ID, nil))
	if rec.Code != 404 {
		t.Fatalf("session must be gone, second revoke = %d", rec.Code)
	}
	// The recover must be the hook wrapper's own, not the generic harden one:
	// calling it directly must not panic.
	api.notifyRevoked("x")
}

type setCall struct {
	id   string
	kept map[string]string
}

func upstreamsSetHandler(t *testing.T, hook func(string, map[string]string)) (http.Handler, *session.Store) {
	t.Helper()
	store, _ := openStore(t)
	api := &API{Sessions: store, Approvals: approval.NewManager(time.Minute, "https://g", nil), OnUpstreamsSet: hook}
	return api.Handler(), store
}

func TestUpstreamsSetCallsTheHookWithTheNewSet(t *testing.T) {
	var calls []setCall
	h, store := upstreamsSetHandler(t, func(id string, kept map[string]string) { calls = append(calls, setCall{id, kept}) })
	sess := registerSession(t, store)
	if rec := putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", `{"a":{"command":"c"},"b":{"command":"d"}}`); rec.Code != 200 {
		t.Fatalf("PUT = %d", rec.Code)
	}
	if rec := putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", `{"b":{"command":"d"}}`); rec.Code != 200 {
		t.Fatalf("PUT = %d", rec.Code)
	}
	if rec := putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", `{}`); rec.Code != 200 {
		t.Fatalf("PUT = %d", rec.Code)
	}
	if len(calls) != 3 {
		t.Fatalf("hook calls = %d, want 3: %+v", len(calls), calls)
	}
	stored, _ := store.Upstreams(sess.ID)
	if len(stored) != 0 {
		t.Fatalf("stored = %+v", stored)
	}
	want := upstream.Def{Command: "d"}.Hash()
	if len(want) != 64 {
		t.Fatalf("hash length = %d, want 64", len(want))
	}
	if c := calls[1]; c.id != sess.ID || len(c.kept) != 1 || c.kept["b"] != want {
		t.Fatalf("second call = %+v, want only b with %s", c, want)
	}
	if c := calls[0]; len(c.kept) != 2 || c.kept["a"] != (upstream.Def{Command: "c"}).Hash() {
		t.Fatalf("first call = %+v", c)
	}
	if c := calls[2]; c.id != sess.ID || c.kept == nil || len(c.kept) != 0 {
		t.Fatalf("clearing call = %+v, want an empty non-nil set", c)
	}
}

func TestUpstreamsSetHookNotCalledOnFailure(t *testing.T) {
	var calls atomic.Int32
	h, store := upstreamsSetHandler(t, func(string, map[string]string) { calls.Add(1) })
	sess := registerSession(t, store)
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"invalid definition": putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", `{"a":{"command":"c","url":"https://x"}}`),
		"bad name":           putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", `{"Bad":{"command":"c"}}`),
		"null":               putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", `null`),
		"unknown session":    putJSON(t, h, "/sessions/nope/upstreams", `{}`),
		"wrong content type": do(h, "PUT", "/sessions/"+sess.ID+"/upstreams", "text/plain", `{}`),
	} {
		if rec.Code == 200 {
			t.Errorf("%s: status 200", name)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("hook called %d times for failed requests", calls.Load())
	}
}

func TestPanickingUpstreamsSetHookStillAnswers200(t *testing.T) {
	h, store := upstreamsSetHandler(t, func(string, map[string]string) { panic("boom") })
	sess := registerSession(t, store)
	rec := putJSON(t, h, "/sessions/"+sess.ID+"/upstreams", `{"a":{"command":"c"}}`)
	if rec.Code != 200 {
		t.Fatalf("PUT = %d, want 200 (%s)", rec.Code, rec.Body)
	}
	if stored, _ := store.Upstreams(sess.ID); len(stored) != 1 {
		t.Fatalf("set not stored: %+v", stored)
	}
	// The recover must be the wrapper's own: calling it directly must not panic.
	(&API{OnUpstreamsSet: func(string, map[string]string) { panic("boom") }}).notifyUpstreamsSet("x", nil)
}

// DynamicForbidden is evaluated at every registration (the host's hook setup can change while
// gatekeeper runs): the directories it names are forbidden trees, so neither they, their
// ancestors nor their descendants can be mapped; an error refuses the registration.
func TestRegisterRefusesDynamicForbiddenTrees(t *testing.T) {
	_, store, _, _ := newHandlerAt(t)
	base := t.TempDir()
	hooks := mkdirIn(t, base, "hooks")
	inside := mkdirIn(t, hooks, "sub")
	later := mkdirIn(t, base, "later")
	sibling := mkdirIn(t, base, "sibling")
	link := symlinkTo(t, filepath.Join(t.TempDir(), "link"), hooks)
	dyn := []string{hooks}
	var dynErr error
	h := (&API{Sessions: store, Approvals: approval.NewManager(time.Second, "https://g", nil), DynamicForbidden: func() ([]string, error) { return dyn, dynErr }}).Handler()
	register := func(host string) *httptest.ResponseRecorder {
		req := validReq(t)
		req.PathMap[0].Host = host
		return do(h, "POST", "/sessions", "application/json", mustJSON(t, req))
	}
	for name, host := range map[string]string{"the dir": hooks, "its parent": base, "a symlink to it": link, "a descendant": inside} {
		if code := register(host).Code; code != 400 {
			t.Errorf("%s: status %d, want 400", name, code)
		}
	}
	if code := register(sibling).Code; code != 200 {
		t.Errorf("sibling: status %d, want 200", code)
	}
	if code := register(later).Code; code != 200 {
		t.Fatalf("later before it is listed: status %d, want 200", code)
	}
	dyn = append(dyn, later)
	if code := register(later).Code; code != 400 {
		t.Errorf("later after it is listed: status %d, want 400", code)
	}
	// a setup that cannot be verified refuses the registration with a clear message
	dynErr = errors.New("boom")
	rec := register(sibling)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "git hooks") {
		t.Errorf("discovery error: status %d body %q, want 400 naming the git hooks", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "boom") {
		t.Errorf("the fixed message leaked the cause: %q", rec.Body.String())
	}
}

func TestPendingEntryHasMetadata(t *testing.T) {
	h, _, mgr := newHandler(t)
	hd := mgr.ReserveMeta("s1", 2, approval.Desc{Tool: "git_push", Facts: map[string]string{"a": "b"}},
		approval.Meta{Rule: "push to main", SessionLabel: "aoe:abc"})
	rec := do(h, "GET", "/pending", "", "")
	var got []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got) != 1 {
		t.Fatalf("%v %s", err, rec.Body.String())
	}
	e := got[0]
	at, err := time.Parse(time.RFC3339Nano, e["requested_at"].(string))
	if err != nil || time.Since(at) > time.Minute {
		t.Fatalf("requested_at = %v %v", e["requested_at"], err)
	}
	if e["id"] != hd.ID || e["session_label"] != "aoe:abc" || e["rule"] != "push to main" || e["tier"] != float64(2) ||
		e["session_id"] != "s1" || e["tool"] != "git_push" || e["expires_at"] == nil {
		t.Fatalf("entry = %v", e)
	}
}

func pendingOne(t *testing.T, mgr *approval.Manager) (*approval.Handle, <-chan approval.Result) {
	t.Helper()
	hd := mgr.Create("s1", 2, approval.Desc{Tool: "git_push"})
	res := make(chan approval.Result, 1)
	go func() { res <- hd.Wait(context.Background()) }()
	return hd, res
}

func TestDecideOptions(t *testing.T) {
	h, _, mgr := newHandler(t)
	hd, res := pendingOne(t, mgr)
	rec := do(h, "POST", "/pending/"+hd.ID+"/approve", "application/json", `{"channel":"ext:aoe-ui"}`)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if r := <-res; r.Outcome != approval.Approved || r.Channel != "ext:aoe-ui" {
		t.Fatalf("%+v", r)
	}

	hd, res = pendingOne(t, mgr)
	body := `{"channel":"ext:aoe-ui","reason":"  not‮ now\n"}`
	if rec := do(h, "POST", "/pending/"+hd.ID+"/deny", "application/json; charset=utf-8", body); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if r := <-res; r.Outcome != approval.Denied || r.Channel != "ext:aoe-ui" || r.Reason != "not  now" {
		t.Fatalf("%+v", r)
	}

	// An empty body, also with a content type, and an empty object keep today's behavior.
	for _, tc := range []struct{ ctype, body string }{{"", ""}, {"application/json", ""}, {"application/json", "{}"}, {"application/json", "\n"}} {
		hd, res = pendingOne(t, mgr)
		if rec := do(h, "POST", "/pending/"+hd.ID+"/deny", tc.ctype, tc.body); rec.Code != 200 {
			t.Fatalf("%q: %d %s", tc.body, rec.Code, rec.Body)
		}
		if r := <-res; r.Channel != "admin-cli" || r.Reason != "" || r.Outcome != approval.Denied {
			t.Fatalf("%q: %+v", tc.body, r)
		}
	}
}

func TestDecideRejectsBadOptionsWithoutDeciding(t *testing.T) {
	h, _, mgr := newHandler(t)
	hd, _ := pendingOne(t, mgr)
	long := strings.Repeat("x", 201)
	for _, tc := range []struct {
		verb, ctype, body string
		code              int
	}{
		{"approve", "application/json", `{"channel":"web"}`, 400},
		{"approve", "application/json", `{"channel":"session-revoked"}`, 400},
		{"approve", "application/json", `{"channel":"admin-cli"}`, 400},
		{"approve", "application/json", `{"channel":"approval-page"}`, 400},
		{"approve", "application/json", `{"channel":"EXT:x"}`, 400},
		{"approve", "application/json", `{"channel":"ext:"}`, 400},
		{"approve", "application/json", `{"channel":"ext:A"}`, 400},
		{"approve", "application/json", `{"channel":"ext:a b"}`, 400},
		{"approve", "application/json", `{"channel":"ext:a\nb"}`, 400},
		{"approve", "application/json", `{"channel":"ext:‮x"}`, 400},
		{"approve", "application/json", `{"channel":"ext:é"}`, 400},
		{"approve", "application/json", `{"channel":"ext:-x"}`, 400},
		{"approve", "application/json", `{"channel":"ext:` + strings.Repeat("a", 49) + `"}`, 400},
		{"approve", "application/json", `{"reason":"x"}`, 400},
		{"deny", "application/json", `{"reason":"` + long + `"}`, 400},
		{"deny", "application/json", `{"other":1}`, 400},
		{"deny", "application/json", `{} {}`, 400},
		{"deny", "application/json", `not json`, 400},
		{"deny", "text/plain", `{"reason":"x"}`, 415},
		{"deny", "", `{"reason":"x"}`, 415},
	} {
		rec := do(h, "POST", "/pending/"+hd.ID+"/"+tc.verb, tc.ctype, tc.body)
		if rec.Code != tc.code {
			t.Errorf("%s %q %q: %d, want %d (%s)", tc.verb, tc.ctype, tc.body, rec.Code, tc.code, rec.Body)
		}
		if len(mgr.PendingViews()) != 1 {
			t.Fatalf("%s %q decided the approval despite the error", tc.verb, tc.body)
		}
		if tc.code == 400 {
			if msg := errText(t, rec); strings.Contains(msg, "xxx") || strings.Contains(msg, "web") {
				t.Errorf("error echoes input: %q", msg)
			}
		}
	}
	// The longest valid reason is accepted.
	if rec := do(h, "POST", "/pending/"+hd.ID+"/deny", "application/json", `{"reason":"`+strings.Repeat("x", 200)+`"}`); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := do(h, "POST", "/pending/deadbeef/deny", "application/json", `{"reason":"x"}`); rec.Code != 404 {
		t.Fatalf("unknown id with valid body: %d", rec.Code)
	}
}
