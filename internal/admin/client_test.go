package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func TestEndToEndOverRealUnixSocket(t *testing.T) {
	store, _ := openStore(t)
	mgr := approval.NewManager(5*time.Second, "https://g", nil)
	sock := filepath.Join(t.TempDir(), "run", "admin.sock")
	ln, err := Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := (&API{Sessions: store, Approvals: mgr}).Server()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		if err := srv.Close(); err != nil {
			t.Error(err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve returned %v", err)
		}
	})

	c := NewUnixClient(sock)
	resp, err := c.Register(validReq(t))
	if err != nil || len(resp.Token) != 64 {
		t.Fatalf("%+v %v", resp, err)
	}
	if _, ok := store.Lookup(resp.Token); !ok {
		t.Fatal("token not usable")
	}
	list, err := c.Sessions()
	if err != nil || len(list) != 1 || list[0].ID != resp.ID {
		t.Fatalf("%+v %v", list, err)
	}

	h := mgr.Create("s1", 2, approval.Desc{Tool: "git_push", Facts: map[string]string{"branch": "main"}})
	pend, err := c.Pending()
	if err != nil || len(pend) != 1 || pend[0].ID != h.ID {
		t.Fatalf("%+v %v", pend, err)
	}
	if err := c.Decide(h.ID, false); err != nil {
		t.Fatal(err)
	}
	if r := h.Wait(context.Background()); r.Outcome != approval.Denied || r.Channel != "admin-cli" {
		t.Fatalf("%+v", r)
	}

	var apiErr *Error
	if err := c.Decide("nope", true); !errors.As(err, &apiErr) || apiErr.Status != 404 || apiErr.Message != "no such pending approval" {
		t.Fatalf("unknown decide err = %v", err)
	}
	bad := validReq(t)
	bad.Label = ""
	if _, err := c.Register(bad); !errors.As(err, &apiErr) || apiErr.Status != 400 || apiErr.Message != "label is required" {
		t.Fatalf("invalid register err = %v", err)
	}
	if err := c.Revoke(resp.ID); err != nil {
		t.Fatal(err)
	}
}

func TestClientRefusesEmptyIDsWithoutRequest(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	c := &Client{Base: srv.URL, HTTP: srv.Client()}
	if err := c.Revoke(""); err == nil {
		t.Fatal("empty revoke id accepted")
	}
	if err := c.Decide("", true); err == nil {
		t.Fatal("empty decide id accepted")
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d requests sent for empty ids", n)
	}
}

func TestClientEscapesIDs(t *testing.T) {
	paths := make(chan string, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths <- r.Method + " " + r.URL.EscapedPath()
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte("{}")); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	c := &Client{Base: srv.URL, HTTP: srv.Client()}
	if err := c.Revoke("../a/b?x#y"); err != nil {
		t.Fatal(err)
	}
	if err := c.Decide("a/../b", true); err != nil {
		t.Fatal(err)
	}
	if got, want := <-paths, "DELETE /sessions/..%2Fa%2Fb%3Fx%23y"; got != want {
		t.Fatalf("revoke path = %q, want %q", got, want)
	}
	if got, want := <-paths, "POST /pending/a%2F..%2Fb/approve"; got != want {
		t.Fatalf("decide path = %q, want %q", got, want)
	}
}

func TestClientErrorHandling(t *testing.T) {
	stub := func(code int, body string) *Client {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			if _, err := w.Write([]byte(body)); err != nil {
				t.Error(err)
			}
		}))
		t.Cleanup(srv.Close)
		return &Client{Base: srv.URL, HTTP: srv.Client()}
	}
	var apiErr *Error

	err := stub(500, `{"error":"internal error"}`).Revoke("x")
	if !errors.As(err, &apiErr) || apiErr.Status != 500 || apiErr.Message != "internal error" {
		t.Fatalf("err = %v", err)
	}
	err = stub(502, "<html>proxy secret page</html>").Revoke("x")
	if !errors.As(err, &apiErr) || apiErr.Message != "Bad Gateway" || strings.Contains(err.Error(), "secret") {
		t.Fatalf("non-JSON error body leaked or mishandled: %v", err)
	}
	err = stub(400, `{"error":"bad\u001b[31mred\nline"}`).Revoke("x")
	if !errors.As(err, &apiErr) || apiErr.Message != "bad[31mredline" {
		t.Fatalf("control characters not stripped: %q", apiErr.Message)
	}
	err = stub(400, `{"error":"`+strings.Repeat("a", 1000)+`"}`).Revoke("x")
	if !errors.As(err, &apiErr) || len(apiErr.Message) != maxServerMessageLn {
		t.Fatalf("message not bounded: %d", len(apiErr.Message))
	}
	if err := stub(201, `{}`).Revoke("x"); err == nil {
		t.Fatal("non-200 success accepted")
	}

	huge := `[` + strings.Repeat(`{"id":"x"},`, 120000) + `{"id":"x"}]`
	if len(huge) <= maxResponseBytes {
		t.Fatalf("test premise: body only %d bytes", len(huge))
	}
	if _, err := stub(200, huge).Sessions(); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized response err = %v", err)
	}
	if _, err := stub(200, `not json`).Sessions(); err == nil {
		t.Fatal("garbage 200 body accepted")
	}
}

func TestClientDefaultTimeout(t *testing.T) {
	if got := (&Client{}).timeout(); got != 30*time.Second {
		t.Fatalf("default timeout = %v", got)
	}
	if got := (&Client{Timeout: time.Second}).timeout(); got != time.Second {
		t.Fatalf("override timeout = %v", got)
	}
}

func TestDecideRacingATimeoutAppliesExactlyOnce(t *testing.T) {
	store, _ := openStore(t)
	mgr := approval.NewManager(time.Minute, "https://g", nil)
	inner := (&API{Sessions: store, Approvals: mgr}).Handler()
	// The approve handler blocks until released, so the client timeout always fires first.
	release := make(chan struct{})
	var once sync.Once
	releaseNow := func() { once.Do(func() { close(release) }) }
	t.Cleanup(releaseNow)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/approve") {
			<-release
		}
		inner.ServeHTTP(w, r)
	}))
	defer srv.Close()
	c := &Client{Base: srv.URL, HTTP: srv.Client(), Timeout: 100 * time.Millisecond}

	h := mgr.Create("s1", 2, approval.Desc{Tool: "git_push"})
	res := make(chan approval.Result, 1)
	go func() { res <- h.Wait(context.Background()) }()

	err := c.Decide(h.ID, true)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Decide err = %v, want deadline exceeded", err)
	}
	releaseNow()
	select {
	case r := <-res:
		if r.Outcome != approval.Approved || r.Channel != "admin-cli" {
			t.Fatalf("%+v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the in-flight decision was lost")
	}
	c.Timeout = 10 * time.Second
	var apiErr *Error
	if err := c.Decide(h.ID, true); !errors.As(err, &apiErr) || apiErr.Status != 404 {
		t.Fatalf("retry after timeout err = %v, want 404 (already decided)", err)
	}
}

func TestRegisterSendsJSONContentType(t *testing.T) {
	var ctype atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctype.Store(r.Header.Get("Content-Type"))
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"id":"i","token":"t"}`)); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	c := &Client{Base: srv.URL, HTTP: srv.Client()}
	resp, err := c.Register(RegisterRequest{Label: "a", PathMap: []session.PathPair{{Container: "/w", Host: "/h"}}})
	if err != nil || resp.ID != "i" || resp.Token != "t" {
		t.Fatalf("%+v %v", resp, err)
	}
	if got := ctype.Load(); got != "application/json" {
		t.Fatalf("Content-Type = %v", got)
	}
}

func TestClientNeverFollowsRedirects(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetHits.Add(1) }))
	defer target.Close()
	for _, code := range []int{301, 302, 303, 307, 308} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/sessions", code)
		}))
		c := &Client{Base: srv.URL, HTTP: srv.Client()}
		var apiErr *Error
		if err := c.Revoke("x"); !errors.As(err, &apiErr) || apiErr.Status != code {
			t.Errorf("code %d: err = %v, want *Error with that status", code, err)
		}
		if _, err := c.Sessions(); !errors.As(err, &apiErr) || apiErr.Status != code {
			t.Errorf("code %d: Sessions err = %v", code, err)
		}
		srv.Close()
	}
	if n := targetHits.Load(); n != 0 {
		t.Fatalf("redirect target was contacted %d times", n)
	}
}

func TestClientDoesNotMutateCallersHTTPClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte(`[]`)); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	hc := srv.Client()
	if _, err := (&Client{Base: srv.URL, HTTP: hc}).Sessions(); err != nil {
		t.Fatal(err)
	}
	if hc.CheckRedirect != nil {
		t.Fatal("caller's http.Client was modified")
	}
}

func TestClientNilHTTPUsesDefaultClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte(`[]`)); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	if _, err := (&Client{Base: srv.URL}).Sessions(); err != nil {
		t.Fatal(err)
	}
}

func TestClientRefusesDotIDsAndServerRejectsSlashIDs(t *testing.T) {
	h, store, mgr := newHandler(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		h.ServeHTTP(w, r)
	}))
	defer srv.Close()
	c := &Client{Base: srv.URL, HTTP: srv.Client()}
	resp, err := c.Register(validReq(t))
	if err != nil {
		t.Fatal(err)
	}
	before := hits.Load()
	for _, id := range []string{".", ".."} {
		if err := c.Revoke(id); err == nil {
			t.Errorf("Revoke(%q) accepted", id)
		}
		if err := c.Decide(id, true); err == nil {
			t.Errorf("Decide(%q) accepted", id)
		}
	}
	if hits.Load() != before {
		t.Fatal("dot ids reached the server")
	}
	var apiErr *Error
	for _, id := range []string{"a/b", resp.ID + "/x", "a\\b"} {
		if err := c.Revoke(id); !errors.As(err, &apiErr) || apiErr.Status != 404 || apiErr.Message != "not found" {
			t.Errorf("Revoke(%q) err = %v, want generic 404", id, err)
		}
		if err := c.Decide(id, true); !errors.As(err, &apiErr) || apiErr.Status != 404 {
			t.Errorf("Decide(%q) err = %v, want 404", id, err)
		}
	}
	if len(store.List()) != 1 || len(mgr.PendingViews()) != 0 {
		t.Fatal("state changed")
	}
}

func TestClientMessageTruncationIsRuneSafe(t *testing.T) {
	for _, s := range []string{strings.Repeat("é", 200), "a" + strings.Repeat("日", 200), "ab" + strings.Repeat("日", 200), "abc" + strings.Repeat("😀", 100), strings.Repeat("😀", 100)} {
		msg := serverMessage([]byte(`{"error":"`+s+`"}`), 400)
		if !utf8.ValidString(msg) || len(msg) > maxServerMessageLn || len(msg) < maxServerMessageLn-3 {
			t.Errorf("len %d valid=%v for %.10q", len(msg), utf8.ValidString(msg), s)
		}
	}
	if got := serverMessage([]byte("{\"error\":\"a\u200bb\u202ec\"}"), 400); got != "abc" {
		t.Fatalf("format characters kept: %q", got)
	}
}

func TestClientUpstreams(t *testing.T) {
	c, store, _ := newAPI(t)
	sess := registerSession(t, store)
	views, err := c.SetUpstreams(sess.ID, map[string]json.RawMessage{"a": json.RawMessage(`{"command":"c"}`)})
	if err != nil || len(views) != 1 || views[0].Name != "a" || views[0].Type != "stdio" {
		t.Fatalf("SetUpstreams = %+v, %v", views, err)
	}
	got, err := c.Upstreams(sess.ID)
	if err != nil || len(got) != 1 || got[0].Name != "a" {
		t.Fatalf("Upstreams = %+v, %v", got, err)
	}
	if _, err := c.SetUpstreams("", nil); err == nil {
		t.Fatal("an empty session id must be refused before any request")
	}
	if _, err := c.Upstreams(".."); err == nil {
		t.Fatal("a dot-dot session id must be refused before any request")
	}
	if _, err := c.Upstreams("nosuchsession"); err == nil {
		t.Fatal("an unknown session must be an error")
	}
}
