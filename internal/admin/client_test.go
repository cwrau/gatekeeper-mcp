package admin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
	mgr := approval.NewManager(5*time.Second, "https://g", nil)
	inner := (&API{Sessions: store, Approvals: mgr}).Handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/approve") {
			time.Sleep(300 * time.Millisecond)
		}
		inner.ServeHTTP(w, r)
	}))
	defer srv.Close()
	c := &Client{Base: srv.URL, HTTP: srv.Client(), Timeout: 50 * time.Millisecond}

	h := mgr.Create("s1", 2, approval.Desc{Tool: "git_push"})
	res := make(chan approval.Result, 1)
	go func() { res <- h.Wait(context.Background()) }()

	err := c.Decide(h.ID, true)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Decide err = %v, want deadline exceeded", err)
	}
	select {
	case r := <-res:
		if r.Outcome != approval.Approved || r.Channel != "admin-cli" {
			t.Fatalf("%+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the in-flight decision was lost")
	}
	c.Timeout = 5 * time.Second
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
