package upstream

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const scopeHeader = `Bearer realm="OAuth", error="insufficient_scope", scope="dns.write"`

func scopeServer(t *testing.T, challenge string, slow chan struct{}) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return echoServer(&calls) }, &mcp.StreamableHTTPOptions{Stateless: true})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		if bytes.Contains(b, []byte("tools/call")) && bytes.Contains(b, []byte("refused")) && r.Header.Get("Authorization") != "Bearer more" {
			w.Header().Set("WWW-Authenticate", challenge)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if bytes.Contains(b, []byte("tools/call")) && bytes.Contains(b, []byte("slow")) {
			slow <- struct{}{}
			<-slow
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestMissingScopeIsAnAuthErrorThatDidNotRun(t *testing.T) {
	srv, calls := scopeServer(t, scopeHeader, nil)
	o := &fakeOAuth{}
	o.set("less", "", false)
	p := oauthPool(t, srv, o, nil)
	d := Def{Type: "http", URL: srv.URL + "/mcp"}
	_, err := p.Call(context.Background(), "a1", "up", d, "echo", echoArgs(t, "refused"))
	if !errors.Is(err, errScope) || !IsAuthError(err) || !RefusedBeforeRunning(err) {
		t.Fatalf("err %v", err)
	}
	if len(o.scopeAsked) != 1 || o.scopeAsked[0] != "less|"+scopeHeader {
		t.Fatalf("asked %v", o.scopeAsked)
	}
	o.set("more", "", false)
	res, err := p.Call(context.Background(), "a1", "up", d, "echo", echoArgs(t, "refused"))
	if err != nil || textOf(res) != "echo:refused" || calls.Load() != 1 {
		t.Fatalf("after the login: %v, %d calls", err, calls.Load())
	}
}

func TestLoginLostOnAnOpenConnectionIsAnAuthError(t *testing.T) {
	srv := bearerServer(t, "good")
	o := &fakeOAuth{}
	o.set("good", "", false)
	p := oauthPool(t, srv, o, nil)
	d := Def{Type: "http", URL: srv.URL + "/mcp"}
	if _, err := p.Call(context.Background(), "a1", "up", d, "echo", echoArgs(t, "x")); err != nil {
		t.Fatal(err)
	}
	o.set("expired", "", true)
	if _, err := p.Call(context.Background(), "a1", "up", d, "echo", echoArgs(t, "x")); !errors.Is(err, errLogin) || !RefusedBeforeRunning(err) {
		t.Fatalf("err %v", err)
	}
}

func TestMissingScopeKeepsOtherCallsAlive(t *testing.T) {
	slow := make(chan struct{})
	srv, _ := scopeServer(t, scopeHeader, slow)
	o := &fakeOAuth{}
	o.set("less", "", false)
	p := oauthPool(t, srv, o, nil)
	d := Def{Type: "http", URL: srv.URL + "/mcp"}
	done := make(chan error, 1)
	go func() {
		res, err := p.Call(context.Background(), "a1", "up", d, "echo", echoArgs(t, "slow"))
		if err == nil && textOf(res) != "echo:slow" {
			err = errors.New("wrong result")
		}
		done <- err
	}()
	<-slow
	defer func() {
		if t.Failed() {
			slow <- struct{}{}
		}
	}()
	if _, err := p.Call(context.Background(), "a1", "up", d, "echo", echoArgs(t, "refused")); !errors.Is(err, errScope) {
		t.Fatalf("err %v", err)
	}
	slow <- struct{}{}
	if err := <-done; err != nil {
		t.Fatalf("a call in flight was cut by another call's missing scope: %v", err)
	}
}

func TestOtherForbiddenAnswersAreNotALogin(t *testing.T) {
	srv, _ := scopeServer(t, `Basic realm="x"`, nil)
	o := &fakeOAuth{}
	o.set("less", "", false)
	p := oauthPool(t, srv, o, nil)
	_, err := p.Call(context.Background(), "a1", "up", Def{Type: "http", URL: srv.URL + "/mcp"}, "echo", echoArgs(t, "refused"))
	if err == nil || IsAuthError(err) || RefusedBeforeRunning(err) {
		t.Fatalf("err %v", err)
	}
}

func TestOnlyRefusedPostsCountAsNotRun(t *testing.T) {
	for method, want := range map[string]bool{http.MethodPost: true, http.MethodGet: false} {
		r := httptest.NewRequest(method, "https://up.example.com/mcp", strings.NewReader(""))
		st := &authState{}
		st.set(r, errLogin, false)
		if err, ok := st.take(); !ok || RefusedBeforeRunning(err) != want {
			t.Errorf("%s: %v %v", method, ok, err)
		}
	}
	srv := bearerServer(t, "good")
	p := oauthPool(t, srv, &fakeOAuth{}, nil)
	if _, err := p.Call(context.Background(), "a1", "up", Def{Type: "http", URL: srv.URL + "/mcp"}, "echo", echoArgs(t, "x")); !RefusedBeforeRunning(err) {
		t.Errorf("a connection refused for a login: %v", err)
	}
}
