package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/oauth"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

type countingOAuth struct{ tokens atomic.Int32 }

func (c *countingOAuth) Token(context.Context, upstream.OAuthTarget) (string, error) {
	c.tokens.Add(1)
	return "", nil
}

func (c *countingOAuth) Unauthorized(context.Context, upstream.OAuthTarget, string, string) (string, error) {
	return "", context.Canceled
}

func (c *countingOAuth) Rejected(context.Context, upstream.OAuthTarget, string) error {
	return context.Canceled
}

func probeApp(t *testing.T, withOAuth bool) (*app, *atomic.Int32, *countingOAuth, string, map[string]string) {
	t.Helper()
	dir := privateDir(t)
	store, err := session.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	hits := &atomic.Int32{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	o := &countingOAuth{}
	a := &app{sessions: store}
	a.bgCtx, a.bgCancel = context.WithCancel(context.Background())
	t.Cleanup(a.bgCancel)
	if withOAuth {
		if a.oauth, err = oauth.New(oauth.Config{Origin: "https://gate.example.com", Store: store}); err != nil {
			t.Fatal(err)
		}
	}
	a.pool = upstream.NewPool(upstream.Options{Transport: srv.Client().Transport, OAuth: o})
	t.Cleanup(a.pool.Close)
	sess, _, err := store.Register("lab", "", []session.PathPair{{Container: "/workspace", Host: dir}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	oauthDef := upstream.Def{Type: "http", URL: srv.URL + "/mcp"}
	staticDef := upstream.Def{Type: "http", URL: srv.URL + "/static", Headers: map[string]string{"Authorization": "Bearer x"}}
	if err := store.SetUpstreams(sess.ID, map[string]session.StoredUpstream{
		"docs":   {Name: "docs", Definition: oauthDef.Canonical(), Hash: oauthDef.Hash()},
		"static": {Name: "static", Definition: staticDef.Canonical(), Hash: staticDef.Hash()},
	}); err != nil {
		t.Fatal(err)
	}
	return a, hits, o, sess.ID, map[string]string{"docs": oauthDef.Hash(), "static": staticDef.Hash()}
}

func TestUpstreamSetProbesOAuthUpstreams(t *testing.T) {
	a, hits, o, id, kept := probeApp(t, true)
	a.onUpstreamsSet(id, kept)
	a.stopBackground()
	if o.tokens.Load() == 0 || hits.Load() == 0 {
		t.Fatalf("OAuth upstream not probed after the upstream set: tokens %d hits %d", o.tokens.Load(), hits.Load())
	}
}

func TestUpstreamSetWithoutOAuthDoesNotProbe(t *testing.T) {
	a, hits, _, id, kept := probeApp(t, false)
	a.onUpstreamsSet(id, kept)
	a.stopBackground()
	if hits.Load() != 0 {
		t.Fatalf("probed without OAuth logins: %d hits", hits.Load())
	}
}
