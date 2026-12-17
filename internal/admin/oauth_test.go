package admin

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/oauth"
)

type fakeOAuthAdmin struct{ revoked []string }

func (f *fakeOAuthAdmin) List() ([]oauth.Grant, error) {
	return []oauth.Grant{{Resource: "https://mcp.example.com/mcp", Issuer: "https://as.example.com", ClientID: "c", Scope: "read", RequestedScope: "read write", Refreshable: true}}, nil
}

func (f *fakeOAuthAdmin) Revoke(_ context.Context, resource string) (bool, error) {
	if resource != "https://mcp.example.com/mcp" {
		return false, oauth.ErrNoGrant
	}
	f.revoked = append(f.revoked, resource)
	return true, nil
}

func TestOAuthAdminRoutes(t *testing.T) {
	store, _ := openStore(t)
	fo := &fakeOAuthAdmin{}
	srv := httptest.NewServer((&API{Sessions: store, Approvals: approval.NewManager(time.Minute, "https://g", nil), OAuth: fo}).Handler())
	t.Cleanup(srv.Close)
	c := &Client{Base: srv.URL, HTTP: srv.Client()}
	list, err := c.OAuthGrants()
	if err != nil || len(list) != 1 || list[0].Scope != "read" || list[0].RequestedScope != "read write" || !list[0].Refreshable {
		t.Fatalf("%+v %v", list, err)
	}
	res, err := c.OAuthRevoke("https://mcp.example.com/mcp")
	if err != nil || !res.RevokedAtServer || len(fo.revoked) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	var apiErr *Error
	if _, err := c.OAuthRevoke("https://other.example.com/mcp"); !errors.As(err, &apiErr) || apiErr.Status != 404 {
		t.Fatalf("unknown: %v", err)
	}
	h := (&API{Sessions: store, Approvals: approval.NewManager(time.Minute, "https://g", nil)}).Handler()
	if rec := do(h, "GET", "/oauth/grants", "", ""); rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("without oauth: %d %s", rec.Code, rec.Body)
	}
	if rec := do(h, "POST", "/oauth/revoke", "application/json", `{"resource":"https://x"}`); rec.Code != 404 {
		t.Fatalf("revoke without oauth: %d", rec.Code)
	}
	oh := (&API{Sessions: store, Approvals: approval.NewManager(time.Minute, "https://g", nil), OAuth: fo}).Handler()
	for _, body := range []string{`{"resource":""}`, `{"resource":"x","extra":1}`, `nope`} {
		if rec := do(oh, "POST", "/oauth/revoke", "application/json", body); rec.Code != 400 {
			t.Errorf("%q: %d", body, rec.Code)
		}
	}
}
