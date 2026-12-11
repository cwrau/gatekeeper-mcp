package admin

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/web"
)

func TestAdminCannotDecide(t *testing.T) {
	h, _, mgr := newHandler(t)
	hd := mgr.Create("s1", 2, approval.Desc{Tool: "git_push"})
	for _, tc := range []struct{ method, path, ctype, body string }{
		{"POST", "/pending/" + hd.ID + "/approve", "", ""},
		{"POST", "/pending/" + hd.ID + "/deny", "", ""},
		{"POST", "/pending/" + hd.ID + "/approve", "application/json", `{"channel":"ext:aoe-ui"}`},
		{"POST", "/pending/" + hd.ID + "/deny", "application/json", `{"reason":"no"}`},
		{"PUT", "/pending/" + hd.ID, "application/json", `{"decision":"approve"}`},
		{"POST", "/pending/" + hd.ID, "application/json", `{"decision":"approve"}`},
		{"GET", "/pending/" + hd.ID + "/approve", "", ""},
	} {
		rec := do(h, tc.method, tc.path, tc.ctype, tc.body)
		if rec.Code != 404 || errText(t, rec) != "not found" {
			t.Errorf("%s %s: %d %s", tc.method, tc.path, rec.Code, rec.Body)
		}
	}
	if v := mgr.PendingViews(); len(v) != 1 {
		t.Fatalf("the admin socket decided: %d pending", len(v))
	}
}

func TestPendingIsReadOnlyAndCarriesTheURL(t *testing.T) {
	store, _ := openStore(t)
	mgr := approval.NewManager(time.Minute, "https://g", nil)
	api := &API{Sessions: store, Approvals: mgr, ApprovalURL: func(id string) string { return "https://gate.example.com/p/" + id }}
	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)
	c := &Client{Base: srv.URL, HTTP: srv.Client()}
	long := strings.Repeat("x", 5000)
	h := mgr.Create("s1", 2, approval.Desc{Tool: "git_push", Facts: map[string]string{"branch": "main", "long": long}})
	pend, err := c.Pending()
	if err != nil || len(pend) != 1 || pend[0].ID != h.ID || pend[0].Facts["long"] != long || pend[0].URL != "https://gate.example.com/p/"+h.ID {
		t.Fatalf("%+v %v", pend, err)
	}
	rec := do(api.Handler(), "GET", "/pending", "", "")
	if strings.Contains(rec.Body.String(), "/a/") {
		t.Fatalf("pending leaks a secret link: %s", rec.Body)
	}
	plain := do((&API{Sessions: store, Approvals: mgr}).Handler(), "GET", "/pending", "", "")
	var raw []map[string]any
	if err := json.Unmarshal(plain.Body.Bytes(), &raw); err != nil || len(raw) != 1 {
		t.Fatalf("%s %v", plain.Body, err)
	}
	if _, ok := raw[0]["url"]; ok {
		t.Fatalf("url without a web origin: %v", raw[0])
	}
}

type fakeWeb struct {
	created []string
	revoked []string
	err     error
}

func (f *fakeWeb) CreateEnrollment(name string) (string, time.Time, error) {
	if f.err != nil {
		return "", time.Time{}, f.err
	}
	f.created = append(f.created, name)
	return "https://gate.example.com/enroll/abc", time.Unix(1700000000, 0), nil
}

func (f *fakeWeb) Credentials() ([]web.CredentialView, error) {
	return []web.CredentialView{{Name: "yubikey", CredentialID: "0102", BackupEligible: false}}, nil
}

func (f *fakeWeb) RevokeCredential(name string) (bool, error) {
	f.revoked = append(f.revoked, name)
	return name == "yubikey", nil
}

func TestWebAdminRoutes(t *testing.T) {
	store, _ := openStore(t)
	fw := &fakeWeb{}
	srv := httptest.NewServer((&API{Sessions: store, Approvals: approval.NewManager(time.Minute, "https://g", nil), Web: fw}).Handler())
	t.Cleanup(srv.Close)
	c := &Client{Base: srv.URL, HTTP: srv.Client()}
	en, err := c.WebEnroll("yubikey")
	if err != nil || en.URL != "https://gate.example.com/enroll/abc" || en.ExpiresAt.IsZero() || len(fw.created) != 1 {
		t.Fatalf("%+v %v %v", en, err, fw.created)
	}
	list, err := c.WebCredentials()
	if err != nil || len(list) != 1 || list[0].Name != "yubikey" {
		t.Fatalf("%+v %v", list, err)
	}
	if err := c.WebRevoke("yubikey"); err != nil {
		t.Fatal(err)
	}
	var apiErr *Error
	if err := c.WebRevoke("nope"); !errors.As(err, &apiErr) || apiErr.Status != 404 {
		t.Fatalf("revoke unknown: %v", err)
	}
	for _, name := range []string{"", "Bad", "a/b", strings.Repeat("a", 33)} {
		if _, err := c.WebEnroll(name); err == nil {
			t.Errorf("enroll %q accepted", name)
		}
	}
	fw.err = web.ErrNameTaken
	if _, err := c.WebEnroll("phone"); !errors.As(err, &apiErr) || apiErr.Status != 409 {
		t.Fatalf("taken: %v", err)
	}
	fw.err = web.ErrNotConfigured
	if _, err := c.WebEnroll("phone"); !errors.As(err, &apiErr) || apiErr.Status != 409 || !strings.Contains(apiErr.Message, "web.origin") {
		t.Fatalf("not configured: %v", err)
	}
	h := (&API{Sessions: store, Approvals: approval.NewManager(time.Minute, "https://g", nil)}).Handler()
	if rec := do(h, "POST", "/web/enrollments", "application/json", `{"name":"x"}`); rec.Code != 409 {
		t.Fatalf("without web: %d %s", rec.Code, rec.Body)
	}
	wh := (&API{Sessions: store, Approvals: approval.NewManager(time.Minute, "https://g", nil), Web: &fakeWeb{}}).Handler()
	for _, body := range []string{`{"name":"x","extra":1}`, `{"name":"x"} {}`, `not json`} {
		if rec := do(wh, "POST", "/web/enrollments", "application/json", body); rec.Code != 400 {
			t.Errorf("%q: %d", body, rec.Code)
		}
	}
	if rec := do(wh, "POST", "/web/enrollments", "text/plain", `{"name":"x"}`); rec.Code != 415 {
		t.Fatalf("text/plain: %d", rec.Code)
	}
}
