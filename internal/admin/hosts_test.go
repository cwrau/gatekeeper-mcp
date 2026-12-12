package admin

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func TestAddListRevokeHostRoundTrip(t *testing.T) {
	c, store, _ := newAPI(t)
	resp, err := c.AddHost("example-host")
	if err != nil || resp.Name != "example-host" || len(resp.Token) != 64 {
		t.Fatalf("%+v %v", resp, err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := store.EnrollHost("example-host", resp.Token, pub); err != nil {
		t.Fatalf("returned token does not enroll: %v", err)
	}
	if _, err := c.AddHost("pending-host"); err != nil {
		t.Fatal(err)
	}
	hosts, err := c.Hosts()
	if err != nil || len(hosts) != 2 {
		t.Fatalf("%+v %v", hosts, err)
	}
	if h := hosts[0]; h.Name != "example-host" || !h.Enabled || !h.Enrolled || h.CreatedAt.IsZero() {
		t.Fatalf("enrolled host: %+v", h)
	}
	if h := hosts[1]; h.Name != "pending-host" || !h.Enabled || h.Enrolled || h.LastSeen != nil {
		t.Fatalf("pending host: %+v", h)
	}
	store.TouchHost("example-host", time.Unix(1_800_000_000, 0))
	hosts, _ = c.Hosts()
	if hosts[0].LastSeen == nil {
		t.Fatal("last seen missing")
	}
	if err := c.RevokeHost("example-host"); err != nil {
		t.Fatal(err)
	}
	hosts, _ = c.Hosts()
	if hosts[0].Enabled {
		t.Fatalf("still enabled: %+v", hosts[0])
	}
	var apiErr *Error
	if err := c.RevokeHost("nope"); !errors.As(err, &apiErr) || apiErr.Status != 404 {
		t.Fatalf("unknown host: %v", err)
	}
}

func TestHostListHasNoSecrets(t *testing.T) {
	h, store, _ := newHandler(t)
	rec := do(h, "POST", "/hosts", "application/json", `{"name":"example-host"}`)
	var added HostAddResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &added); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s %v", rec.Code, rec.Body, err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := store.EnrollHost("example-host", added.Token, pub); err != nil {
		t.Fatal(err)
	}
	body := do(h, "GET", "/hosts", "", "").Body.String()
	for _, secret := range []string{added.Token, session.HashToken(added.Token), string(pub), "token", "pubkey", "hash"} {
		if strings.Contains(body, secret) {
			t.Fatalf("host list leaks %q: %s", secret, body)
		}
	}
	fresh, _, _ := newHandler(t)
	if got := strings.TrimSpace(do(fresh, "GET", "/hosts", "", "").Body.String()); got != "[]" {
		t.Fatalf("empty list = %q", got)
	}
}

func TestAddHostValidation(t *testing.T) {
	cases := []struct {
		name, ctype, body string
		status            int
	}{
		{"valid", "application/json", `{"name":"example-host"}`, 200},
		{"valid with charset", "application/json; charset=utf-8", `{"name":"example-host"}`, 200},
		{"wrong content type", "text/plain", `{"name":"example-host"}`, 415},
		{"no content type", "", `{"name":"example-host"}`, 415},
		{"empty name", "application/json", `{"name":""}`, 400},
		{"no name", "application/json", `{}`, 400},
		{"upper case", "application/json", `{"name":"Example"}`, 400},
		{"underscore", "application/json", `{"name":"ex_ample"}`, 400},
		{"too long", "application/json", `{"name":"` + strings.Repeat("a", 33) + `"}`, 400},
		{"unknown field", "application/json", `{"name":"example-host","x":1}`, 400},
		{"trailing data", "application/json", `{"name":"example-host"}{"name":"b"}`, 400},
		{"not json", "application/json", `nope`, 400},
		{"too large", "application/json", `{"name":"` + strings.Repeat("a", maxBodyBytes) + `"}`, 413},
	}
	for _, c := range cases {
		h, _, _ := newHandler(t)
		rec := do(h, "POST", "/hosts", c.ctype, c.body)
		if rec.Code != c.status {
			t.Errorf("%s: status %d (%s), want %d", c.name, rec.Code, rec.Body, c.status)
			continue
		}
		if c.status != 200 {
			errText(t, rec)
			if strings.Contains(rec.Body.String(), "aaaaaaaa") {
				t.Errorf("%s: input echoed: %s", c.name, rec.Body)
			}
		}
	}
}

func TestAddHostDuplicateIs409(t *testing.T) {
	h, _, _ := newHandler(t)
	if rec := do(h, "POST", "/hosts", "application/json", `{"name":"example-host"}`); rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	rec := do(h, "POST", "/hosts", "application/json", `{"name":"example-host"}`)
	if rec.Code != 409 {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	errText(t, rec)
}

func TestHostRoutesWrongMethodAndPath(t *testing.T) {
	h, _, _ := newHandler(t)
	cases := []struct {
		method, path string
		status       int
	}{
		{"PUT", "/hosts", 405},
		{"DELETE", "/hosts", 405},
		{"GET", "/hosts/example-host", 405},
		{"POST", "/hosts/example-host", 405},
		{"DELETE", "/hosts/", 404},
		{"DELETE", "/hosts/a%2Fb", 404},
	}
	for _, c := range cases {
		if rec := do(h, c.method, c.path, "", ""); rec.Code != c.status {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, rec.Code, c.status)
		}
	}
}

func TestRevokeHostCancelsApprovalsAndCallsOnRevokePerSession(t *testing.T) {
	store, _ := openStore(t)
	mgr := approval.NewManager(time.Minute, "https://g", nil)
	var got []string
	api := &API{Sessions: store, Approvals: mgr, OnRevoke: func(id string) { got = append(got, id) }}
	h := api.Handler()
	if _, err := store.AddHost("example-host"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddHost("other-host"); err != nil {
		t.Fatal(err)
	}
	a, _, _ := store.RegisterForHost("example-host", "a", "", 0)
	b, _, _ := store.RegisterForHost("example-host", "b", "", 0)
	o, _, _ := store.RegisterForHost("other-host", "o", "", 0)
	local := registerSession(t, store)
	ha := mgr.Reserve(a.ID, 2, approval.Desc{Tool: "git_commit"})
	hb := mgr.Reserve(b.ID, 2, approval.Desc{Tool: "git_commit"})
	ho := mgr.Reserve(o.ID, 2, approval.Desc{Tool: "git_commit"})

	rec := do(h, "DELETE", "/hosts/example-host", "", "")
	if rec.Code != 200 {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	for _, hd := range []*approval.Handle{ha, hb} {
		if r := hd.Wait(t.Context()); r.Outcome != approval.Canceled || r.Channel != "session-revoked" {
			t.Fatalf("approval not canceled: %+v", r)
		}
	}
	if views := mgr.PendingViews(); len(views) != 1 || views[0].ID != ho.ID {
		t.Fatalf("pending = %+v, want only the other host's", views)
	}
	if len(got) != 2 || ((got[0] != a.ID || got[1] != b.ID) && (got[0] != b.ID || got[1] != a.ID)) {
		t.Fatalf("OnRevoke calls = %v", got)
	}
	if store.Active(a.ID) || store.Active(b.ID) || !store.Active(o.ID) || !store.Active(local.ID) {
		t.Fatal("wrong sessions revoked")
	}
}

func TestPanickingOnRevokeStillRevokesHost(t *testing.T) {
	store, _ := openStore(t)
	api := &API{Sessions: store, Approvals: approval.NewManager(time.Minute, "https://g", nil), OnRevoke: func(string) { panic("boom") }}
	if _, err := store.AddHost("example-host"); err != nil {
		t.Fatal(err)
	}
	a, _, _ := store.RegisterForHost("example-host", "a", "", 0)
	b, _, _ := store.RegisterForHost("example-host", "b", "", 0)
	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/hosts/example-host", nil))
	if rec.Code != 200 || store.Active(a.ID) || store.Active(b.ID) {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestRevokeHostPersistFailureIs500(t *testing.T) {
	h, store, _ := newHandler(t)
	if _, err := store.AddHost("example-host"); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	rec := do(h, "DELETE", "/hosts/example-host", "", "")
	if rec.Code != 500 || errText(t, rec) != "internal error" {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
}

func TestSessionListShowsHostOfRemoteSessions(t *testing.T) {
	c, store, _ := newAPI(t)
	if _, err := store.AddHost("example-host"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.RegisterForHost("example-host", "remote", "", 0); err != nil {
		t.Fatal(err)
	}
	list, err := c.Sessions()
	if err != nil || len(list) != 1 || list[0].Host != "example-host" || len(list[0].PathMap) != 0 {
		t.Fatalf("%+v %v", list, err)
	}
}
