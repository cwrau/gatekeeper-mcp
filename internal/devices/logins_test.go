package devices

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/oauth"
)

type fakeLogins struct {
	list    []oauth.Login
	started []string
	err     error
}

func (f *fakeLogins) Logins() ([]oauth.Login, error) { return f.list, f.err }

func (f *fakeLogins) Relogin(id string) (string, error) {
	f.started = append(f.started, id)
	return "0123456789ab", f.err
}

func TestLoginsAreListedAndRestartedWithTheConfirmKey(t *testing.T) {
	id := strings.Repeat("ab", 16)
	f := &fakeLogins{list: []oauth.Login{{
		ID: id, Name: "docs", Server: "https://mcp.example.com/mcp", Issuer: "https://login.example.com", Scope: "read", RequestedScope: "read write",
		Refreshable: true, ExpiresAt: time.Unix(1800000000, 0), UpdatedAt: time.Unix(1700000000, 0),
	}}}
	h := newHarnessWith(t, func(o *Options) { o.Logins = f })
	d, ck := h.enrollConfirm("phone")
	confirm := &device{name: "phone", key: ck, h: h}

	r := d.call(http.MethodGet, "/device/v1/oauth", nil)
	var got struct{ Logins []map[string]any }
	if r.status != http.StatusOK || json.Unmarshal(r.body, &got) != nil || len(got.Logins) != 1 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	want := map[string]any{
		"id": id, "name": "docs", "server": "https://mcp.example.com/mcp", "login_server": "https://login.example.com", "scope": "read",
		"requested_scope": "read write", "refreshable": true, "expires_at": "2027-01-15T08:00:00Z", "updated_at": "2023-11-14T22:13:20Z",
	}
	for k, v := range want {
		if got.Logins[0][k] != v {
			t.Errorf("%s = %v, want %v", k, got.Logins[0][k], v)
		}
	}
	if len(got.Logins[0]) != len(want) {
		t.Errorf("fields %v", got.Logins[0])
	}

	path := "/device/v1/oauth/" + id + "/login"
	if r := d.call(http.MethodPost, path, struct{}{}); r.status != http.StatusForbidden || len(f.started) != 0 || !h.audit.has("device_oauth_login", "refused") {
		t.Fatalf("device key: %d %s %v", r.status, r.body, f.started)
	}
	if r := confirm.call(http.MethodPost, path, map[string]string{"x": "y"}); r.status != http.StatusBadRequest || len(f.started) != 0 {
		t.Fatalf("unknown field: %d %s", r.status, r.body)
	}
	if r := confirm.call(http.MethodPost, "/device/v1/oauth/xyz/login", struct{}{}); r.status != http.StatusNotFound {
		t.Fatalf("bad id: %d", r.status)
	}
	r = confirm.call(http.MethodPost, path, struct{}{})
	var ans struct {
		ActionID string `json:"action_id"`
	}
	if r.status != http.StatusOK || json.Unmarshal(r.body, &ans) != nil || ans.ActionID != "0123456789ab" || len(f.started) != 1 || f.started[0] != id || !h.audit.has("device_oauth_login", "started") {
		t.Fatalf("%d %s %v", r.status, r.body, f.started)
	}
	f.err = oauth.ErrNoGrant
	if r := confirm.call(http.MethodPost, path, struct{}{}); r.status != http.StatusNotFound {
		t.Fatalf("unknown login: %d", r.status)
	}
	f.err = oauth.ErrNoDefinition
	if r := confirm.call(http.MethodPost, path, struct{}{}); r.status != http.StatusConflict || !strings.Contains(string(r.body), "start a session") {
		t.Fatalf("no definition: %d %s", r.status, r.body)
	}
}

func TestLoginsWithoutOAuthAreEmpty(t *testing.T) {
	h := newHarnessWith(t, nil)
	d := h.enroll("phone")
	if r := d.call(http.MethodGet, "/device/v1/oauth", nil); r.status != http.StatusOK || strings.TrimSpace(string(r.body)) != `{"logins":[]}` {
		t.Fatalf("%d %s", r.status, r.body)
	}
}
