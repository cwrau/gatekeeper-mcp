package cli

import (
	"reflect"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
)

func (f *fakeClient) OAuthGrants() ([]admin.OAuthGrantView, error) {
	f.calls = append(f.calls, "oauth-list")
	return []admin.OAuthGrantView{{Resource: "https://mcp.example.com/mcp", Scope: "read", RequestedScope: "read write"}}, f.err
}

func (f *fakeClient) OAuthRevoke(resource string) (admin.OAuthRevokeResponse, error) {
	f.calls = append(f.calls, "oauth-revoke "+resource)
	return admin.OAuthRevokeResponse{Resource: resource, Status: "revoked", RevokedAtServer: true}, f.err
}

func TestOAuthListAndRevoke(t *testing.T) {
	h := newHarness()
	if got := h.run("oauth", "list"); got != ExitOK || !strings.Contains(h.stdout.String(), `"requested_scope": "read write"`) {
		t.Fatalf("list: %d %q", got, h.stdout.String())
	}
	h = newHarness()
	if got := h.run("oauth", "revoke", "https://mcp.example.com/mcp"); got != ExitError || len(h.client.calls) != 0 {
		t.Fatalf("revoke without terminal: %d %q", got, h.client.calls)
	}
	h = newHarness()
	h.tty = true
	if got := h.run("oauth", "revoke", "https://mcp.example.com/mcp"); got != ExitOK ||
		!reflect.DeepEqual(h.client.calls, []string{"oauth-revoke https://mcp.example.com/mcp"}) || !strings.Contains(h.stdout.String(), `"revoked_at_server": true`) {
		t.Fatalf("revoke: %d %q %q", got, h.client.calls, h.stdout.String())
	}
	for _, args := range [][]string{{"oauth"}, {"oauth", "x"}, {"oauth", "list", "extra"}, {"oauth", "revoke"}, {"oauth", "revoke", "not-a-url"}} {
		h = newHarness()
		h.tty = true
		if got := h.run(args...); got != ExitUsage {
			t.Errorf("%q: %d", args, got)
		}
	}
}
