package app

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
)

func TestOAuthRoutesAreWired(t *testing.T) {
	dir := privateDir(t)
	cfg := strings.Replace(relayConfigYAML(dir), "approval:\n  base_url: https://g\n", "approval:\n  client_ip_header: CF-Connecting-IP\nweb:\n  origin: "+e2eOrigin+"\n", 1)
	writeFile(t, filepath.Join(dir, "c.yaml"), cfg)
	writeHelper(t, dir)
	addrs, _ := startApp(t, dir, func(o *Options) {
		o.BrowserOpen = func(context.Context, []string, string, string) error { return nil }
	})
	req, err := http.NewRequest(http.MethodGet, "http://"+addrs.Web+"/oauth/client.json", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "gate.example.com"
	req.Header.Set("CF-Connecting-IP", "198.51.100.7")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var doc map[string]any
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &doc) != nil || doc["client_id"] != e2eOrigin+"/oauth/client.json" {
		t.Fatalf("client document: %d %s", resp.StatusCode, body)
	}
	grants, err := admin.NewUnixClient(addrs.AdminSocket).OAuthGrants()
	if err != nil || len(grants) != 0 {
		t.Fatalf("grants %+v %v", grants, err)
	}
	for _, p := range []string{"/", "/mcp", "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server"} {
		for _, m := range []string{http.MethodGet, http.MethodPost} {
			r, err := http.NewRequest(m, "http://"+addrs.MCP+p, strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK || strings.Contains(string(b), "authorization_servers") || strings.Contains(string(b), "issuer") {
				t.Fatalf("%s %s advertises OAuth: %d %s", m, p, resp.StatusCode, b)
			}
			if h := resp.Header.Values("WWW-Authenticate"); len(h) > 0 && (len(h) != 1 || h[0] != "Bearer") {
				t.Fatalf("%s %s challenge %q", m, p, h)
			}
		}
	}
}
