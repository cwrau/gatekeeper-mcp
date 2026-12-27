package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadWith(t *testing.T, extra string) (*Config, error) {
	t.Helper()
	base, err := os.ReadFile("../../examples/gatekeeper.yaml")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(file, append(base, []byte("\n"+extra)...), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(file)
}

func TestOAuthClientsAreRead(t *testing.T) {
	c, err := loadWith(t, `oauth_clients:
  https://api.example.com/mcp/x/all:
    client_id: the-id
    client_secret: the-secret
    scope: repo workflow
`)
	if err != nil {
		t.Fatal(err)
	}
	got := c.OAuthClients["https://api.example.com/mcp/x/all"]
	if got.ClientID != "the-id" || got.ClientSecret != "the-secret" || got.Scope != "repo workflow" {
		t.Fatalf("client %q %q %q", got.ClientID, got.ClientSecret, got.Scope)
	}
}

func TestBadOAuthClientsAreRefusedWithoutEchoingTheSecret(t *testing.T) {
	for name, extra := range map[string]string{
		"http url":     "oauth_clients:\n  http://api.example.com/mcp:\n    client_id: a\n    client_secret: hidden-value\n",
		"no id":        "oauth_clients:\n  https://api.example.com/mcp:\n    client_secret: hidden-value\n",
		"control":      "oauth_clients:\n  https://api.example.com/mcp:\n    client_id: a\n    client_secret: \"hidden-value\\n\"\n",
		"quoted scope": "oauth_clients:\n  https://api.example.com/mcp:\n    client_id: a\n    client_secret: hidden-value\n    scope: 'a\"b'\n",
		"wrong shape":  "oauth_clients:\n  https://api.example.com/mcp: hidden-value\n",
		"unknown key":  "oauth_clients:\n  https://api.example.com/mcp:\n    client_id: a\n    secret: hidden-value\n",
		"null secret":  "oauth_clients:\n  https://api.example.com/mcp:\n    client_id: a\n    client_secret: ~\n    scope: hidden-value\n",
		"null id":      "oauth_clients:\n  https://api.example.com/mcp:\n    client_id: null\n    client_secret: hidden-value\n",
		"slash twice":  "oauth_clients:\n  https://api.example.com/mcp:\n    client_id: a\n  https://api.example.com/mcp/:\n    client_id: hidden-value\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadWith(t, extra)
			if err == nil {
				t.Fatal("accepted")
			}
			if strings.Contains(err.Error(), "hidden") {
				t.Fatalf("error echoes the secret: %v", err)
			}
		})
	}
}
