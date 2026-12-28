package app

import (
	"maps"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/policy"
)

func TestTokenCommandsReachThePool(t *testing.T) {
	a, _, _, _ := newTamperApp(t)
	idle := time.Duration(0)
	cfg := &policy.Config{TokenCommands: map[string][]string{"https://api.example.com/mcp": {"gh"}}}
	cfg.Upstreams.IdleTimeout = &idle
	if got := a.poolOptions(cfg).TokenCommands; len(got) != 1 {
		t.Fatalf("token commands %v", got)
	}
}

func TestUpstreamNamesReachThePool(t *testing.T) {
	a, _, _, _ := newTamperApp(t)
	idle := time.Duration(0)
	cfg := &policy.Config{
		TokenCommands: map[string][]string{"https://api.example.com/mcp": {"gh"}},
		OAuthClients:  map[string]policy.OAuthClient{"https://other.example.com/mcp/": {ClientID: "id"}},
		UpstreamNames: map[string]string{"https://api.example.com/mcp/": "github"},
	}
	cfg.Upstreams.IdleTimeout = &idle
	want := map[string]string{"https://api.example.com/mcp": "github", "https://other.example.com/mcp": ""}
	if got := a.poolOptions(cfg).Names; !maps.Equal(got, want) {
		t.Fatalf("names %v", got)
	}
}
