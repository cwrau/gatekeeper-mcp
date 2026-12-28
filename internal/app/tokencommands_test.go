package app

import (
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
