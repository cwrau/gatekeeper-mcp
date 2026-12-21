package policy

import "testing"

func TestAoEOrigin(t *testing.T) {
	cfg := func(block string) string {
		return webCfg("  web: 127.0.0.1:8788\n", "  client_ip_header: CF-Connecting-IP\n", webOK+block)
	}
	if c := load(t, cfg("")); c.AoE.Origin != "" {
		t.Fatalf("default %q", c.AoE.Origin)
	}
	if c := load(t, cfg("aoe:\n  origin: https://AoE.example.com/\n")); c.AoE.Origin != "https://aoe.example.com" {
		t.Fatalf("got %q", c.AoE.Origin)
	}
	for _, bad := range []string{"http://aoe.example.com", "javascript:alert(1)", "https://aoe.example.com/x"} {
		loadErr(t, cfg("aoe:\n  origin: '"+bad+"'\n"), "aoe.origin")
	}
}
