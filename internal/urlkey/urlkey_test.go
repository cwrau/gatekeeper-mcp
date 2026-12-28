package urlkey

import "testing"

func TestSpellingsOfOneURLHaveOneKey(t *testing.T) {
	want := Of("https://host.example.com/mcp")
	for _, u := range []string{
		"https://host.example.com/mcp/", "HTTPS://Host.Example.COM/mcp", "https://host.example.com:443/mcp",
		"https://host.example.com./mcp", "https://host.example.com/%6Dcp", "https://host.example.com/mcp#x", "https://host.example.com/mcp?",
		"https://host.example.com//mcp", "https://host.example.com/./mcp", "https://host.example.com/x/../mcp",
	} {
		if got := Of(u); got != want {
			t.Errorf("%s: %q, want %q", u, got, want)
		}
	}
	for _, u := range []string{
		"http://host.example.com/mcp", "https://host.example.com:8443/mcp", "https://host.example.com/MCP",
		"https://host.example.com/mcp?a=1", "https://other.example.com/mcp",
	} {
		if Of(u) == want {
			t.Errorf("%s has the same key", u)
		}
	}
}
