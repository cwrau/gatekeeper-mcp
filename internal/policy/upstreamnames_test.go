package policy

import "testing"

const namedToken = "token_commands:\n  https://api.example.com/mcp/:\n    - gh\n"

func TestUpstreamNamesAreRead(t *testing.T) {
	c, err := loadWith(t, namedToken+"upstream_names:\n  https://api.example.com/mcp: github\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.UpstreamNames["https://api.example.com/mcp"]; got != "github" {
		t.Fatalf("name %q", got)
	}
}

func TestBadUpstreamNamesAreRefused(t *testing.T) {
	for name, extra := range map[string]string{
		"http url":    "upstream_names:\n  http://api.example.com/mcp: github\n",
		"query":       "upstream_names:\n  https://api.example.com/mcp?a=1: github\n",
		"empty name":  namedToken + "upstream_names:\n  https://api.example.com/mcp: ''\n",
		"bad name":    namedToken + "upstream_names:\n  https://api.example.com/mcp: Git/Hub\n",
		"slash twice": namedToken + "upstream_names:\n  https://api.example.com/mcp: a\n  https://api.example.com/mcp/: b\n",
		"port twice":  namedToken + "upstream_names:\n  https://api.example.com/mcp: a\n  https://api.example.com:443/mcp: b\n",
	} {
		if _, err := loadWith(t, extra); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
