package policy

import (
	"slices"
	"testing"
)

func TestTokenCommandsAreRead(t *testing.T) {
	c, err := loadWith(t, `token_commands:
  https://api.example.com/mcp/x/all:
    - gh
    - auth
    - token
`)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.TokenCommands["https://api.example.com/mcp/x/all"]; !slices.Equal(got, []string{"gh", "auth", "token"}) {
		t.Fatalf("command %q", got)
	}
}

func TestBadTokenCommandsAreRefused(t *testing.T) {
	for name, extra := range map[string]string{
		"http url":    "token_commands:\n  http://api.example.com/mcp:\n    - gh\n",
		"query":       "token_commands:\n  https://api.example.com/mcp?a=1:\n    - gh\n",
		"empty":       "token_commands:\n  https://api.example.com/mcp: []\n",
		"null":        "token_commands:\n  https://api.example.com/mcp:\n",
		"a string":    "token_commands:\n  https://api.example.com/mcp: gh auth token\n",
		"no program":  "token_commands:\n  https://api.example.com/mcp:\n    - ''\n",
		"relative":    "token_commands:\n  https://api.example.com/mcp:\n    - ./gh\n",
		"slash twice": "token_commands:\n  https://api.example.com/mcp:\n    - gh\n  https://api.example.com/mcp/:\n    - gh\n",
		"both kinds":  "token_commands:\n  https://api.example.com/mcp:\n    - gh\noauth_clients:\n  https://api.example.com/mcp/:\n    client_id: a\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadWith(t, extra); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
