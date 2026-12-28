package upstream

import (
	"context"
	"errors"
	"testing"
)

func TestARefusedNameReachesNothing(t *testing.T) {
	for label, may := range map[string]func(url, name string) bool{
		"refused":           func(_, name string) bool { return name == "github" },
		"nothing may use a": nil,
	} {
		t.Run(label, func(t *testing.T) {
			srv := newTokenServer(t, "tok-one")
			script := newTokenScript(t, "tok-one")
			p := newTestPool(t, Options{Transport: srv.Client().Transport, MayUse: may, TokenCommands: map[string][]string{srv.URL + "/mcp/": script.argv}})
			for _, url := range []string{srv.URL + "/mcp", srv.URL + "/mcp/"} {
				d := Def{Type: "http", URL: url}
				if _, err := p.Tools(context.Background(), "a1", "pr-watch", d); !errors.Is(err, ErrUnavailable) {
					t.Fatalf("tools: %v", err)
				}
				if _, err := p.Call(context.Background(), "a1", "pr-watch", d, "echo", echoArgs(t, "x")); !errors.Is(err, ErrUnavailable) {
					t.Fatalf("call: %v", err)
				}
			}
			if len(srv.seen()) != 0 || script.runs() != 0 {
				t.Fatalf("requests %v, command runs %d", srv.seen(), script.runs())
			}
		})
	}
}

func TestADefinitionThatUsesNoLoginIsNotRefused(t *testing.T) {
	p := newTestPool(t, Options{MayUse: func(string, string) bool { return false }})
	for _, d := range []Def{
		{Type: "http", URL: "https://api.example.com/mcp", Auth: AuthNone},
		{Type: "http", URL: "https://api.example.com/mcp", Headers: map[string]string{"Authorization": "Bearer x"}},
	} {
		if err := p.checkLoginName("bot", d); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.checkLoginName("bot", Def{Type: "http", URL: "https://api.example.com/mcp"}); err == nil {
		t.Fatal("allowed")
	}
}
