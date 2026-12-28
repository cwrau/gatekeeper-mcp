package upstream

import (
	"context"
	"errors"
	"testing"
)

func TestAConfiguredLoginIsOnlyForItsName(t *testing.T) {
	for label, names := range map[string]func(url string) map[string]string{
		"named":        func(url string) map[string]string { return map[string]string{url + "/mcp": "github"} },
		"not named":    func(string) map[string]string { return nil },
		"client login": func(url string) map[string]string { return map[string]string{url + "/mcp/": "github"} },
	} {
		t.Run(label, func(t *testing.T) {
			srv := newTokenServer(t, "tok-one")
			script := newTokenScript(t, "tok-one")
			o := Options{Transport: srv.Client().Transport, Names: names(srv.URL)}
			if label != "client login" {
				o.TokenCommands = map[string][]string{srv.URL + "/mcp/": script.argv}
			}
			p := newTestPool(t, o)
			for _, url := range []string{srv.URL + "/mcp", srv.URL + "/mcp/"} {
				d := Def{Type: "http", URL: url}
				if _, err := p.Tools(context.Background(), "a1", "pr-watch", d); !errors.Is(err, ErrUnavailable) {
					t.Fatalf("tools under another name: %v", err)
				}
				if _, err := p.Call(context.Background(), "a1", "pr-watch", d, "echo", echoArgs(t, "x")); !errors.Is(err, ErrUnavailable) {
					t.Fatalf("call under another name: %v", err)
				}
			}
			if len(srv.seen()) != 0 || script.runs() != 0 {
				t.Fatalf("requests %v, command runs %d", srv.seen(), script.runs())
			}
		})
	}
}

func TestTheNamedUpstreamUsesTheLogin(t *testing.T) {
	srv := newTokenServer(t, "tok-one")
	script := newTokenScript(t, "tok-one")
	p, d := tokenPool(t, srv, script.argv, Options{Names: map[string]string{srv.URL + "/mcp": "up"}})
	if err := echo(t, p, d); err != nil {
		t.Fatal(err)
	}
}
