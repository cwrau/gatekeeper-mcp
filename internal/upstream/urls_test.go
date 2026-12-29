package upstream

import (
	"context"
	"testing"
)

func placeholderPool(t *testing.T, srv *tokenServer, o Options) *Pool {
	t.Helper()
	script := newTokenScript(t, srv.want)
	o.Transport = srv.Client().Transport
	o.URLs = map[string]string{"ha": srv.URL + "/secret"}
	o.TokenCommands = map[string][]string{srv.URL + "/secret": script.argv}
	o.MayUse = func(_, name string) bool { return name == "ha" }
	return newTestPool(t, o)
}

func TestAPlaceholderConnectsToTheConfiguredURLUnderItsName(t *testing.T) {
	srv := newTokenServer(t, "tok")
	p := placeholderPool(t, srv, Options{})
	d := Def{Type: "http", URL: Placeholder("ha")}
	p.SetValid("s", map[string]string{"ha": d.Hash()})

	tools, err := p.Tools(context.Background(), "s", "ha", d)
	if err != nil || len(tools) == 0 {
		t.Fatalf("tools %v, %v", tools, err)
	}
	if d.URL != Placeholder("ha") {
		t.Fatal("the caller's definition was changed")
	}
}

func TestOnlyTheExactNameAndPlaceholderOfALocalSessionAreReplaced(t *testing.T) {
	const target = "https://ha.example.com/secret"
	p := newTestPool(t, Options{
		URLs:  map[string]string{"ha": target},
		Group: func(s string) (string, bool) { return map[string]string{"remote": "vm"}[s], s != "gone" },
	})
	for _, c := range []struct{ session, name, url, want string }{
		{"local", "ha", Placeholder("ha"), target},
		{"local", "other", Placeholder("ha"), Placeholder("ha")},
		{"local", "other", Placeholder("other"), Placeholder("other")},
		{"local", "ha", Placeholder("ha") + "/x", Placeholder("ha") + "/x"},
		{"local", "ha", "https://elsewhere.example.com/mcp", "https://elsewhere.example.com/mcp"},
		{"remote", "ha", Placeholder("ha"), Placeholder("ha")},
		{"gone", "ha", Placeholder("ha"), Placeholder("ha")},
	} {
		if got := p.Resolve(c.session, c.name, Def{Type: "http", URL: c.url}).URL; got != c.want {
			t.Errorf("%s %s %s: got %s", c.session, c.name, c.url, got)
		}
	}
}

func TestListToolsNeedsNoSessionAndKeepsNothing(t *testing.T) {
	srv := newTokenServer(t, "tok")
	p := placeholderPool(t, srv, Options{Active: func(string) bool { return false }})

	tools, err := p.ListTools(context.Background(), "ha", Def{Type: "http", URL: Placeholder("ha")})
	if err != nil || len(tools) == 0 {
		t.Fatalf("tools %v, %v", tools, err)
	}
	if n := p.entryCount(); n != 0 {
		t.Fatalf("%d entries kept", n)
	}
}

func TestListToolsNeverStartsACommandAndKeepsThePin(t *testing.T) {
	srv := newTokenServer(t, "tok")
	p := placeholderPool(t, srv, Options{})
	if _, err := p.ListTools(context.Background(), "ha", Def{Command: "true"}); err == nil {
		t.Fatal("a command was listed")
	}
	if _, err := p.ListTools(context.Background(), "other", Def{Type: "http", URL: srv.URL + "/secret"}); err == nil {
		t.Fatal("another name used the login")
	}
	if n := len(srv.seen()); n != 0 {
		t.Fatalf("%d requests sent", n)
	}
}
