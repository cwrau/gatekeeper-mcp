package app

import (
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func TestMayUseFollowsConfigThenTheStoredLogin(t *testing.T) {
	a, _, _, _ := newTamperApp(t)
	const stored, both, unbound = "https://stored.example.com/mcp", "https://both.example.com/mcp", "https://unbound.example.com/mcp"
	for resource, name := range map[string]string{stored: "cf", both: "old"} {
		if err := a.sessions.BindOAuthName(resource, name); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.sessions.PutOAuthToken(session.OAuthToken{Resource: unbound, Issuer: "i", ClientID: "c", AccessToken: "a"}); err != nil {
		t.Fatal(err)
	}
	may := mayUse(&policy.Config{
		TokenCommands: map[string][]string{"https://gh.example.com/mcp": {"gh"}, "https://nameless.example.com/mcp": {"gh"}},
		UpstreamNames: map[string]string{"https://gh.example.com:443/mcp/": "github", both: "new"},
	}, a.sessions)
	for _, c := range []struct {
		url, name string
		want      bool
	}{
		{"https://gh.example.com/mcp", "github", true},
		{"https://GH.example.com/mcp/", "pr-watch", false},
		{"https://nameless.example.com/mcp", "github", false},
		{stored, "cf", true},
		{"https://stored.example.com:443/mcp/", "pr-watch", false},
		{both, "new", true},
		{both, "old", false},
		{unbound, "any", false},
		{"https://free.example.com/mcp", "any", true},
	} {
		if got := may(c.url, c.name); got != c.want {
			t.Errorf("%s as %s: %v", c.url, c.name, got)
		}
	}
}

func TestARefusedNameIsNoLoginTarget(t *testing.T) {
	a, _, _, _ := newTamperApp(t)
	const u = "https://stored.example.com/mcp"
	sess, _, err := a.sessions.Register("a", "default", []session.PathPair{{Container: "/workspace", Host: "/home/u/proj"}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	def := session.StoredUpstream{Definition: []byte(`{"type":"http","url":"` + u + `"}`), Hash: "h"}
	if err := a.sessions.SetUpstreams(sess.ID, map[string]session.StoredUpstream{"cf": def, "pr-watch": def}); err != nil {
		t.Fatal(err)
	}
	got := loginTargets(a.sessions, nil, u, func(_, name string) bool { return name == "cf" })
	if len(got) != 1 || got[0].Name != "cf" {
		t.Fatalf("targets %+v", got)
	}
}
