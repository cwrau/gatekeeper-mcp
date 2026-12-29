package oauth

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func TestAnAliasedResourceIsShownAndRevokedByItsAlias(t *testing.T) {
	m := &Manager{cfg: Config{Aliases: map[string]string{"https://ha.example.com/s3cretpath": "https://ha.gatekeeper.invalid/mcp"}}}
	if got := m.shown("https://ha.example.com:443/s3cretpath/"); got != "https://ha.gatekeeper.invalid/mcp" {
		t.Errorf("shown %q", got)
	}
	if got := m.shown("https://other.example.com/mcp?x=1"); got != "https://other.example.com/mcp?x=1" {
		t.Errorf("shown %q", got)
	}
	if got := m.actual("https://ha.gatekeeper.invalid/mcp"); got != "https://ha.example.com/s3cretpath" {
		t.Errorf("actual %q", got)
	}
	if got := m.actual("https://other.example.com/mcp"); got != "https://other.example.com/mcp" {
		t.Errorf("actual %q", got)
	}
}

func TestAStoredLoginOfAnAliasedURLIsListedAndRevokedByTheAlias(t *testing.T) {
	e := newEnv(t)
	const target, alias = "https://ha.example.com/s3cretpath", "https://ha.gatekeeper.invalid/mcp"
	e.m.cfg.Aliases = map[string]string{target: alias}
	if err := e.store.PutOAuthToken(session.OAuthToken{Resource: target, Issuer: "https://as.example.com", ClientID: "c", AccessToken: "a"}); err != nil {
		t.Fatal(err)
	}
	grants, err := e.m.List()
	if err != nil || len(grants) != 1 || grants[0].Resource != alias {
		t.Fatalf("grants %+v %v", grants, err)
	}
	logins, err := e.m.Logins()
	if err != nil {
		t.Fatal(err)
	}
	if b := fmt.Sprintf("%+v", logins); strings.Contains(b, "s3cretpath") {
		t.Fatalf("logins name the URL: %s", b)
	}
	if _, err := e.m.Revoke(context.Background(), alias); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := e.store.OAuthToken(target); ok {
		t.Fatal("the login is still stored")
	}
}
