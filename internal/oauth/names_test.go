package oauth

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func TestALoginIsBoundToTheNameOfItsCard(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.login(t, up)
	got, err := e.store.OAuthNames()
	if err != nil || got[up.URL] != up.Name {
		t.Fatalf("names %v %v", got, err)
	}
	if _, err := e.m.Revoke(context.Background(), up.URL); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.store.OAuthNames(); len(got) != 0 {
		t.Fatalf("names after revoke %v", got)
	}
}

func TestARefusedNameGetsNoTokenAndCannotTouchTheLogin(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.login(t, up)
	e.m.cfg.MayUse = func(_, name string) bool { return name == up.Name }
	other := Upstream{Name: "other", URL: up.URL}
	ctx := context.Background()
	tok, err := e.m.Token(ctx, other)
	if tok != "" || !errors.Is(err, errOtherName) {
		t.Fatalf("token %q %v", tok, err)
	}
	stored := e.storedToken(t)
	if tok, err := e.m.Unauthorized(ctx, other, stored.AccessToken, e.challenge()); tok != "" || !errors.Is(err, errOtherName) {
		t.Fatalf("refresh %q %v", tok, err)
	}
	if e.storedToken(t).AccessToken != stored.AccessToken {
		t.Fatal("login changed")
	}
	if tok, err := e.m.Token(ctx, up); err != nil || tok != stored.AccessToken {
		t.Fatalf("own name %q %v", tok, err)
	}
}

func TestTheCardKeepsTheNameItShowed(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	other := Upstream{Name: "other", URL: up.URL}
	for _, u := range []Upstream{up, other} {
		if _, err := e.m.Unauthorized(context.Background(), u, "", e.challenge()); neededKind(t, err) != actions.OAuthLogin {
			t.Fatal("no login needed")
		}
	}
	if got := e.m.pending[e.loginAction(t)].up.Name; got != up.Name {
		t.Fatalf("pending name %q", got)
	}
}

func TestAFinishingFlowCannotTakeOverALogin(t *testing.T) {
	e := newEnv(t)
	e.m.cfg.MayUse = func(url, name string) bool {
		stored, err := e.store.OAuthNames()
		if err != nil {
			t.Fatal(err)
		}
		return stored[url] == "" || stored[url] == name
	}
	up := e.up()
	if _, err := e.m.Unauthorized(context.Background(), up, "", e.challenge()); neededKind(t, err) != actions.OAuthLogin {
		t.Fatal("no login needed")
	}
	authURL, cookie, err := e.m.Start(context.Background(), e.loginAction(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.BindOAuthName(up.URL, "owner"); err != nil {
		t.Fatal(err)
	}
	state, code := e.as.authorize(t, authURL)
	if _, err := e.m.Callback(context.Background(), url.Values{"state": {state}, "code": {code}, "iss": {e.as.url()}}, cookie); err == nil {
		t.Fatal("stored")
	}
	if _, ok, _ := e.store.OAuthToken(up.URL); ok {
		t.Fatal("token stored")
	}
}

func TestRevokeDropsAStartedLogin(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	if _, err := e.m.Unauthorized(context.Background(), up, "", e.challenge()); neededKind(t, err) != actions.OAuthLogin {
		t.Fatal("no login needed")
	}
	authURL, cookie, err := e.m.Start(context.Background(), e.loginAction(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.Revoke(context.Background(), up.URL); !errors.Is(err, ErrNoGrant) {
		t.Fatal(err)
	}
	state, code := e.as.authorize(t, authURL)
	if _, err := e.m.Callback(context.Background(), url.Values{"state": {state}, "code": {code}, "iss": {e.as.url()}}, cookie); err == nil {
		t.Fatal("stored")
	}
	if len(e.acts.Open()) != 0 {
		t.Fatal("card left open")
	}
}

func TestLogInAgainNeverMakesUpAName(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.login(t, up)
	if got := e.onlyLogin(t); got.Name != up.Name {
		t.Fatalf("name %q", got.Name)
	}
	if _, err := e.store.UnbindOAuthName(up.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.Relogin(e.onlyLogin(t).ID); !errors.Is(err, ErrNoDefinition) {
		t.Fatalf("relogin %v", err)
	}
}

func TestRevokeStopsALoginThatIsAlreadyExchanging(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	if _, err := e.m.Unauthorized(context.Background(), up, "", e.challenge()); neededKind(t, err) != actions.OAuthLogin {
		t.Fatal("no login needed")
	}
	id := e.loginAction(t)
	before := e.m.revocations(up.URL)
	if _, err := e.m.Revoke(context.Background(), up.URL); !errors.Is(err, ErrNoGrant) {
		t.Fatal(err)
	}
	tok := session.OAuthToken{Resource: up.URL, Issuer: "i", ClientID: "c", AccessToken: "a"}
	if err := e.m.storeLogin(&flow{actionID: id, up: up, revocations: before}, tok); err == nil {
		t.Fatal("stored")
	}
}

func TestALoginRebindsToTheNameOfItsCard(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	if err := e.store.BindOAuthName(up.URL, "old"); err != nil {
		t.Fatal(err)
	}
	e.login(t, up)
	if got, _ := e.store.OAuthNames(); got[up.URL] != up.Name {
		t.Fatalf("names %v", got)
	}
}

func TestRevokeClearsABindingWithoutALogin(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	if err := e.store.BindOAuthName(up.URL, "old"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.Revoke(context.Background(), up.URL); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.store.OAuthNames(); len(got) != 0 {
		t.Fatalf("names %v", got)
	}
}
