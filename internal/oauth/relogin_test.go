package oauth

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func (e *env) scopeChallenge(scope string) string {
	return `Bearer realm="OAuth", error="insufficient_scope", scope="` + scope + `", resource_metadata="` + e.as.url() + `/.well-known/oauth-protected-resource/mcp"`
}

func (e *env) storedToken(t *testing.T) session.OAuthToken {
	t.Helper()
	got, ok, err := e.store.OAuthToken(e.up().URL)
	if err != nil || !ok {
		t.Fatalf("stored login: %v %v", ok, err)
	}
	return got
}

func (e *env) onlyLogin(t *testing.T) Login {
	t.Helper()
	l, err := e.m.Logins()
	if err != nil || len(l) != 1 {
		t.Fatalf("logins %+v %v", l, err)
	}
	return l[0]
}

func (e *env) startScopes(t *testing.T, action string) (authURL, cookie string, scopes []string) {
	t.Helper()
	authURL, cookie, err := e.m.Start(context.Background(), action)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	return authURL, cookie, strings.Fields(u.Query().Get("scope"))
}

func (e *env) finish(t *testing.T, authURL, cookie string) {
	t.Helper()
	state, code := e.as.authorize(t, authURL)
	if _, err := e.m.Callback(context.Background(), url.Values{"state": {state}, "code": {code}, "iss": {e.as.url()}}, cookie); err != nil {
		t.Fatal(err)
	}
}

func TestReloginKeepsTheOldLoginUntilTheNewOneWorked(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.m.cfg.Targets = func(string) []Upstream { return []Upstream{up} }
	e.as.grantedScope = "read extra"
	e.as.scopes = []string{"read", "write", "extra"}
	e.login(t, up)
	old := e.storedToken(t)

	l := e.onlyLogin(t)
	if l.Name != "docs" || l.Server != up.URL || l.Issuer != e.as.url() || l.Scope != "read extra" || l.RequestedScope != "read write" || !l.Refreshable || l.ExpiresAt.IsZero() || len(l.ID) != 32 {
		t.Fatalf("login %+v", l)
	}
	id, err := e.m.Relogin(l.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := e.acts.Lookup(id); !ok || a.Kind != actions.OAuthRelogin || a.Notified != "" || !e.m.IsLogin(id) {
		t.Fatalf("action %+v %v", a, ok)
	}
	if again, err := e.m.Relogin(l.ID); err != nil || again != id {
		t.Fatalf("second relogin %q %v, want the open action %q", again, err, id)
	}
	authURL, cookie, scopes := e.startScopes(t, id)
	if !slices.Equal(scopes, []string{"read", "write", "extra"}) {
		t.Fatalf("scopes %v: the granted ones must be asked for again", scopes)
	}
	if tok, err := e.m.Token(context.Background(), up); err != nil || tok != old.AccessToken {
		t.Fatalf("old login unusable while the new one runs: %q %v", tok, err)
	}
	state, _ := e.as.authorize(t, authURL)
	if _, err := e.m.Callback(context.Background(), url.Values{"state": {state}, "error": {"access_denied"}, "iss": {e.as.url()}}, cookie); err == nil {
		t.Fatal("denied login accepted")
	}
	if got := e.storedToken(t); got.AccessToken != old.AccessToken || got.RefreshToken != old.RefreshToken {
		t.Fatal("a denied login changed the stored one")
	}
	if o, closed := e.acts.Closed(id); !closed || o.Outcome != actions.Canceled || e.m.IsLogin(id) {
		t.Fatalf("outcome after a denial %q %v, want canceled", o, closed)
	}
	if id, err = e.m.Relogin(l.ID); err != nil {
		t.Fatal(err)
	}
	authURL, cookie, _ = e.startScopes(t, id)
	e.finish(t, authURL, cookie)
	if got := e.storedToken(t); got.AccessToken == old.AccessToken {
		t.Fatal("the new login was not stored")
	}
	if _, open := e.acts.Lookup(id); open {
		t.Fatal("action still open after the login")
	}
	if len(e.as.revoked) != 0 {
		t.Fatalf("revoked %v", e.as.revoked)
	}
}

func TestReloginDropsScopesTheLoginServerNoLongerKnows(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.m.cfg.Targets = func(string) []Upstream { return []Upstream{up} }
	e.as.grantedScope = "read gone extra"
	e.as.scopes = []string{"read", "write", "extra"}
	e.login(t, up)
	id, err := e.m.Relogin(e.onlyLogin(t).ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, scopes := e.startScopes(t, id); !slices.Equal(scopes, []string{"read", "write", "extra"}) {
		t.Fatalf("scopes %v", scopes)
	}
}

func TestReloginKeepsAFixedScope(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	up.Scope = "read"
	e.m.cfg.Targets = func(string) []Upstream { return []Upstream{up} }
	e.as.grantedScope = "read write"
	e.login(t, up)
	id, err := e.m.Relogin(e.onlyLogin(t).ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, scopes := e.startScopes(t, id); !slices.Equal(scopes, []string{"read"}) {
		t.Fatalf("scopes %v", scopes)
	}
}

func TestReloginTarget(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	up.ClientID, up.ClientSecret = "by-hand", "s3cret"
	e.login(t, up)
	l := e.onlyLogin(t)
	if l.Name != "docs" {
		t.Fatalf("name without a definition %q", l.Name)
	}
	if _, err := e.m.Relogin(l.ID); !errors.Is(err, ErrNoDefinition) {
		t.Fatalf("without the definition that holds the client: %v", err)
	}
	other := e.up()
	other.Name = "other"
	e.m.cfg.Targets = func(resource string) []Upstream {
		if resource != up.URL {
			t.Errorf("asked for %q", resource)
		}
		return []Upstream{other, up}
	}
	if got := e.onlyLogin(t).Name; got != "docs" {
		t.Fatalf("name %q, want the definition whose client made the login", got)
	}
	id, err := e.m.Relogin(l.ID)
	if err != nil {
		t.Fatal(err)
	}
	authURL, cookie, _ := e.startScopes(t, id)
	if !strings.Contains(authURL, "client_id=by-hand") {
		t.Fatalf("client of %s", authURL)
	}
	e.finish(t, authURL, cookie)
	for _, bad := range []string{"", "x", strings.Repeat("0", 32), up.URL} {
		if _, err := e.m.Relogin(bad); !errors.Is(err, ErrNoGrant) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}

func TestLoginsHideSecretPartsOfTheURL(t *testing.T) {
	e := newEnv(t)
	if err := e.store.PutOAuthToken(session.OAuthToken{Resource: "https://user:pw@mcp.example.com/mcp?key=s3cret#f", Issuer: "https://as.example.com", ClientID: "c", AccessToken: "at-secret", RefreshToken: "rt-secret"}); err != nil {
		t.Fatal(err)
	}
	if l := e.onlyLogin(t); l.Server != "https://mcp.example.com/mcp" || l.Name != "mcp" {
		t.Fatalf("login %+v", l)
	}
}

func TestARefreshInFlightDoesNotOverwriteANewLogin(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.m.cfg.Targets = func(string) []Upstream { return []Upstream{up} }
	e.login(t, up)
	id, err := e.m.Relogin(e.onlyLogin(t).ID)
	if err != nil {
		t.Fatal(err)
	}
	authURL, cookie, _ := e.startScopes(t, id)
	state, code := e.as.authorize(t, authURL)

	l := e.m.lockFor(up.URL)
	l.Lock()
	refreshing := e.storedToken(t)
	refreshing.AccessToken = "refreshed-old-login"
	done := make(chan error, 1)
	go func() {
		_, err := e.m.Callback(context.Background(), url.Values{"state": {state}, "code": {code}, "iss": {e.as.url()}}, cookie)
		done <- err
	}()
	select {
	case err := <-done:
		l.Unlock()
		t.Fatalf("the login was stored in the middle of a refresh: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := e.store.PutOAuthToken(refreshing); err != nil {
		t.Fatal(err)
	}
	l.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := e.storedToken(t); got.AccessToken == refreshing.AccessToken {
		t.Fatal("the refreshed old login replaced the new one")
	}
}

func TestMissingScopeAsksForALoginWithMoreScopes(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.as.scopes = []string{"read", "write", "dns.write", "kv.read"}
	e.login(t, up)
	used := e.storedToken(t).AccessToken
	ctx := context.Background()

	err := e.m.InsufficientScope(ctx, up, used, e.scopeChallenge("read dns.write"))
	if neededKind(t, err) != actions.OAuthScope || strings.Contains(err.Error(), "dns.write") {
		t.Fatalf("err %v", err)
	}
	if got := e.storedToken(t); got.AccessToken != used {
		t.Fatal("the login was dropped")
	}
	open := e.acts.Open()
	if len(open) != 1 {
		t.Fatalf("actions %+v", open)
	}
	id := open[0].ID
	if err := e.m.InsufficientScope(ctx, up, used, e.scopeChallenge("kv.read")); neededKind(t, err) != actions.OAuthScope {
		t.Fatalf("err %v", err)
	}
	if n := len(e.acts.Open()); n != 1 {
		t.Fatalf("%d actions for one upstream", n)
	}
	if got := e.m.MissingScopes(id); !slices.Equal(got, []string{"dns.write", "kv.read"}) {
		t.Fatalf("missing scopes %v", got)
	}
	e.as.grantedScope = "read write"
	authURL, cookie, scopes := e.startScopes(t, id)
	if !slices.Equal(scopes, []string{"read", "write", "dns.write", "kv.read"}) {
		t.Fatalf("scopes %v", scopes)
	}
	e.finish(t, authURL, cookie)
	if got := e.m.MissingScopes(id); got != nil {
		t.Fatalf("missing scopes after the login %v", got)
	}

	used = e.storedToken(t).AccessToken
	err = e.m.InsufficientScope(ctx, up, used, e.scopeChallenge("read dns.write"))
	if err == nil || errors.As(err, new(*actions.NeededError)) || !strings.Contains(err.Error(), "log in again") {
		t.Fatalf("a scope the user just declined was asked for again: %v", err)
	}
	if n := len(e.acts.Open()); n != 0 {
		t.Fatalf("%d actions after a declined scope", n)
	}
}

func TestAnotherDefinitionDoesNotTakeOverAnOpenRelogin(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	up.ClientID, up.ClientSecret = "by-hand", "s3cret"
	e.m.cfg.Targets = func(string) []Upstream { return []Upstream{up} }
	e.as.scopes = []string{"read", "write", "dns.write"}
	e.login(t, up)
	id, err := e.m.Relogin(e.onlyLogin(t).ID)
	if err != nil {
		t.Fatal(err)
	}
	other := e.up()
	other.Name = "other"
	if err := e.m.InsufficientScope(context.Background(), other, e.storedToken(t).AccessToken, e.scopeChallenge("dns.write")); !errors.As(err, new(*actions.NeededError)) {
		t.Fatalf("err %v", err)
	}
	authURL, _, scopes := e.startScopes(t, id)
	if !strings.Contains(authURL, "client_id=by-hand") || !slices.Contains(scopes, "dns.write") {
		t.Fatalf("%s", authURL)
	}
}

func TestMissingScopeRefusals(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.login(t, up)
	used := e.storedToken(t).AccessToken
	ctx := context.Background()
	notOAuth := func(err error) bool {
		n, ok := errors.AsType[interface {
			error
			NotOAuth() bool
		}](err)
		return ok && n.NotOAuth()
	}
	for name, h := range map[string]string{
		"no challenge": "", "another scheme": `Basic realm="x"`, "another error": `Bearer error="invalid_token", scope="dns.write"`, "no error": `Bearer scope="dns.write"`,
	} {
		if err := e.m.InsufficientScope(ctx, up, used, h); !notOAuth(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := e.m.InsufficientScope(ctx, up, "", e.scopeChallenge("dns.write")); !notOAuth(err) {
		t.Errorf("a request without a login: %v", err)
	}
	fixed := up
	fixed.Scope = "read"
	for name, tc := range map[string]struct {
		up   Upstream
		used string
		h    string
		want string
	}{
		"older token":   {up, "older", e.scopeChallenge("dns.write"), "retry"},
		"fixed scope":   {fixed, used, e.scopeChallenge("dns.write"), "definition"},
		"no scope":      {up, used, `Bearer error="insufficient_scope"`, "log in again"},
		"invalid scope": {up, used, e.scopeChallenge("dns.write \\\"x\\\" \x01"), "log in again"},
		"endless scope": {up, used, e.scopeChallenge(strings.Repeat("a", maxScope+1)), "log in again"},
	} {
		err := e.m.InsufficientScope(ctx, tc.up, tc.used, tc.h)
		if err == nil || notOAuth(err) || errors.As(err, new(*actions.NeededError)) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(e.acts.Open()); n != 0 {
		t.Fatalf("%d actions", n)
	}
}
