package oauth

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
)

func configure(e *env, c Client) {
	e.m.cfg.Clients = func(resource string) (Client, bool) {
		return c, resource == e.up().URL
	}
}

func assertPostSecret(t *testing.T, e *env, grant string) {
	t.Helper()
	e.as.mu.Lock()
	defer e.as.mu.Unlock()
	f := e.as.lastToken
	if f.Get("grant_type") != grant || f.Get("client_id") != "cfg-id" || f.Get("client_secret") != "cfg-secret" || e.as.lastAuthHeader != "" {
		t.Fatalf("token request %v, authorization %q", f, e.as.lastAuthHeader)
	}
}

func TestConfiguredClientLogsInAndRefreshes(t *testing.T) {
	e := newEnv(t)
	configure(e, Client{ID: "cfg-id", Secret: "cfg-secret", Scope: "repo workflow"})
	up := e.up()
	if _, err := e.m.Unauthorized(context.Background(), up, "", e.challenge()); neededKind(t, err) != actions.OAuthLogin {
		t.Fatal("no login needed")
	}
	authURL, cookie, err := e.m.Start(context.Background(), e.loginAction(t))
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	if q := u.Query(); q.Get("client_id") != "cfg-id" || q.Get("scope") != "repo workflow" || strings.Contains(authURL, "cfg-secret") {
		t.Fatalf("auth url %s", authURL)
	}
	state, code := e.as.authorize(t, authURL)
	if _, err := e.m.Callback(context.Background(), url.Values{"state": {state}, "code": {code}, "iss": {e.as.url()}}, cookie); err != nil {
		t.Fatal(err)
	}
	assertPostSecret(t, e, "authorization_code")
	e.now = e.now.Add(2 * time.Hour)
	if tok, err := e.m.Token(context.Background(), up); err != nil || tok == "" {
		t.Fatalf("refresh: %q %v", tok, err)
	}
	assertPostSecret(t, e, "refresh_token")
	for _, r := range e.audit.recs {
		for k, v := range r.Facts {
			if strings.Contains(v, "cfg-secret") {
				t.Fatalf("secret in audit fact %s", k)
			}
		}
	}
}

func TestConfiguredClientBeatsTheDefinition(t *testing.T) {
	e := newEnv(t)
	configure(e, Client{ID: "cfg-id", Secret: "cfg-secret"})
	up := e.up()
	up.ClientID, up.ClientSecret = "def-id", "def-secret"
	e.login(t, up)
	assertPostSecret(t, e, "authorization_code")
}

func TestConfiguredClientLoginCanBeRenewedWithoutADefinition(t *testing.T) {
	e := newEnv(t)
	configure(e, Client{ID: "cfg-id", Secret: "cfg-secret"})
	e.login(t, e.up())
	logins, err := e.m.Logins()
	if err != nil || len(logins) != 1 {
		t.Fatalf("logins %v %v", logins, err)
	}
	if _, err := e.m.Relogin(logins[0].ID); err != nil {
		t.Fatal(err)
	}
}

func TestCommaSeparatedScopesAreSplit(t *testing.T) {
	e := newEnv(t)
	e.as.grantedScope = "read,write"
	e.login(t, e.up())
	got, _, err := e.store.OAuthToken(e.up().URL)
	if err != nil || got.Scope != "read write" {
		t.Fatalf("scope %q %v", got.Scope, err)
	}
}

func TestGrantedScopesSurviveAServerThatListsOnlyProtocolScopes(t *testing.T) {
	e := newEnv(t)
	e.as.scopes = []string{"offline_access"}
	e.as.grantedScope = "read write workflow"
	e.login(t, e.up())
	logins, err := e.m.Logins()
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.m.Relogin(logins[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, scopes := e.startScopes(t, id); !slices.Contains(scopes, "workflow") {
		t.Fatalf("scopes %v lost a granted one", scopes)
	}
}

func TestTokenErrorWithStatus200(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	e.login(t, up)
	e.as.mu.Lock()
	e.as.refreshErr, e.as.errorStatus = "bad_refresh_token", 200
	e.as.mu.Unlock()
	e.now = e.now.Add(2 * time.Hour)
	if _, err := e.m.Token(context.Background(), up); neededKind(t, err) != actions.OAuthLogin {
		t.Fatalf("err %v", err)
	}
}

func TestConfiguredClientIgnoresTheDefinitionScope(t *testing.T) {
	e := newEnv(t)
	configure(e, Client{ID: "cfg-id", Secret: "cfg-secret"})
	up := e.up()
	up.Scope = "delete_repo"
	e.login(t, up)
	got, _, err := e.store.OAuthToken(up.URL)
	if err != nil || got.RequestedScope != "read write" {
		t.Fatalf("requested %q %v", got.RequestedScope, err)
	}
}

func TestRevokeAuthenticatesTheConfiguredClient(t *testing.T) {
	e := newEnv(t)
	configure(e, Client{ID: "cfg-id", Secret: "cfg-secret"})
	e.login(t, e.up())
	if ok, err := e.m.Revoke(context.Background(), e.up().URL); err != nil || !ok {
		t.Fatalf("revoke %v %v", ok, err)
	}
	e.as.mu.Lock()
	defer e.as.mu.Unlock()
	if e.as.revokeForm.Get("client_id") != "cfg-id" || e.as.revokeForm.Get("client_secret") != "cfg-secret" {
		t.Fatalf("revoke request %v", e.as.revokeForm)
	}
}
