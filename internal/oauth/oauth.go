package oauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
	"github.com/cwrau/gatekeeper-mcp/internal/urlkey"
)

const (
	ClientDocumentPath = "/oauth/client.json"
	CallbackPath       = "/oauth/callback"

	FlowTTL = 10 * time.Minute

	clientName     = "gatekeeper"
	maxBody        = 64 << 10
	httpTimeout    = 10 * time.Second
	refreshMargin  = 60 * time.Second
	maxFlows       = 64
	maxPending     = 256
	maxErrorCodeLn = 64
)

var (
	ErrNoGrant          = errors.New("no OAuth login stored for this upstream")
	ErrNoLogin          = errors.New("this login request is not open any more; retry the tool call to get a new one")
	ErrFlow             = errors.New("this login is not valid any more; start it again from the action page")
	ErrNoClient         = errors.New("the login server supports neither client documents with the iss parameter nor dynamic registration: set oauth.client_id (and oauth.client_secret if needed) in the upstream definition")
	errNotOAuth   error = notOAuthError{}
	errUnreliable       = errors.New("the login server could not be reached")
	errStore            = errors.New("the OAuth login store failed")
)

func storeFailed(err error) error {
	slog.Error("OAuth login store failed", "error", err)
	return errStore
}

type Result struct {
	Name           string
	Scope          string
	RequestedScope string
}

type notOAuthError struct{}

func (notOAuthError) Error() string  { return "the upstream does not ask for an OAuth login" }
func (notOAuthError) NotOAuth() bool { return true }

type Upstream = upstream.OAuthTarget

type Store interface {
	OAuthToken(resource string) (session.OAuthToken, bool, error)
	OAuthTokens() ([]session.OAuthToken, error)
	PutOAuthToken(session.OAuthToken) error
	DeleteOAuthToken(resource string) (bool, error)
	OAuthNames() (map[string]string, error)
	BindOAuthName(resource, name string) error
	UnbindOAuthName(resource string) (bool, error)
	OAuthClient(issuer, redirectURI string) (session.OAuthClient, bool, error)
	PutOAuthClient(session.OAuthClient) error
}

type Actions interface {
	Raise(actions.Request) (actions.Action, bool, error)
	Close(id string, o actions.Outcome) bool
	Lookup(id string) (actions.Action, bool)
}

type Auditor interface {
	Write(audit.Record) error
}

type Config struct {
	Origin     string
	Store      Store
	Actions    Actions
	Audit      Auditor
	HTTPClient *http.Client
	Now        func() time.Time
	OnLogin    func(resource string)
	Targets    func(resource string) []Upstream
	Clients    func(resource string) (Client, bool)
	MayUse     func(url, name string) bool
	Aliases    map[string]string
}

type Manager struct {
	cfg      Config
	origin   string
	host     string
	clientID string
	redirect string
	hc       *http.Client

	mu      sync.Mutex
	pending map[string]pendingLogin
	revoked map[string]int
	flows   map[string]*flow
	hints   map[string]challenge
	docActs map[string]string
	locks   map[string]*sync.Mutex
}

type challenge struct {
	metadata string
	scope    string
	err      string
}

type flow struct {
	up          Upstream
	revocations int
	actionID    string
	cookie      string
	verifier    string
	issuer      string
	meta        asMeta
	client      client
	resource    string
	scope       string
	expires     time.Time
}

type client struct {
	id     string
	secret string
	method string
	doc    bool
}

func New(cfg Config) (*Manager, error) {
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("OAuth logins need web.origin to be a bare https origin")
	}
	origin := "https://" + u.Host
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	hc := &http.Client{}
	if cfg.HTTPClient != nil {
		c := *cfg.HTTPClient
		hc = &c
	}
	if hc.Timeout == 0 {
		hc.Timeout = httpTimeout
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Manager{
		cfg: cfg, origin: origin, host: u.Hostname(), clientID: origin + ClientDocumentPath, redirect: origin + CallbackPath, hc: hc,
		pending: map[string]pendingLogin{}, revoked: map[string]int{}, flows: map[string]*flow{}, hints: map[string]challenge{}, docActs: map[string]string{}, locks: map[string]*sync.Mutex{},
	}, nil
}

func (m *Manager) clientMetadata() map[string]any {
	return map[string]any{
		"client_name":                clientName,
		"client_uri":                 m.origin,
		"redirect_uris":              []string{m.redirect},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	}
}

func (m *Manager) ClientDocument() []byte {
	doc := m.clientMetadata()
	doc["client_id"] = m.clientID
	b, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return b
}

func randomString() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func dedupKey(prefix, resource string) string {
	sum := sha256.Sum256([]byte(resource))
	return prefix + hex.EncodeToString(sum[:16])
}

func (m *Manager) lockFor(resource string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	resource = urlkey.Of(resource)
	l := m.locks[resource]
	if l == nil {
		l = &sync.Mutex{}
		m.locks[resource] = l
	}
	return l
}

func (m *Manager) needLogin(up Upstream) error {
	a, err := m.raise(actions.OAuthLogin, up, nil)
	if err != nil {
		return fmt.Errorf("upstream %s needs a login, but the user could not be asked", up.Name)
	}
	return a.Needed()
}

func (m *Manager) trimPendingLocked() {
	for len(m.pending) >= maxPending {
		for id := range m.pending {
			delete(m.pending, id)
			break
		}
	}
}

func (m *Manager) clientDocUnreachable(up Upstream) error {
	a, _, err := m.cfg.Actions.Raise(actions.Request{Kind: actions.OAuthClientDoc, Name: up.Name, Host: m.host, DedupKey: dedupKey("oauth-doc:", up.URL)})
	if err != nil {
		slog.Warn("OAuth client document action could not be raised", "upstream", up.Name, "error", err)
		return fmt.Errorf("the login server of upstream %s could not fetch gatekeeper's client document: is %s reachable from the internet?", up.Name, m.host)
	}
	m.mu.Lock()
	m.docActs[up.URL] = a.ID
	m.mu.Unlock()
	return a.Needed()
}

func (m *Manager) clearDocAction(resource string) {
	m.mu.Lock()
	id, ok := m.docActs[resource]
	delete(m.docActs, resource)
	m.mu.Unlock()
	if ok {
		m.cfg.Actions.Close(id, actions.Done)
	}
}

func (m *Manager) valid(t session.OAuthToken) bool {
	return t.ExpiresAt.IsZero() || m.cfg.Now().Add(refreshMargin).Before(t.ExpiresAt)
}

func (m *Manager) Token(ctx context.Context, up Upstream) (string, error) {
	t, ok, err := m.cfg.Store.OAuthToken(up.URL)
	if err != nil {
		return "", storeFailed(err)
	}
	if err := m.mayUse(up); err != nil {
		return "", err
	}
	if !ok {
		if up.Required {
			return m.refresh(ctx, up, "")
		}
		return "", nil
	}
	if m.valid(t) {
		return t.AccessToken, nil
	}
	return m.refresh(ctx, up, t.AccessToken)
}

func (m *Manager) Unauthorized(ctx context.Context, up Upstream, used, wwwAuthenticate string) (string, error) {
	ch, ok := parseChallenge(wwwAuthenticate)
	if !ok {
		return "", errNotOAuth
	}
	m.mu.Lock()
	m.hints[up.URL] = ch
	m.mu.Unlock()
	return m.refresh(ctx, up, used)
}

func (m *Manager) Rejected(_ context.Context, up Upstream, used string) error {
	l := m.lockFor(up.URL)
	l.Lock()
	defer l.Unlock()
	t, ok, err := m.cfg.Store.OAuthToken(up.URL)
	if err != nil {
		return storeFailed(err)
	}
	if err := m.mayUse(up); err != nil {
		return err
	}
	if ok && t.AccessToken != used {
		return upstream.ErrLoginChanged
	}
	if ok {
		slog.Info("upstream refused a fresh OAuth token; a new login is needed", "upstream", up.Name)
		if err := m.dropLogin(up.URL); err != nil {
			return err
		}
	}
	return m.needLogin(up)
}

func (m *Manager) dropLogin(resource string) error {
	if _, err := m.cfg.Store.DeleteOAuthToken(resource); err != nil {
		return storeFailed(err)
	}
	return nil
}

func (m *Manager) refresh(ctx context.Context, up Upstream, used string) (string, error) {
	l := m.lockFor(up.URL)
	l.Lock()
	defer l.Unlock()
	t, ok, err := m.cfg.Store.OAuthToken(up.URL)
	if err != nil {
		return "", storeFailed(err)
	}
	if err := m.mayUse(up); err != nil {
		return "", err
	}
	if !ok {
		return "", m.needLogin(up)
	}
	if t.AccessToken != used && m.valid(t) {
		return t.AccessToken, nil
	}
	if t.RefreshToken == "" {
		if err := m.dropLogin(up.URL); err != nil {
			return "", err
		}
		return "", m.needLogin(up)
	}
	meta, err := m.authServer(ctx, t.Issuer)
	if err != nil {
		return "", fmt.Errorf("upstream %s: refreshing the login failed: %w", up.Name, err)
	}
	cl, err := m.clientForToken(up, t, meta)
	if errors.Is(err, errStore) {
		return "", err
	}
	if err != nil {
		if derr := m.dropLogin(up.URL); derr != nil {
			return "", derr
		}
		return "", m.needLogin(up)
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {t.RefreshToken}, "resource": {up.URL}}
	resp, oerr, err := m.tokenRequest(ctx, meta.TokenEndpoint, cl, form)
	if err != nil {
		return "", fmt.Errorf("upstream %s: refreshing the login failed: %w", up.Name, err)
	}
	if oerr != "" {
		if oerr != "invalid_grant" && cl.doc && !m.selfCheck(ctx) {
			slog.Warn("OAuth refresh failed and gatekeeper's client document is unreachable", "upstream", up.Name, "oauth_error", oerr)
			return "", m.clientDocUnreachable(up)
		}
		slog.Info("OAuth refresh refused; a new login is needed", "upstream", up.Name, "oauth_error", oerr)
		if err := m.dropLogin(up.URL); err != nil {
			return "", err
		}
		return "", m.needLogin(up)
	}
	next := t
	next.AccessToken = resp.AccessToken
	if resp.RefreshToken != "" {
		next.RefreshToken = resp.RefreshToken
	}
	if resp.Scope != "" {
		next.Scope = resp.Scope
	}
	next.ExpiresAt = m.expiry(resp.ExpiresIn)
	if err := m.cfg.Store.PutOAuthToken(next); err != nil {
		return "", storeFailed(err)
	}
	m.clearDocAction(up.URL)
	return next.AccessToken, nil
}

func (m *Manager) expiry(seconds int64) time.Time {
	if seconds <= 0 {
		return time.Time{}
	}
	return m.cfg.Now().Add(time.Duration(min(seconds, 10*365*24*3600)) * time.Second)
}

func (m *Manager) selfCheck(ctx context.Context) bool {
	var doc struct {
		ClientID string `json:"client_id"`
	}
	if err := m.getJSON(ctx, m.clientID, &doc); err != nil {
		return false
	}
	return doc.ClientID == m.clientID
}

func (m *Manager) IsLogin(id string) bool {
	m.mu.Lock()
	_, ok := m.pending[id]
	m.mu.Unlock()
	if !ok {
		return false
	}
	_, open := m.cfg.Actions.Lookup(id)
	return open
}

func (m *Manager) Start(ctx context.Context, actionID string) (authURL, cookie string, err error) {
	m.mu.Lock()
	p, ok := m.pending[actionID]
	up := p.up
	hint := m.hints[up.URL]
	revocations := m.revoked[urlkey.Of(up.URL)]
	m.mu.Unlock()
	if !ok {
		return "", "", ErrNoLogin
	}
	if _, open := m.cfg.Actions.Lookup(actionID); !open {
		return "", "", ErrNoLogin
	}
	prm, err := m.protectedResource(ctx, up, hint)
	if err != nil {
		return "", "", err
	}
	issuer := prm.AuthorizationServers[0]
	meta, err := m.authServer(ctx, issuer)
	if err != nil {
		return "", "", err
	}
	cl, err := m.clientFor(ctx, up, issuer, meta)
	if err != nil {
		return "", "", err
	}
	scope, err := m.loginScope(p, hint, prm, meta)
	if err != nil {
		return "", "", err
	}
	f := &flow{
		up: up, revocations: revocations, actionID: actionID, cookie: randomString(), verifier: randomString(), issuer: issuer, meta: meta,
		client: cl, resource: prm.Resource, scope: scope, expires: m.cfg.Now().Add(FlowTTL),
	}
	sum := sha256.Sum256([]byte(f.verifier))
	state := randomString()
	au, err := url.Parse(meta.AuthorizationEndpoint)
	if err != nil {
		return "", "", errors.New("the login server's authorization endpoint is invalid")
	}
	q := au.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cl.id)
	q.Set("redirect_uri", m.redirect)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	q.Set("resource", prm.Resource)
	if scope != "" {
		q.Set("scope", scope)
	}
	au.RawQuery = q.Encode()
	m.mu.Lock()
	now := m.cfg.Now()
	for s, old := range m.flows {
		if !now.Before(old.expires) {
			delete(m.flows, s)
		}
	}
	if len(m.flows) >= maxFlows {
		m.mu.Unlock()
		return "", "", errors.New("too many logins in progress; finish or wait for the others")
	}
	m.flows[state] = f
	m.mu.Unlock()
	return au.String(), f.cookie, nil
}

func (m *Manager) Callback(ctx context.Context, query url.Values, cookie string) (Result, error) {
	state := query.Get("state")
	m.mu.Lock()
	f := m.flows[state]
	delete(m.flows, state)
	m.mu.Unlock()
	if f == nil || state == "" || !m.cfg.Now().Before(f.expires) || cookie == "" ||
		subtle.ConstantTimeCompare([]byte(cookie), []byte(f.cookie)) != 1 {
		return Result{}, ErrFlow
	}
	res, err := m.finish(ctx, f, query)
	m.record(f, res, err)
	if err == nil && m.cfg.OnLogin != nil {
		m.cfg.OnLogin(f.up.URL)
	}
	return res, err
}

func (m *Manager) finish(ctx context.Context, f *flow, query url.Values) (Result, error) {
	if iss := query.Get("iss"); iss != "" || f.meta.IssParameterSupported || f.client.doc {
		if iss != f.issuer {
			return Result{}, errors.New("the login answer came from another login server")
		}
	}
	if e := query.Get("error"); e != "" {
		if e == "access_denied" {
			m.Deny(f.actionID)
		}
		return Result{}, fmt.Errorf("the login server refused the login: %s", errorCode(e))
	}
	code := query.Get("code")
	if code == "" {
		return Result{}, errors.New("the login answer has no code")
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {m.redirect},
		"code_verifier": {f.verifier}, "resource": {f.resource},
	}
	resp, oerr, err := m.tokenRequest(ctx, f.meta.TokenEndpoint, f.client, form)
	if err != nil {
		return Result{}, err
	}
	if oerr != "" {
		return Result{}, fmt.Errorf("the login server refused the code: %s", oerr)
	}
	granted := resp.Scope
	if granted == "" {
		granted = f.scope
	}
	t := session.OAuthToken{
		Resource: f.up.URL, Issuer: f.issuer, ClientID: f.client.id, AccessToken: resp.AccessToken, RefreshToken: resp.RefreshToken,
		Scope: granted, RequestedScope: f.scope, ExpiresAt: m.expiry(resp.ExpiresIn),
	}
	if err := m.storeLogin(f, t); err != nil {
		return Result{}, err
	}
	m.clearDocAction(f.up.URL)
	if granted != f.scope {
		slog.Info("OAuth login granted another scope than requested", "upstream", f.up.Name, "granted", granted, "requested", f.scope)
	}
	return Result{Name: f.up.Name, Scope: granted, RequestedScope: f.scope}, nil
}

func (m *Manager) storeLogin(f *flow, t session.OAuthToken) error {
	l := m.lockFor(t.Resource)
	l.Lock()
	defer l.Unlock()
	if m.revocations(t.Resource) != f.revocations {
		return errors.New("the login was revoked while this one was in progress")
	}
	if err := m.mayUse(f.up); err != nil {
		return err
	}
	if err := m.cfg.Store.BindOAuthName(t.Resource, f.up.Name); err != nil {
		return storeFailed(err)
	}
	if err := m.cfg.Store.PutOAuthToken(t); err != nil {
		return storeFailed(err)
	}
	m.cfg.Actions.Close(f.actionID, actions.Done)
	m.mu.Lock()
	delete(m.pending, f.actionID)
	m.mu.Unlock()
	return nil
}

func (m *Manager) record(f *flow, res Result, err error) {
	if m.cfg.Audit == nil {
		return
	}
	facts := map[string]string{"issuer": f.issuer, "client_id": f.client.id, "requested_scope": f.scope}
	if res.Scope != "" {
		facts["scope"] = res.Scope
	}
	r := audit.Record{Time: m.cfg.Now(), Phase: "oauth_login", Tool: "mcp:" + f.up.Name, Decision: "done", Facts: facts}
	if err != nil {
		r.Decision, r.Error = "failed", err.Error()
	}
	if werr := m.cfg.Audit.Write(r); werr != nil {
		slog.Warn("OAuth login audit write failed", "error", werr)
	}
}

func errorCode(s string) string {
	if len(s) > maxErrorCodeLn {
		return "unknown error"
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && c != '_' {
			return "unknown error"
		}
	}
	return s
}

type Grant struct {
	Resource       string
	Issuer         string
	ClientID       string
	Scope          string
	RequestedScope string
	Refreshable    bool
	ExpiresAt      time.Time
	UpdatedAt      time.Time
}

func (m *Manager) List() ([]Grant, error) {
	ts, err := m.cfg.Store.OAuthTokens()
	if err != nil {
		return nil, storeFailed(err)
	}
	out := make([]Grant, 0, len(ts))
	for _, t := range ts {
		out = append(out, Grant{
			Resource: m.shown(t.Resource), Issuer: t.Issuer, ClientID: t.ClientID, Scope: t.Scope, RequestedScope: t.RequestedScope,
			Refreshable: t.RefreshToken != "", ExpiresAt: t.ExpiresAt, UpdatedAt: t.UpdatedAt,
		})
	}
	return out, nil
}

func (m *Manager) Revoke(ctx context.Context, resource string) (atServer bool, err error) {
	resource = m.actual(resource)
	l := m.lockFor(resource)
	l.Lock()
	defer l.Unlock()
	m.dropPending(resource)
	unbound, err := m.cfg.Store.UnbindOAuthName(resource)
	if err != nil {
		return false, storeFailed(err)
	}
	t, ok, err := m.cfg.Store.OAuthToken(resource)
	if err != nil {
		return false, storeFailed(err)
	}
	if !ok && unbound {
		return false, nil
	}
	if !ok {
		return false, ErrNoGrant
	}
	atServer = m.revokeAtServer(ctx, t)
	return atServer, m.dropLogin(resource)
}

func (m *Manager) revokeAtServer(ctx context.Context, t session.OAuthToken) bool {
	meta, err := m.authServer(ctx, t.Issuer)
	if err != nil || meta.RevocationEndpoint == "" {
		return false
	}
	cl := client{id: t.ClientID, method: "none"}
	c, ok, err := m.cfg.Store.OAuthClient(t.Issuer, m.redirect)
	if err != nil {
		slog.Warn("OAuth revoke: the registered client could not be read", "error", err)
	} else if ok && c.ClientID == t.ClientID {
		cl = storedClient(c)
	}
	if up, configured := m.withClient(Upstream{URL: t.Resource}); configured && up.ClientID == t.ClientID {
		cl = m.definedClient(up, meta)
	}
	allOK := true
	for _, tok := range []struct{ v, hint string }{{t.RefreshToken, "refresh_token"}, {t.AccessToken, "access_token"}} {
		if tok.v == "" {
			continue
		}
		req, err := m.formRequest(ctx, meta.RevocationEndpoint, cl, url.Values{"token": {tok.v}, "token_type_hint": {tok.hint}})
		if err != nil {
			return false
		}
		resp, err := m.hc.Do(req)
		if err != nil {
			allOK = false
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			allOK = false
		}
	}
	return allOK
}

type prmDoc struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
}

type asMeta struct {
	Issuer                   string   `json:"issuer"`
	AuthorizationEndpoint    string   `json:"authorization_endpoint"`
	TokenEndpoint            string   `json:"token_endpoint"`
	RegistrationEndpoint     string   `json:"registration_endpoint"`
	RevocationEndpoint       string   `json:"revocation_endpoint"`
	CodeChallengeMethods     []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	ClientIDMetadataDocument bool     `json:"client_id_metadata_document_supported"`
	IssParameterSupported    bool     `json:"authorization_response_iss_parameter_supported"`
	ScopesSupported          []string `json:"scopes_supported"`
}

func httpsURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == ""
}

func sameResource(a, b string) bool {
	return strings.TrimSuffix(a, "/") == strings.TrimSuffix(b, "/")
}

func (m *Manager) protectedResource(ctx context.Context, up Upstream, hint challenge) (prmDoc, error) {
	var candidates []string
	if hint.metadata != "" {
		candidates = append(candidates, hint.metadata)
	}
	u, err := url.Parse(up.URL)
	if err != nil {
		return prmDoc{}, errors.New("the upstream URL is invalid")
	}
	base := u.Scheme + "://" + u.Host + "/.well-known/oauth-protected-resource"
	if p := strings.TrimSuffix(u.EscapedPath(), "/"); p != "" {
		candidates = append(candidates, base+p)
	}
	candidates = append(candidates, base)
	for _, c := range candidates {
		var doc prmDoc
		if err := m.getJSON(ctx, c, &doc); err != nil {
			if errors.Is(err, errUnreliable) {
				return prmDoc{}, errors.New("the upstream's resource metadata could not be reached")
			}
			continue
		}
		if !sameResource(doc.Resource, up.URL) {
			return prmDoc{}, errors.New("the upstream's resource metadata names another resource")
		}
		if len(doc.AuthorizationServers) == 0 || !httpsURL(doc.AuthorizationServers[0]) {
			return prmDoc{}, errors.New("the upstream's resource metadata names no https login server")
		}
		return doc, nil
	}
	return prmDoc{}, errors.New("the upstream publishes no OAuth resource metadata")
}

func (m *Manager) authServer(ctx context.Context, issuer string) (asMeta, error) {
	u, err := url.Parse(issuer)
	if err != nil || !httpsURL(issuer) || u.RawQuery != "" {
		return asMeta{}, errors.New("the login server URL is invalid")
	}
	root := "https://" + u.Host
	p := strings.TrimSuffix(u.EscapedPath(), "/")
	candidates := []string{root + "/.well-known/oauth-authorization-server" + p, root + "/.well-known/openid-configuration" + p}
	if p != "" {
		candidates = append(candidates, root+p+"/.well-known/openid-configuration")
	}
	for _, c := range candidates {
		var meta asMeta
		if err := m.getJSON(ctx, c, &meta); err != nil {
			if errors.Is(err, errUnreliable) {
				return asMeta{}, err
			}
			continue
		}
		if meta.Issuer != issuer {
			return asMeta{}, errors.New("the login server's metadata names another issuer")
		}
		if !slices.Contains(meta.CodeChallengeMethods, "S256") {
			return asMeta{}, errors.New("the login server does not support PKCE with S256")
		}
		for _, e := range []string{meta.AuthorizationEndpoint, meta.TokenEndpoint} {
			if !httpsURL(e) {
				return asMeta{}, errors.New("the login server's endpoints are not https")
			}
		}
		for _, e := range []string{meta.RegistrationEndpoint, meta.RevocationEndpoint} {
			if e != "" && !httpsURL(e) {
				return asMeta{}, errors.New("the login server's endpoints are not https")
			}
		}
		return meta, nil
	}
	return asMeta{}, errors.New("the login server publishes no metadata")
}

func secretMethod(meta asMeta) string {
	if len(meta.TokenEndpointAuthMethods) == 0 || slices.Contains(meta.TokenEndpointAuthMethods, "client_secret_basic") {
		return "client_secret_basic"
	}
	return "client_secret_post"
}

func storedClient(c session.OAuthClient) client {
	return client{id: c.ClientID, secret: c.ClientSecret, method: c.AuthMethod}
}

func (m *Manager) documentClient() client {
	return client{id: m.clientID, method: "none", doc: true}
}

func (m *Manager) clientFor(ctx context.Context, up Upstream, issuer string, meta asMeta) (client, error) {
	up, _ = m.withClient(up)
	if up.ClientID != "" {
		return m.definedClient(up, meta), nil
	}
	if meta.ClientIDMetadataDocument && meta.IssParameterSupported {
		return m.documentClient(), nil
	}
	if meta.RegistrationEndpoint == "" {
		return client{}, ErrNoClient
	}
	if c, ok, err := m.cfg.Store.OAuthClient(issuer, m.redirect); err != nil {
		return client{}, storeFailed(err)
	} else if ok {
		return storedClient(c), nil
	}
	return m.register(ctx, issuer, meta)
}

func (m *Manager) register(ctx context.Context, issuer string, meta asMeta) (client, error) {
	body, err := json.Marshal(m.clientMetadata())
	if err != nil {
		return client{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, meta.RegistrationEndpoint, bytes.NewReader(body))
	if err != nil {
		return client{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := m.hc.Do(req)
	if err != nil {
		return client{}, errors.New("registering with the login server failed: it could not be reached")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return client{}, fmt.Errorf("registering with the login server failed: HTTP %d", resp.StatusCode)
	}
	var out struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		AuthMethod   string `json:"token_endpoint_auth_method"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&out); err != nil || out.ClientID == "" {
		return client{}, errors.New("registering with the login server failed: invalid answer")
	}
	c := client{id: out.ClientID, secret: out.ClientSecret, method: out.AuthMethod}
	switch {
	case c.secret == "":
		c.method = "none"
	case c.method != "client_secret_post":
		c.method = "client_secret_basic"
	}
	if err := m.cfg.Store.PutOAuthClient(session.OAuthClient{Issuer: issuer, RedirectURI: m.redirect, ClientID: c.id, ClientSecret: c.secret, AuthMethod: c.method}); err != nil {
		return client{}, storeFailed(err)
	}
	return c, nil
}

func (m *Manager) clientForToken(up Upstream, t session.OAuthToken, meta asMeta) (client, error) {
	up, _ = m.withClient(up)
	switch {
	case up.ClientID != "" && t.ClientID == up.ClientID:
		return m.definedClient(up, meta), nil
	case up.ClientID != "":
		return client{}, errors.New("the definition's client changed")
	case t.ClientID == m.clientID:
		return m.documentClient(), nil
	}
	c, ok, err := m.cfg.Store.OAuthClient(t.Issuer, m.redirect)
	if err != nil {
		return client{}, storeFailed(err)
	}
	if !ok || c.ClientID != t.ClientID {
		return client{}, errors.New("the registered client is gone")
	}
	return storedClient(c), nil
}

type tokenResponse struct {
	AccessToken  string          `json:"access_token"`
	TokenType    string          `json:"token_type"`
	ExpiresIn    json.RawMessage `json:"expires_in"`
	RefreshToken string          `json:"refresh_token"`
	Scope        string          `json:"scope"`
}

type token struct {
	AccessToken  string
	RefreshToken string
	Scope        string
	ExpiresIn    int64
}

func (m *Manager) formRequest(ctx context.Context, endpoint string, cl client, form url.Values) (*http.Request, error) {
	form = cloneValues(form)
	switch cl.method {
	case "client_secret_post":
		form.Set("client_id", cl.id)
		form.Set("client_secret", cl.secret)
	case "client_secret_basic":
	default:
		form.Set("client_id", cl.id)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if cl.method == "client_secret_basic" {
		req.SetBasicAuth(url.QueryEscape(cl.id), url.QueryEscape(cl.secret))
	}
	return req, nil
}

func cloneValues(v url.Values) url.Values {
	out := url.Values{}
	for k, vs := range v {
		out[k] = slices.Clone(vs)
	}
	return out
}

func (m *Manager) tokenRequest(ctx context.Context, endpoint string, cl client, form url.Values) (t token, oauthErr string, err error) {
	req, err := m.formRequest(ctx, endpoint, cl, form)
	if err != nil {
		return token{}, "", err
	}
	resp, err := m.hc.Do(req)
	if err != nil {
		return token{}, "", errUnreliable
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return token{}, "", errUnreliable
	}
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &e) == nil && e.Error != "" {
			return token{}, errorCode(e.Error), nil
		}
		return token{}, "", fmt.Errorf("the login server answered HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return token{}, "", fmt.Errorf("the login server answered HTTP %d", resp.StatusCode)
	}
	var refused struct {
		Error       string `json:"error"`
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(body, &refused) == nil && refused.Error != "" && refused.AccessToken == "" {
		return token{}, errorCode(refused.Error), nil
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" || !strings.EqualFold(tr.TokenType, "bearer") {
		return token{}, "", errors.New("the login server's token answer is invalid")
	}
	out := token{AccessToken: tr.AccessToken, RefreshToken: tr.RefreshToken, Scope: strings.Join(strings.FieldsFunc(tr.Scope, func(r rune) bool { return r == ',' || r == ' ' }), " ")}
	if len(tr.ExpiresIn) > 0 {
		s := strings.Trim(string(tr.ExpiresIn), `"`)
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			out.ExpiresIn = n
		}
	}
	return out, "", nil
}

func (m *Manager) getJSON(ctx context.Context, u string, v any) error {
	if !httpsURL(u) {
		return errors.New("not an https URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := m.hc.Do(req)
	if err != nil {
		return errUnreliable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(v)
}

func parseChallenge(h string) (challenge, bool) {
	var ch challenge
	found := false
	for part := range strings.SplitSeq(splitChallenges(h), "\x00") {
		part = strings.TrimSpace(part)
		scheme, rest, _ := strings.Cut(part, " ")
		if !strings.EqualFold(scheme, "Bearer") {
			continue
		}
		found = true
		for k, v := range authParams(rest) {
			switch strings.ToLower(k) {
			case "resource_metadata":
				if httpsURL(v) {
					ch.metadata = v
				}
			case "scope":
				ch.scope = v
			case "error":
				ch.err = v
			}
		}
		break
	}
	return ch, found
}

func splitChallenges(h string) string {
	var b strings.Builder
	inQuote := false
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c == '"':
			inQuote = !inQuote
		case c == '\\' && inQuote && i+1 < len(h):
			b.WriteByte(c)
			i++
			c = h[i]
		case c == ',' && !inQuote:
			rest := strings.TrimLeft(h[i+1:], " ")
			if tok, _, _ := strings.Cut(rest, " "); tok != "" && !strings.Contains(tok, "=") {
				b.WriteByte(0)
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func authParams(s string) map[string]string {
	out := map[string]string{}
	for len(s) > 0 {
		s = strings.TrimLeft(s, " ,")
		k, rest, ok := strings.Cut(s, "=")
		if !ok {
			break
		}
		k = strings.TrimSpace(k)
		rest = strings.TrimLeft(rest, " ")
		var v string
		if strings.HasPrefix(rest, `"`) {
			var b strings.Builder
			i := 1
			for ; i < len(rest); i++ {
				if rest[i] == '\\' && i+1 < len(rest) {
					i++
					b.WriteByte(rest[i])
					continue
				}
				if rest[i] == '"' {
					break
				}
				b.WriteByte(rest[i])
			}
			v = b.String()
			s = rest[min(i+1, len(rest)):]
		} else {
			v, s, _ = strings.Cut(rest, ",")
			v = strings.TrimSpace(v)
		}
		out[k] = v
	}
	return out
}
