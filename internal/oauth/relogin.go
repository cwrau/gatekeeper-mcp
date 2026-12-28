package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

const maxScope = 16 << 10

var ErrNoDefinition = errors.New("this login was made with a client from an upstream definition that no session has any more; start a session with that definition, then log in again")

type Login struct {
	ID             string
	Name           string
	Server         string
	Issuer         string
	Scope          string
	RequestedScope string
	Refreshable    bool
	ExpiresAt      time.Time
	UpdatedAt      time.Time
}

type pendingLogin struct {
	up      Upstream
	missing []string
}

func loginID(resource string) string {
	sum := sha256.Sum256([]byte(resource))
	return hex.EncodeToString(sum[:16])
}

func ValidLoginID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := range len(id) {
		if c := id[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func displayURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "invalid URL"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String()
}

func (m *Manager) targetFor(t session.OAuthToken) (Upstream, bool) {
	var targets []Upstream
	if m.cfg.Targets != nil {
		targets = m.cfg.Targets(t.Resource)
	}
	for _, id := range []string{t.ClientID, ""} {
		if i := slices.IndexFunc(targets, func(u Upstream) bool { return u.ClientID == id }); i >= 0 {
			return targets[i], true
		}
	}
	if len(targets) > 0 {
		return targets[0], true
	}
	name := m.boundName(t.Resource)
	if name == "" {
		name = actions.NameFor(displayURL(t.Resource), "upstream")
	}
	return Upstream{Name: name, URL: t.Resource}, false
}

func (m *Manager) Logins() ([]Login, error) {
	ts, err := m.cfg.Store.OAuthTokens()
	if err != nil {
		return nil, storeFailed(err)
	}
	out := make([]Login, 0, len(ts))
	for _, t := range ts {
		up, _ := m.targetFor(t)
		out = append(out, Login{
			ID: loginID(t.Resource), Name: up.Name, Server: displayURL(t.Resource), Issuer: t.Issuer, Scope: t.Scope, RequestedScope: t.RequestedScope,
			Refreshable: t.RefreshToken != "", ExpiresAt: t.ExpiresAt, UpdatedAt: t.UpdatedAt,
		})
	}
	return out, nil
}

func (m *Manager) Relogin(id string) (string, error) {
	ts, err := m.cfg.Store.OAuthTokens()
	if err != nil {
		return "", storeFailed(err)
	}
	i := slices.IndexFunc(ts, func(t session.OAuthToken) bool { return loginID(t.Resource) == id })
	if i < 0 {
		return "", ErrNoGrant
	}
	t := ts[i]
	up, defined := m.targetFor(t)
	if !defined && m.boundName(t.Resource) == "" || m.mayUse(up) != nil {
		return "", unnamedLogin{}
	}
	configured, _ := m.withClient(up)
	if !defined && t.ClientID != m.clientID && configured.ClientID != t.ClientID {
		c, ok, err := m.cfg.Store.OAuthClient(t.Issuer, m.redirect)
		if err != nil {
			return "", storeFailed(err)
		}
		if !ok || c.ClientID != t.ClientID {
			return "", ErrNoDefinition
		}
	}
	a, err := m.raise(actions.OAuthRelogin, up, nil)
	if err != nil {
		return "", fmt.Errorf("the login could not be started: %w", err)
	}
	return a.ID, nil
}

func (m *Manager) raise(kind actions.Kind, up Upstream, missing []string) (actions.Action, error) {
	a, _, err := m.cfg.Actions.Raise(actions.Request{Kind: kind, Name: up.Name, DedupKey: dedupKey("oauth:", up.URL), Silent: kind == actions.OAuthRelogin})
	if err != nil {
		slog.Warn("OAuth login action could not be raised", "upstream", up.Name, "kind", kind, "error", err)
		return actions.Action{}, err
	}
	m.mu.Lock()
	ids := make([]string, 0, len(m.pending))
	for id := range m.pending {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	var gone []string
	for _, id := range ids {
		if _, ok := m.cfg.Actions.Lookup(id); !ok {
			gone = append(gone, id)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, id := range gone {
		delete(m.pending, id)
	}
	old, had := m.pending[a.ID]
	if !had {
		m.trimPendingLocked()
	} else if old.up.Name != up.Name || a.Kind == actions.OAuthRelogin && kind != actions.OAuthRelogin {
		up = old.up
	}
	m.pending[a.ID] = pendingLogin{up: up, missing: union(old.missing, missing)}
	return a, nil
}

func (m *Manager) MissingScopes(actionID string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.pending[actionID].missing)
}

func (m *Manager) Deny(actionID string) bool {
	m.mu.Lock()
	_, ok := m.pending[actionID]
	delete(m.pending, actionID)
	m.mu.Unlock()
	return ok && m.cfg.Actions.Close(actionID, actions.Canceled)
}

func (m *Manager) InsufficientScope(_ context.Context, up Upstream, used, wwwAuthenticate string) error {
	ch, ok := parseChallenge(wwwAuthenticate)
	if !ok || ch.err != "insufficient_scope" || used == "" {
		return errNotOAuth
	}
	up, _ = m.withClient(up)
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
	if !ok {
		return m.needLogin(up)
	}
	if t.AccessToken != used {
		return upstream.ErrLoginChanged
	}
	again := fmt.Errorf("upstream %s refused the call because its login lacks a permission; the user can log in again from gatekeeper's list of server logins and grant more", up.Name)
	wanted := strings.Fields(ch.scope)
	if len(wanted) == 0 || !validScope(ch.scope) {
		return again
	}
	if up.Scope != "" && len(without(wanted, strings.Fields(up.Scope))) > 0 {
		return fmt.Errorf("upstream %s refused the call because its login lacks a permission that the scope fixed in its definition or in oauth_clients does not include", up.Name)
	}
	missing := without(wanted, strings.Fields(t.Scope))
	if len(without(missing, strings.Fields(t.RequestedScope))) == 0 {
		return again
	}
	a, err := m.raise(actions.OAuthScope, up, missing)
	if err != nil {
		return fmt.Errorf("upstream %s needs a login with more permissions, but the user could not be asked", up.Name)
	}
	return a.Needed()
}

func validScope(s string) bool {
	if len(s) > maxScope {
		return false
	}
	for i := range len(s) {
		if c := s[i]; c < ' ' || c > '~' || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

func union(lists ...[]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range lists {
		for _, s := range l {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

func without(list, drop []string) []string {
	skip := map[string]bool{}
	for _, s := range drop {
		skip[s] = true
	}
	return slices.DeleteFunc(slices.Clone(list), func(s string) bool { return skip[s] })
}

func (m *Manager) loginScope(p pendingLogin, hint challenge, prm prmDoc, meta asMeta) (string, error) {
	if up, _ := m.withClient(p.up); up.Scope != "" {
		return up.Scope, nil
	}
	base := strings.Fields(hint.scope)
	if len(base) == 0 {
		base = prm.ScopesSupported
	}
	t, ok, err := m.cfg.Store.OAuthToken(p.up.URL)
	if err != nil {
		return "", storeFailed(err)
	}
	var granted []string
	if ok {
		granted = strings.Fields(t.Scope)
		if resourceScopes(meta, prm) {
			granted = slices.DeleteFunc(granted, func(s string) bool { return !slices.Contains(meta.ScopesSupported, s) })
		}
	}
	return strings.Join(union(base, granted, p.missing), " "), nil
}
