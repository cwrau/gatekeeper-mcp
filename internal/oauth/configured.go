package oauth

import "slices"

type Client struct {
	ID, Secret, Scope string
}

func (m *Manager) withClient(up Upstream) (Upstream, bool) {
	if m.cfg.Clients == nil {
		return up, false
	}
	c, ok := m.cfg.Clients(up.URL)
	if !ok {
		return up, false
	}
	up.ClientID, up.ClientSecret, up.Scope = c.ID, c.Secret, c.Scope
	return up, true
}

func (m *Manager) definedClient(up Upstream, meta asMeta) client {
	up, configured := m.withClient(up)
	switch {
	case up.ClientSecret == "":
		return client{id: up.ClientID, method: "none"}
	case configured && len(meta.TokenEndpointAuthMethods) == 0:
		return client{id: up.ClientID, secret: up.ClientSecret, method: "client_secret_post"}
	}
	return client{id: up.ClientID, secret: up.ClientSecret, method: secretMethod(meta)}
}

func resourceScopes(meta asMeta, prm prmDoc) bool {
	return slices.ContainsFunc(prm.ScopesSupported, func(s string) bool { return slices.Contains(meta.ScopesSupported, s) })
}
