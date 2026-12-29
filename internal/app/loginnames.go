package app

import (
	"log/slog"
	"net/url"

	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
	"github.com/cwrau/gatekeeper-mcp/internal/urlkey"
)

func configuredNames(cfg *policy.Config) map[string]string {
	out := map[string]string{}
	for resource := range cfg.TokenCommands {
		out[urlkey.Of(resource)] = ""
	}
	for resource := range cfg.OAuthClients {
		out[urlkey.Of(resource)] = ""
	}
	for resource, name := range cfg.UpstreamNames {
		out[urlkey.Of(resource)] = name
	}
	for name, resource := range cfg.UpstreamURLs {
		out[urlkey.Of(resource)] = name
	}
	return out
}

func mayUse(cfg *policy.Config, store *session.Store) func(url, name string) bool {
	configured := configuredNames(cfg)
	return func(url, name string) bool {
		key := urlkey.Of(url)
		if want, ok := configured[key]; ok {
			return want == name
		}
		stored, err := store.OAuthNames()
		if err != nil {
			slog.Warn("reading the names of the stored logins failed", "upstream", name, "error", err)
			return false
		}
		for resource, owner := range stored {
			if owner != name && urlkey.Of(resource) == key {
				return false
			}
		}
		return true
	}
}

func aliases(urls map[string]string) map[string]string {
	out := map[string]string{}
	for name, resource := range urls {
		out[resource] = upstream.Placeholder(name)
	}
	return out
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

func warnUnusableLogins(cfg *policy.Config, store *session.Store) {
	configured := configuredNames(cfg)
	for key, name := range configured {
		if name == "" {
			slog.Warn("a configured login is unused: upstream_names gives its URL no name", "host", hostOf(key))
		}
	}
	stored, err := store.OAuthNames()
	if err != nil {
		slog.Warn("reading the names of the stored logins failed", "error", err)
		return
	}
	for name, resource := range cfg.UpstreamURLs {
		for other := range stored {
			if other != resource && urlkey.Of(other) == urlkey.Of(resource) {
				slog.Warn("upstream_urls spells this URL differently from the stored login, which is therefore not used", "upstream", name)
			}
		}
	}
	for resource, name := range stored {
		if _, ok := configured[urlkey.Of(resource)]; !ok && name == "" {
			slog.Warn("a stored login is unused: it has no upstream name; name it in upstream_names or revoke it", "host", hostOf(resource))
		}
	}
}
