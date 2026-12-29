package policy

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/urlkey"
)

func (c *Config) validateUpstreamURLs() error {
	names := map[string]string{}
	for resource, name := range c.UpstreamNames {
		names[urlkey.Of(resource)] = name
	}
	seen := map[string]bool{}
	for name, resource := range c.UpstreamURLs {
		if !upstreamName.MatchString(name) {
			return fmt.Errorf("upstream_urls: every name must match [a-z0-9][a-z0-9_-]{0,63}")
		}
		u, err := url.Parse(resource)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" ||
			strings.HasSuffix(strings.ToLower(u.Hostname()), ".invalid") {
			return fmt.Errorf("upstream_urls %s: must be a real https URL without user or fragment", name)
		}
		key := urlkey.Of(resource)
		if seen[key] {
			return fmt.Errorf("upstream_urls %s: the same URL is listed under another name", name)
		}
		seen[key] = true
		if other, ok := names[key]; ok && other != name {
			return fmt.Errorf("upstream_urls %s: upstream_names gives this URL another name", name)
		}
	}
	return nil
}
