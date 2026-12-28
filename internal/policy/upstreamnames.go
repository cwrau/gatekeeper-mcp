package policy

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"

	"github.com/cwrau/gatekeeper-mcp/internal/urlkey"
)

var upstreamName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func (c *Config) validateUpstreamNames() error {
	seen := map[string]bool{}
	for resource, name := range c.UpstreamNames {
		u, err := url.Parse(resource)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("upstream_names: every key must be the https URL of an upstream, without user, query or fragment")
		}
		if seen[urlkey.Of(resource)] {
			return fmt.Errorf("upstream_names: %s is listed twice under different spellings", u.Host)
		}
		seen[urlkey.Of(resource)] = true
		if !upstreamName.MatchString(name) {
			return fmt.Errorf("upstream_names %s: the name must match [a-z0-9][a-z0-9_-]{0,63}", u.Host)
		}
	}
	return nil
}
