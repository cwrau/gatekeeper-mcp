package policy

import (
	"fmt"
	"regexp"
	"strings"
)

var upstreamName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func (c *Config) validateUpstreamNames() error {
	logins := map[string]bool{}
	for resource := range c.TokenCommands {
		logins[strings.TrimSuffix(resource, "/")] = true
	}
	for resource := range c.OAuthClients {
		logins[strings.TrimSuffix(resource, "/")] = true
	}
	seen := map[string]bool{}
	for resource, name := range c.UpstreamNames {
		base := strings.TrimSuffix(resource, "/")
		if !logins[base] {
			return fmt.Errorf("upstream_names %s: no token_commands or oauth_clients entry has this URL", base)
		}
		if seen[base] {
			return fmt.Errorf("upstream_names %s: listed twice, with and without the trailing slash", base)
		}
		seen[base] = true
		if !upstreamName.MatchString(name) {
			return fmt.Errorf("upstream_names %s: the name must match [a-z0-9][a-z0-9_-]{0,63}", base)
		}
	}
	return nil
}
