package policy

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

func (c *Config) validateTokenCommands() error {
	for resource, argv := range c.TokenCommands {
		u, err := url.Parse(resource)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("token_commands: every key must be the https URL of an upstream, without user, query or fragment")
		}
		base := strings.TrimSuffix(resource, "/")
		if _, twice := c.TokenCommands[base]; twice && base != resource {
			return fmt.Errorf("token_commands %s: listed twice, with and without the trailing slash", base)
		}
		for _, other := range []string{base, base + "/"} {
			if _, ok := c.OAuthClients[other]; ok {
				return fmt.Errorf("%s is in token_commands and in oauth_clients: use one of them", base)
			}
		}
		if len(argv) == 0 || argv[0] == "" || strings.Contains(argv[0], "/") && !filepath.IsAbs(argv[0]) {
			return fmt.Errorf("token_commands %s: a list of the program (a name or an absolute path) and its arguments", base)
		}
	}
	return nil
}
