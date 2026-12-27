package policy

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

const maxOAuthValue = 1024

type OAuthClient struct {
	ClientID, ClientSecret, Scope string
}

func (o *OAuthClient) UnmarshalYAML(n *yaml.Node) error {
	shape := errors.New("an oauth_clients entry is a mapping of client_id, client_secret and scope to strings")
	if n.Kind != yaml.MappingNode {
		return shape
	}
	fields := map[string]*string{"client_id": &o.ClientID, "client_secret": &o.ClientSecret, "scope": &o.Scope}
	for i := 0; i+1 < len(n.Content); i += 2 {
		dst, v := fields[n.Content[i].Value], n.Content[i+1]
		if dst == nil || v.Kind != yaml.ScalarNode || v.ShortTag() == "!!null" || *dst != "" {
			return shape
		}
		*dst = v.Value
	}
	return nil
}

func (c *Config) validateOAuthClients() error {
	for resource, o := range c.OAuthClients {
		u, err := url.Parse(resource)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("oauth_clients: every key must be the https URL of an upstream, without user, query or fragment")
		}
		if other, ok := strings.CutSuffix(resource, "/"); ok {
			if _, twice := c.OAuthClients[other]; twice {
				return fmt.Errorf("oauth_clients %s: listed twice, with and without the trailing slash", other)
			}
		}
		if o.ClientID == "" {
			return fmt.Errorf("oauth_clients %s: client_id is required", resource)
		}
		for name, v := range map[string]string{"client_id": o.ClientID, "client_secret": o.ClientSecret, "scope": o.Scope} {
			if len(v) > maxOAuthValue || strings.ContainsFunc(v, unicode.IsControl) || name == "scope" && strings.ContainsAny(v, `"\`) {
				return fmt.Errorf("oauth_clients %s: %s is too long or holds characters it must not", resource, name)
			}
		}
	}
	return nil
}
