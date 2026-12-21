package policy

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type WebSettings struct {
	Origin      string        `yaml:"origin"`
	SessionIdle time.Duration `yaml:"session_idle"`
	SessionMax  time.Duration `yaml:"session_max"`
}

const (
	DefaultWebSessionIdle = 15 * time.Minute
	DefaultWebSessionMax  = time.Hour
	minWebSession         = time.Minute
	maxWebSession         = 8 * time.Hour
)

func (c *Config) NotifyBase() string {
	if c.Web.Origin != "" {
		return c.Web.Origin
	}
	return c.Approval.BaseURL
}

func (c *Config) normalizeWeb() error {
	c.webKey = "listen.web"
	switch {
	case c.Listen.Web != "" && c.Listen.Approval != "":
		return fmt.Errorf("set listen.web only: listen.approval is its old name")
	case c.Listen.Web == "" && c.Listen.Approval != "":
		c.Listen.Web = c.Listen.Approval
		c.webKey = "listen.approval"
	case c.Listen.Web != "" && c.Web.Origin == "":
		return fmt.Errorf("web.origin is required with listen.web")
	}
	if c.Web.SessionIdle == 0 {
		c.Web.SessionIdle = DefaultWebSessionIdle
	}
	if c.Web.SessionMax == 0 {
		c.Web.SessionMax = DefaultWebSessionMax
	}
	return nil
}

func (c *Config) validateWeb() error {
	switch http.CanonicalHeaderKey(strings.TrimSpace(c.Approval.ClientIPHeader)) {
	case "X-Forwarded-For", "True-Client-Ip", "Forwarded", "X-Forwarded-Host":
		return fmt.Errorf("approval.client_ip_header must not be %q: a tunnel passes a client-supplied value of it through, so any client could pick its own rate-limit key; use CF-Connecting-IP behind a Cloudflare tunnel", c.Approval.ClientIPHeader)
	}
	w := &c.Web
	if w.SessionIdle < minWebSession || w.SessionIdle > maxWebSession {
		return fmt.Errorf("web.session_idle must be between %s and %s, got %s", minWebSession, maxWebSession, w.SessionIdle)
	}
	if w.SessionMax < w.SessionIdle || w.SessionMax > maxWebSession {
		return fmt.Errorf("web.session_max must be between web.session_idle and %s, got %s", maxWebSession, w.SessionMax)
	}
	if w.Origin == "" {
		if c.Approval.BaseURL == "" {
			return fmt.Errorf("approval.base_url is required unless web.origin is set")
		}
		return nil
	}
	origin, err := canonicalOrigin("web.origin", w.Origin)
	if err != nil {
		return err
	}
	w.Origin = origin
	if strings.TrimSpace(c.Approval.ClientIPHeader) == "" {
		return fmt.Errorf("approval.client_ip_header is required with web.origin: the listener is reached through a tunnel, and rate limits need the client address the tunnel sets")
	}
	return nil
}

func canonicalOrigin(key, raw string) (string, error) {
	bad := fmt.Errorf("%s must be https://HOST[:PORT] with a DNS host name and nothing else, got %q", key, raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.Opaque != "" {
		return "", bad
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || net.ParseIP(host) != nil || strings.HasSuffix(host, ".") || !dnsName(host) {
		return "", bad
	}
	out := "https://" + host
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return "", bad
		}
		if n != 443 {
			out += ":" + strconv.FormatUint(n, 10)
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return "", bad
	}
	return out, nil
}

func dnsName(h string) bool {
	if len(h) > 253 {
		return false
	}
	for label := range strings.SplitSeq(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}
