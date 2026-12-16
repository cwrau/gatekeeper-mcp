package browserrelay

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

const maxURL = 4096

type Mode string

const (
	ModeRelay    Mode = "relay"
	ModeOpenOnly Mode = "open_only"
)

var ErrRefused = errors.New("login URL refused")

type Login struct {
	URL          string
	Origin       string
	Host         string
	ClientID     string
	Mode         Mode
	CallbackHost string
	CallbackPort int
	CallbackPath string
	State        string
}

type loopbackURL struct {
	host  string
	port  int
	path  string
	query url.Values
}

func refused(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, a...))
}

func cleanURL(s string) error {
	if s == "" || len(s) > maxURL {
		return refused("URL must have 1 to %d bytes", maxURL)
	}
	for i := range len(s) {
		if c := s[i]; c <= 0x20 || c >= 0x7f {
			return refused("URL contains a control, space or non-ASCII byte")
		}
	}
	return nil
}

func OpenableURL(raw string) bool {
	if cleanURL(raw) != nil {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil
}

func NormalizeOrigin(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.Opaque != "" {
		return "", fmt.Errorf("%q is not an https origin (https://host[:port])", s)
	}
	host := strings.ToLower(u.Host)
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("%q has an invalid port", s)
		}
		if n == 443 {
			host = strings.ToLower(u.Hostname())
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
		}
	}
	return "https://" + host, nil
}

func parseLoopback(raw string) (loopbackURL, bool) {
	if cleanURL(raw) != nil {
		return loopbackURL{}, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return loopbackURL{}, false
	}
	host := strings.ToLower(u.Hostname())
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return loopbackURL{}, false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != u.Port() {
		return loopbackURL{}, false
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return loopbackURL{}, false
	}
	return loopbackURL{host: host, port: port, path: p, query: q}, true
}

func single(q url.Values, k string) (string, bool) {
	v, ok := q[k]
	if !ok || len(v) != 1 || v[0] == "" {
		return "", false
	}
	return v[0], true
}

func ParseLogin(raw string, origins []string) (Login, error) {
	if err := cleanURL(raw); err != nil {
		return Login{}, err
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return Login{}, refused("not an absolute https URL")
	}
	origin, err := NormalizeOrigin("https://" + u.Host)
	if err != nil {
		return Login{}, refused("bad origin")
	}
	if !slices.Contains(origins, origin) {
		return Login{}, refused("origin is not in browser_relay.origins")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return Login{}, refused("bad query")
	}
	l := Login{URL: raw, Origin: origin, Host: strings.ToLower(u.Hostname())}
	if _, ok := q["redirect_uri"]; !ok {
		l.Mode = ModeOpenOnly
		return l, nil
	}
	ru, ok := single(q, "redirect_uri")
	if !ok {
		return Login{}, refused("redirect_uri must appear once")
	}
	cb, ok := parseLoopback(ru)
	if !ok {
		return Login{}, refused("redirect_uri is not http on a loopback host with an explicit port")
	}
	if m, _ := single(q, "code_challenge_method"); m != "S256" {
		return Login{}, refused("PKCE S256 is required")
	}
	if _, ok := single(q, "code_challenge"); !ok {
		return Login{}, refused("PKCE S256 is required")
	}
	if l.State, ok = single(q, "state"); !ok {
		return Login{}, refused("state is required")
	}
	if l.ClientID, ok = single(q, "client_id"); !ok {
		return Login{}, refused("client_id is required")
	}
	if rt, _ := single(q, "response_type"); rt != "code" {
		return Login{}, refused("response_type must be code")
	}
	l.Mode = ModeRelay
	l.CallbackHost, l.CallbackPort, l.CallbackPath = cb.host, cb.port, cb.path
	return l, nil
}
