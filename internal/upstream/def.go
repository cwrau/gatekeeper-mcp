// Package upstream holds the definitions of upstream MCP servers registered for
// a session and the pool of live connections gatekeeper keeps to them on the
// host. Definitions contain secrets (env values, headers, URLs): nothing in
// this package puts them in an error string or a log line.
//
// http.DefaultTransport honors HTTP_PROXY/HTTPS_PROXY from gatekeeper's own
// environment, so for plain http upstreams such a proxy would see the stored
// headers; this is accepted.
package upstream

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/browserrelay"
)

type Kind string

const (
	KindStdio Kind = "stdio"
	KindHTTP  Kind = "http"
	KindSSE   Kind = "sse"
)

const (
	maxCommandBytes = 4096
	maxArgs         = 256
	maxArgBytes     = 8192
	maxEnvEntries   = 256
	maxHeaders      = 64
	maxValueBytes   = 8192
	maxURLBytes     = 4096
)

// Def is the standard MCP server entry (the shape of one `mcpServers` value).
type Def struct {
	Type    string            `json:"type,omitempty"`
	Command string            `json:"command,omitempty"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Auth    AuthMode          `json:"auth,omitempty"`
	OAuth   *OAuthDef         `json:"oauth,omitempty"`
}

type OAuthDef struct {
	ClientID     string `json:"client_id,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

type AuthMode string

const (
	AuthAuto  AuthMode = "auto"
	AuthOAuth AuthMode = "oauth"
	AuthNone  AuthMode = "none"
)

func (d Def) hasStaticAuth() bool {
	for k := range d.Headers {
		if strings.EqualFold(k, "Authorization") {
			return true
		}
	}
	return false
}

func (d Def) AuthMode() AuthMode {
	if d.Kind() == KindStdio || d.Auth == AuthNone || !strings.HasPrefix(strings.ToLower(d.URL), "https://") {
		return AuthNone
	}
	if d.Auth == AuthOAuth {
		return AuthOAuth
	}
	if d.hasStaticAuth() {
		return AuthNone
	}
	return AuthAuto
}

// Kind returns the transport; an absent type means stdio.
func (d Def) Kind() Kind {
	switch d.Type {
	case "http":
		return KindHTTP
	case "sse":
		return KindSSE
	default:
		return KindStdio
	}
}

// ParseDef parses and validates one definition. Errors describe the problem
// without echoing any value.
func ParseDef(raw []byte) (Def, error) {
	var d Def
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return Def{}, errors.New("definition is not a valid MCP server object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return Def{}, errors.New("definition has trailing data")
	}
	if err := d.validate(); err != nil {
		return Def{}, err
	}
	return d, nil
}

func hasNUL(s string) bool { return strings.IndexByte(s, 0) >= 0 }

// hasControl reports control characters other than HTAB (CR, LF and NUL allow
// header injection; the rest are never valid in a field value).
func hasControl(s string) bool {
	for i := range len(s) {
		if c := s[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return true
		}
	}
	return false
}

func validEnvKey(k string) bool {
	if k == "" || len(k) > 256 {
		return false
	}
	for i := range len(k) {
		c := k[i]
		switch {
		case c == '_', c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

func validHeaderName(k string) bool {
	if k == "" || len(k) > 256 {
		return false
	}
	for i := range len(k) {
		c := k[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

func (d Def) validate() error {
	switch d.Type {
	case "", "stdio":
		if d.Command == "" {
			return errors.New("stdio server needs a command")
		}
		if d.Auth != "" || d.OAuth != nil {
			return errors.New("stdio server must not set auth or oauth")
		}
		if d.URL != "" || len(d.Headers) > 0 {
			return errors.New("stdio server must not set url or headers")
		}
		if len(d.Command) > maxCommandBytes || hasNUL(d.Command) {
			return errors.New("command is too long or invalid")
		}
		if len(d.Args) > maxArgs {
			return errors.New("too many args")
		}
		for _, a := range d.Args {
			if len(a) > maxArgBytes || hasNUL(a) {
				return errors.New("an arg is too long or invalid")
			}
		}
		if len(d.Env) > maxEnvEntries {
			return errors.New("too many env entries")
		}
		for k, v := range d.Env {
			if !validEnvKey(k) {
				return errors.New("an env name is invalid")
			}
			if browserrelay.ReservedEnv(k) {
				return errors.New("env must not set " + k + ": gatekeeper sets the browser login relay variables itself")
			}
			if len(v) > maxValueBytes || hasNUL(v) {
				return errors.New("an env value is too long or invalid")
			}
		}
	case "http", "sse":
		if d.Command != "" || len(d.Args) > 0 || len(d.Env) > 0 {
			return errors.New(d.Type + " server must not set command, args or env")
		}
		if d.URL == "" {
			return errors.New(d.Type + " server needs a url")
		}
		if len(d.URL) > maxURLBytes {
			return errors.New("url is too long")
		}
		u, err := url.Parse(d.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return errors.New("url must be an absolute http(s) URL")
		}
		if len(d.Headers) > maxHeaders {
			return errors.New("too many headers")
		}
		for k, v := range d.Headers {
			if !validHeaderName(k) {
				return errors.New("a header name is invalid")
			}
			if len(v) > maxValueBytes || hasControl(v) {
				return errors.New("a header value is too long or invalid")
			}
		}
		if err := d.validateAuth(u); err != nil {
			return err
		}
	default:
		return errors.New("unknown server type")
	}
	return nil
}

func (d Def) validateAuth(u *url.URL) error {
	switch d.Auth {
	case "", AuthAuto:
	case AuthOAuth:
		if u.Scheme != "https" {
			return errors.New("auth oauth needs an https url")
		}
		if d.hasStaticAuth() {
			return errors.New("auth oauth and a static Authorization header exclude each other")
		}
	case AuthNone:
		if d.OAuth != nil {
			return errors.New("auth none must not set oauth")
		}
	default:
		return errors.New("auth must be auto, oauth or none")
	}
	if d.OAuth == nil {
		return nil
	}
	o := d.OAuth
	if o.ClientSecret != "" && o.ClientID == "" {
		return errors.New("oauth.client_secret needs oauth.client_id")
	}
	if len(o.ClientID) > 1024 || hasControl(o.ClientID) || len(o.Scope) > 1024 || hasControl(o.Scope) ||
		len(o.ClientSecret) > maxValueBytes || hasControl(o.ClientSecret) {
		return errors.New("an oauth value is too long or invalid")
	}
	return nil
}

// Canonical returns the normalized JSON of d with an explicit type; encoding/json
// sorts map keys, so equivalent definitions produce identical bytes.
func (d Def) Canonical() []byte {
	n := d
	n.Type = string(d.Kind())
	b, err := json.Marshal(n)
	if err != nil {
		// Def holds only strings, slices and string maps: Marshal cannot fail.
		panic(err)
	}
	return b
}

// Hash identifies a definition including its secrets.
func (d Def) Hash() string {
	sum := sha256.Sum256(d.Canonical())
	return hex.EncodeToString(sum[:])
}
