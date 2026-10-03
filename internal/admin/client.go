package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxResponseBytes   = 1 << 20
	defaultTimeout     = 30 * time.Second
	maxServerMessageLn = 256
)

// Error is a non-200 answer from the admin API; Message is the server's generic error text.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("admin API: %s (HTTP %d)", e.Message, e.Status)
}

type Client struct {
	Base string
	// HTTP defaults to http.DefaultClient when nil. Redirects are never followed (a copy of the
	// client is used), so any 3xx is reported as an error.
	HTTP *http.Client
	// Timeout bounds every request; zero means 30 seconds.
	Timeout time.Duration
}

func NewUnixClient(socketPath string) *Client {
	return &Client{Base: "http://gatekeeper", HTTP: &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
		},
	}}}
}

// serverMessage keeps only a bounded, printable version of the server's error text.
func serverMessage(data []byte, status int) string {
	var e struct {
		Error string `json:"error"`
	}
	msg := ""
	if json.Unmarshal(data, &e) == nil {
		msg = strings.Map(func(r rune) rune {
			if r != ' ' && !unicode.IsPrint(r) {
				return -1
			}
			return r
		}, e.Error)
	}
	for len(msg) > maxServerMessageLn {
		_, size := utf8.DecodeLastRuneInString(msg)
		msg = msg[:len(msg)-size]
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	return msg
}

func (c *Client) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := http.DefaultClient
	if c.HTTP != nil {
		hc = c.HTTP
	}
	noRedirect := *hc
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := noRedirect.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxResponseBytes {
		return errors.New("admin API: response too large")
	}
	if resp.StatusCode != http.StatusOK {
		return &Error{Status: resp.StatusCode, Message: serverMessage(data, resp.StatusCode)}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func (c *Client) Register(r RegisterRequest) (RegisterResponse, error) {
	var out RegisterResponse
	err := c.do("POST", "/sessions", r, &out)
	return out, err
}

func (c *Client) Sessions() ([]SessionView, error) {
	var out []SessionView
	err := c.do("GET", "/sessions", nil, &out)
	return out, err
}

func (c *Client) Revoke(id string) error {
	if id == "" || id == "." || id == ".." {
		return errors.New("a valid session id is required")
	}
	return c.do("DELETE", "/sessions/"+url.PathEscape(id), nil, nil)
}

func (c *Client) Pending() ([]PendingView, error) {
	var out []PendingView
	err := c.do("GET", "/pending", nil, &out)
	return out, err
}

func (c *Client) Decide(id string, approve bool) error {
	if id == "" || id == "." || id == ".." {
		return errors.New("a valid approval id is required")
	}
	verb := "deny"
	if approve {
		verb = "approve"
	}
	return c.do("POST", "/pending/"+url.PathEscape(id)+"/"+verb, nil, nil)
}

func (c *Client) timeout() time.Duration {
	if c.Timeout <= 0 {
		return defaultTimeout
	}
	return c.Timeout
}

func (c *Client) SetUpstreams(id string, defs map[string]json.RawMessage) ([]UpstreamView, error) {
	if id == "" || id == "." || id == ".." {
		return nil, errors.New("a valid session id is required")
	}
	var out []UpstreamView
	err := c.do("PUT", "/sessions/"+url.PathEscape(id)+"/upstreams", defs, &out)
	return out, err
}

func (c *Client) Upstreams(id string) ([]UpstreamView, error) {
	if id == "" || id == "." || id == ".." {
		return nil, errors.New("a valid session id is required")
	}
	var out []UpstreamView
	err := c.do("GET", "/sessions/"+url.PathEscape(id)+"/upstreams", nil, &out)
	return out, err
}
