package upstream

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"time"
)

var (
	ErrTokenCommand = fmt.Errorf("%w: the token command for this upstream failed", ErrUnavailable)
	ErrTokenRefused = fmt.Errorf("%w: it refused the token of its token command", ErrUnavailable)
)

const (
	classTokenCommand = "token command failed"
	classTokenRefused = "token refused (HTTP 401)"

	tokenTimeout = 10 * time.Second
	maxToken     = 8 << 10
)

type tokenSource struct {
	argv   []string
	mu     sync.Mutex
	token  string
	run    *tokenRun
	joined func()
}

type tokenRun struct {
	done  chan struct{}
	token string
	err   error
}

func (s *tokenSource) get(ctx context.Context, refused string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.mu.Lock()
	if s.token != "" && s.token != refused {
		defer s.mu.Unlock()
		return s.token, nil
	}
	s.token = ""
	r := s.run
	if r == nil {
		r = &tokenRun{done: make(chan struct{})}
		s.run = r
		go s.exec(context.WithoutCancel(ctx), r)
	}
	s.mu.Unlock()
	if s.joined != nil {
		s.joined()
	}
	select {
	case <-r.done:
		return r.token, r.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (s *tokenSource) exec(ctx context.Context, r *tokenRun) {
	r.token, r.err = s.read(ctx)
	s.mu.Lock()
	s.token, s.run = r.token, nil
	s.mu.Unlock()
	close(r.done)
}

func (s *tokenSource) read(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, tokenTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.argv[0], s.argv[1:]...) //nolint:gosec // argv comes from the operator's config file only
	cmd.WaitDelay = time.Second
	var out limitedBuffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", ErrTokenCommand
	}
	token := strings.TrimSpace(out.b.String())
	if token == "" || out.over || strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", ErrTokenCommand
	}
	return token, nil
}

type limitedBuffer struct {
	b    bytes.Buffer
	over bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.b.Len()+len(p) > maxToken {
		l.over = true
		return len(p), nil
	}
	return l.b.Write(p)
}

func (p *Pool) tokenSourceFor(d Def) *tokenSource {
	if d.Kind() == KindStdio {
		return nil
	}
	return p.tokens[strings.TrimSuffix(d.URL, "/")]
}

func newTokenSources(commands map[string][]string) map[string]*tokenSource {
	out := map[string]*tokenSource{}
	for u, argv := range commands {
		if len(argv) > 0 {
			out[strings.TrimSuffix(u, "/")] = &tokenSource{argv: argv}
		}
	}
	return out
}

func exactURL(configured string, u *url.URL) bool {
	c, err := url.Parse(configured)
	return err == nil && c.Scheme == "https" && u.Scheme == c.Scheme && strings.EqualFold(u.Host, c.Host) &&
		strings.TrimSuffix(u.EscapedPath(), "/") == strings.TrimSuffix(c.EscapedPath(), "/") && u.RawQuery == c.RawQuery && u.User == nil
}

type tokenRT struct {
	base  http.RoundTripper
	url   string
	src   *tokenSource
	fault *fault
}

func (t tokenRT) send(r *http.Request, token string) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+token)
	return t.base.RoundTrip(r)
}

func (t tokenRT) token(ctx context.Context, refused string) (string, error) {
	token, err := t.src.get(ctx, refused)
	if err != nil {
		t.fault.set(classTokenCommand)
	}
	return token, err
}

func (t tokenRT) RoundTrip(r *http.Request) (*http.Response, error) {
	if !exactURL(t.url, r.URL) {
		return t.base.RoundTrip(r)
	}
	token, err := t.token(r.Context(), "")
	if err != nil {
		return nil, err
	}
	resp, err := t.send(r, token)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	next, err := t.token(r.Context(), token)
	if err != nil {
		discard(resp)
		return nil, err
	}
	if next != token && (r.Body == nil || r.Body == http.NoBody || r.GetBody != nil) {
		discard(resp)
		if r.GetBody != nil {
			var body io.ReadCloser
			if body, err = r.GetBody(); err != nil {
				return nil, errNoReplay
			}
			r = r.Clone(r.Context())
			r.Body = body
		}
		if resp, err = t.send(r, next); err != nil || resp.StatusCode != http.StatusUnauthorized {
			return resp, err
		}
	}
	discard(resp)
	t.fault.set(classTokenRefused)
	return nil, ErrTokenRefused
}

func unavailable(class string) error {
	switch class {
	case classTokenCommand:
		return ErrTokenCommand
	case classTokenRefused:
		return ErrTokenRefused
	}
	return ErrUnavailable
}

func (e *entry) remember(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.why = err
}
