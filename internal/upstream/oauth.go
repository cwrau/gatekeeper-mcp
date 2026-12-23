package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type OAuthTarget struct {
	Name         string
	URL          string
	ClientID     string
	ClientSecret string
	Scope        string
	Required     bool
}

type OAuth interface {
	Token(ctx context.Context, t OAuthTarget) (string, error)
	Unauthorized(ctx context.Context, t OAuthTarget, used, wwwAuthenticate string) (string, error)
	Rejected(ctx context.Context, t OAuthTarget, used string) error
	InsufficientScope(ctx context.Context, t OAuthTarget, used, wwwAuthenticate string) error
}

var ErrLoginChanged = errors.New("the upstream's login changed during the call; retry")

type ToolWatcher interface {
	UpstreamChanged(sessionID, name string)
	UpstreamURLChanged(url string)
}

type ToolCache interface {
	UpstreamTools(url string) ([]byte, bool, error)
	PutUpstreamTools(url string, tools []byte) error
}

var errNoReplay = errors.New("request cannot be retried")

func (d Def) OAuthTarget(name string) OAuthTarget {
	t := OAuthTarget{Name: name, URL: d.URL, Required: d.AuthMode() == AuthOAuth}
	if d.OAuth != nil {
		t.ClientID, t.ClientSecret, t.Scope = d.OAuth.ClientID, d.OAuth.ClientSecret, d.OAuth.Scope
	}
	return t
}

type authState struct {
	mu  sync.Mutex
	err authError
}

type authError struct {
	err    error
	unsent bool
	scope  bool
}

func (a authError) Error() string { return a.err.Error() }
func (a authError) Unwrap() error { return a.err }

func IsAuthError(err error) bool {
	_, ok := errors.AsType[authError](err)
	return ok
}

func RefusedBeforeRunning(err error) bool {
	a, ok := errors.AsType[authError](err)
	return ok && a.unsent
}

func (a *authState) set(r *http.Request, err error, scope bool) {
	a.mu.Lock()
	a.err = authError{err: err, unsent: r.Method == http.MethodPost, scope: scope}
	a.mu.Unlock()
}

func (a *authState) refused() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.err.err != nil
}

func (a *authState) take() (authError, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	err := a.err
	a.err = authError{}
	return err, err.err != nil
}

type callAuthKey struct{}

func withCallAuth(ctx context.Context) (context.Context, *authState) {
	st := &authState{}
	return context.WithValue(ctx, callAuthKey{}, st), st
}

type oauthRT struct {
	base   http.RoundTripper
	o      OAuth
	target OAuthTarget
	state  *authState
}

func (t oauthRT) stateFor(ctx context.Context) *authState {
	if st, ok := ctx.Value(callAuthKey{}).(*authState); ok {
		return st
	}
	return t.state
}

func (t oauthRT) send(r *http.Request, token string) (*http.Response, error) {
	r = r.Clone(r.Context())
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return t.base.RoundTrip(r)
}

func discard(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

func (t oauthRT) RoundTrip(r *http.Request) (*http.Response, error) {
	ctx := r.Context()
	token, err := t.o.Token(ctx, t.target)
	if err != nil {
		t.stateFor(ctx).set(r, err, false)
		return nil, err
	}
	resp, err := t.send(r, token)
	if err == nil && resp.StatusCode == http.StatusForbidden {
		return t.forbidden(r, resp, token)
	}
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	next, uerr := t.o.Unauthorized(ctx, t.target, token, challengeOf(resp))
	if uerr != nil {
		if !isNotOAuth(uerr) {
			discard(resp)
			t.stateFor(ctx).set(r, uerr, false)
			return nil, uerr
		}
		return resp, nil
	}
	discard(resp)
	if r.Body != nil && r.Body != http.NoBody {
		if r.GetBody == nil {
			return nil, errNoReplay
		}
		body, gerr := r.GetBody()
		if gerr != nil {
			return nil, errNoReplay
		}
		r = r.Clone(ctx)
		r.Body = body
	}
	resp, err = t.send(r, next)
	if err == nil && resp.StatusCode == http.StatusForbidden {
		return t.forbidden(r, resp, next)
	}
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	discard(resp)
	rerr := t.o.Rejected(ctx, t.target, next)
	if rerr == nil {
		rerr = errors.New("the upstream refused a fresh login")
	}
	t.stateFor(ctx).set(r, rerr, false)
	return nil, rerr
}

func challengeOf(resp *http.Response) string {
	return strings.Join(resp.Header.Values("WWW-Authenticate"), ", ")
}

func (t oauthRT) forbidden(r *http.Request, resp *http.Response, token string) (*http.Response, error) {
	err := t.o.InsufficientScope(r.Context(), t.target, token, challengeOf(resp))
	if err == nil || isNotOAuth(err) {
		return resp, nil
	}
	discard(resp)
	t.stateFor(r.Context()).set(r, err, true)
	return nil, err
}

type notOAuth interface {
	error
	NotOAuth() bool
}

func isNotOAuth(err error) bool {
	n, ok := errors.AsType[notOAuth](err)
	return ok && n.NotOAuth()
}

func (p *Pool) cacheTools(d Def, list []*mcp.Tool) {
	if p.o.ToolCache == nil || d.AuthMode() == AuthNone {
		return
	}
	b, err := json.Marshal(list)
	if err != nil {
		return
	}
	old, had, err := p.o.ToolCache.UpstreamTools(d.URL)
	if err == nil && had && bytes.Equal(old, b) {
		return
	}
	if err := p.o.ToolCache.PutUpstreamTools(d.URL, b); err != nil {
		slog.Warn("caching the upstream tool list failed", "error", err)
		return
	}
	if p.o.ToolWatcher != nil {
		p.o.ToolWatcher.UpstreamURLChanged(d.URL)
	}
}

func (p *Pool) cachedTools(d Def) ([]*mcp.Tool, bool) {
	if p.o.ToolCache == nil || d.AuthMode() == AuthNone {
		return nil, false
	}
	b, ok, err := p.o.ToolCache.UpstreamTools(d.URL)
	if err != nil || !ok {
		return nil, false
	}
	var list []*mcp.Tool
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, false
	}
	return list, true
}
