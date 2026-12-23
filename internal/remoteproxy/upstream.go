package remoteproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/heartbeat"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/mcpname"
)

const (
	maxUpstreamArgsBytes   = 16 << 10
	maxUpstreamResultBytes = 4 << 20
	maxUpstreamTools       = 512
	toolListTTL            = 60 * time.Second
	maxToolListEntries     = 1024
	maxSessionCalls        = 4

	errBusyText    = "too many calls of this session are in progress, retry later"
	errInvalidText = "main gatekeeper sent an invalid response"
	callFailLabel  = "the call"
	callTimeoutMsg = "main gatekeeper did not finish the call in time; it may still complete there"
)

var validToolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

type UpstreamLink interface {
	UpstreamTools(ctx context.Context, sessionID, name string) ([]hostproto.ToolInfo, error)
	Call(ctx context.Context, session, tool string, args any) (string, time.Duration, error)
	Poll(ctx context.Context, callID string, deadline time.Duration) (hostproto.CallStatus, error)
}

type upstreamKey struct{}

type callLimiter struct {
	mu   sync.Mutex
	max  int
	held map[string]int
}

func newCallLimiter(limit int) *callLimiter {
	return &callLimiter{max: limit, held: map[string]int{}}
}

func (l *callLimiter) acquire(id string) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held[id] >= l.max {
		return nil, false
	}
	l.held[id]++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.held[id]--; l.held[id] <= 0 {
				delete(l.held, id)
			}
		})
	}, true
}

func (l *callLimiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.held)
}

type cachedTools struct {
	tools []*mcp.Tool
	at    time.Time
}

type toolCache struct {
	mu      sync.Mutex
	entries map[string]cachedTools
}

func (c *toolCache) get(key string, now time.Time) ([]*mcp.Tool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok || now.Sub(e.at) >= toolListTTL || now.Before(e.at) {
		return nil, false
	}
	return e.tools, true
}

func (c *toolCache) put(key string, tools []*mcp.Tool, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]cachedTools{}
	}
	for k, e := range c.entries {
		if now.Sub(e.at) >= toolListTTL || now.Before(e.at) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) >= maxToolListEntries {
		clear(c.entries)
	}
	c.entries[key] = cachedTools{tools: tools, at: now}
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) upstreamLink() UpstreamLink {
	if s.Upstream != nil {
		return s.Upstream
	}
	if l, ok := s.Committer.Link.(UpstreamLink); ok {
		return l
	}
	return nil
}

func (s *Server) route(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, isUpstream := strings.CutPrefix(r.URL.Path, "/mcp/")
		if !isUpstream {
			next.ServeHTTP(w, r)
			return
		}
		sess, _ := r.Context().Value(ctxKey{}).(Session)
		if !mcpname.Valid(name) || !slices.Contains(sess.Upstreams, name) || s.upstreamLink() == nil {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), upstreamKey{}, name)))
	})
}

func convertTool(info hostproto.ToolInfo) (*mcp.Tool, bool) {
	if !validToolName.MatchString(info.Name) {
		return nil, false
	}
	var input map[string]any
	if json.Unmarshal(info.InputSchema, &input) != nil || input["type"] != "object" {
		return nil, false
	}
	t := &mcp.Tool{Name: info.Name, Title: info.Title, Description: info.Description, InputSchema: input}
	if raw := bytes.TrimSpace(info.OutputSchema); len(raw) > 0 && string(raw) != "null" {
		var output map[string]any
		if json.Unmarshal(raw, &output) != nil || output == nil {
			return nil, false
		}
		t.OutputSchema = output
	}
	if raw := bytes.TrimSpace(info.Annotations); len(raw) > 0 && string(raw) != "null" {
		var ann mcp.ToolAnnotations
		if json.Unmarshal(raw, &ann) != nil {
			return nil, false
		}
		t.Annotations = &ann
	}
	return t, true
}

func (s *Server) toolList(ctx context.Context, sess Session, name string) ([]*mcp.Tool, error) {
	key := sess.ID + "\x00" + name
	if tools, ok := s.cache.get(key, s.now()); ok {
		return tools, nil
	}
	infos, err := s.upstreamLink().UpstreamTools(ctx, sess.RemoteID, name)
	if err != nil {
		return nil, err
	}
	if len(infos) > maxUpstreamTools {
		infos = infos[:maxUpstreamTools]
	}
	tools := make([]*mcp.Tool, 0, len(infos))
	for _, info := range infos {
		t, ok := convertTool(info)
		if !ok {
			slog.Warn("upstream tool skipped", "upstream", name, "name_bytes", len(info.Name))
			continue
		}
		tools = append(tools, t)
	}
	s.cache.put(key, tools, s.now())
	return tools, nil
}

func (s *Server) upstreamServer(sess Session, name string, reqCtx context.Context) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "gatekeeper-mcp/" + name, Version: Version}, nil)
	srv.AddReceivingMiddleware(heartbeat.Middleware(heartbeat.Interval))
	tools, err := s.toolList(reqCtx, sess, name)
	if err != nil {
		slog.Warn("upstream tools unavailable", "upstream", name, "error_kind", errorKind(err))
		return srv
	}
	for _, t := range tools {
		s.addUpstreamTool(srv, sess, name, t, reqCtx)
	}
	return srv
}

func errorKind(err error) string {
	switch {
	case errors.Is(err, ErrUnreachable):
		return "unreachable"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	return "failed"
}

func (s *Server) addUpstreamTool(srv *mcp.Server, sess Session, name string, t *mcp.Tool, reqCtx context.Context) {
	nt := *t
	defer func() {
		if recover() != nil {
			slog.Warn("upstream tool skipped: the SDK refused its definition", "upstream", name, "tool", t.Name)
		}
	}()
	tool := t.Name
	srv.AddTool(&nt, func(ctx context.Context, req *mcp.CallToolRequest) (res *mcp.CallToolResult, err error) {
		defer func() {
			if p := recover(); p != nil {
				slog.Error("proxy handler panicked", "upstream", name, "tool", tool, "panic_type", fmt.Sprintf("%T", p))
				res, err = errResult("internal error"), nil
			}
		}()
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(reqCtx, cancel)()
		return s.relay(ctx, sess, name, tool, req.Params.Arguments), nil
	})
}

func errResult(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: gate.BoundReason(msg)}}}
}

func (s *Server) relay(ctx context.Context, sess Session, name, tool string, raw json.RawMessage) *mcp.CallToolResult {
	release, ok := s.limiter.acquire(sess.ID)
	if !ok {
		return errResult(errBusyText)
	}
	defer release()
	raw = bytes.Clone(raw)
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage("{}")
	}
	switch {
	case len(raw) > maxUpstreamArgsBytes:
		return errResult("arguments are larger than 16 KiB")
	case !json.Valid(raw):
		return errResult("arguments are not valid JSON")
	}
	link := s.upstreamLink()
	callID, deadline, err := link.Call(ctx, sess.RemoteID, hostproto.MCPToolPrefix+name+"/"+tool, raw)
	if err != nil {
		return errResult(relayError(sess.PathMap, "", err, callTimeoutMsg).Error())
	}
	st, err := link.Poll(ctx, callID, deadline)
	if err != nil {
		return errResult(relayError(sess.PathMap, "", err, callTimeoutMsg).Error())
	}
	if st.State == hostproto.StateFailed {
		return errResult(relayError(sess.PathMap, "", &remoteFailure{msg: st.Error, what: callFailLabel}, callTimeoutMsg).Error())
	}
	return decodeResult(st.Output, name, tool)
}

func decodeResult(out *hostproto.CallOutput, name, tool string) *mcp.CallToolResult {
	if out == nil || len(out.Result) == 0 {
		return errResult(errInvalidText)
	}
	if len(out.Result) > maxUpstreamResultBytes {
		return errResult(fmt.Sprintf("result of %s/%s is larger than 4 MiB", name, tool))
	}
	var res mcp.CallToolResult
	if err := json.Unmarshal(out.Result, &res); err != nil {
		return errResult(errInvalidText)
	}
	if res.Content == nil {
		res.Content = []mcp.Content{}
	}
	return &res
}
