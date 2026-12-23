package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/mcpname"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/tools"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

type UpstreamInfo struct {
	Name string
	Type string
}

type Upstreams struct {
	deps     *tools.Deps
	sessions *session.Store
	pool     *upstream.Pool

	loginBudget time.Duration
}

func NewUpstreams(deps *tools.Deps, sessions *session.Store, pool *upstream.Pool) *Upstreams {
	return &Upstreams{deps: deps, sessions: sessions, pool: pool, loginBudget: loginBudget}
}

var validToolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

func ValidToolName(s string) bool { return validToolName.MatchString(s) }

func (u *Upstreams) lookup(sessionID, name string) (upstream.Def, bool) {
	def, ok, _ := u.lookupDef(sessionID, name)
	return def, ok
}

func (u *Upstreams) lookupDef(sessionID, name string) (upstream.Def, bool, error) {
	if u.pool == nil || !mcpname.Valid(name) {
		return upstream.Def{}, false, nil
	}
	stored, err := u.sessions.Upstreams(sessionID)
	if err != nil {
		return upstream.Def{}, false, err
	}
	for _, s := range stored {
		if s.Name != name {
			continue
		}
		def, perr := upstream.ParseDef(s.Definition)
		if perr != nil {
			slog.Warn("stored upstream definition is invalid", "session_id", sessionID, "upstream", name)
			return upstream.Def{}, false, nil //nolint:nilerr // an unparsable stored definition counts as absent; its parse error may echo secret values
		}
		return def, true, nil
	}
	return upstream.Def{}, false, nil
}

func (u *Upstreams) List(sess session.Session) []UpstreamInfo {
	if u.pool == nil {
		return nil
	}
	stored, err := u.sessions.Upstreams(sess.ID)
	if err != nil {
		return nil
	}
	var out []UpstreamInfo
	for _, s := range stored {
		if !mcpname.Valid(s.Name) {
			continue
		}
		def, perr := upstream.ParseDef(s.Definition)
		if perr != nil {
			continue
		}
		out = append(out, UpstreamInfo{Name: s.Name, Type: string(def.Kind())})
	}
	return out
}

type listing struct {
	tools  []*mcp.Tool
	hidden map[string]bool
}

func (u *Upstreams) listing(ctx context.Context, sessionID string, ref upstreamRef) (listing, error) {
	upTools, err := u.pool.Tools(ctx, sessionID, ref.name, ref.def)
	if err != nil {
		return listing{}, err
	}
	cfg := u.deps.Policy()
	probe := mcp.NewServer(&mcp.Implementation{Name: "probe", Version: Version}, nil)
	l := listing{hidden: map[string]bool{}}
	for _, t := range upTools {
		nt, ok := usable(probe, ref.name, t)
		if !ok {
			continue
		}
		if cfg != nil && cfg.MCPHidden(ref.name, t.Name) {
			l.hidden[t.Name] = true
		}
		l.tools = append(l.tools, nt)
	}
	return l, nil
}

func usable(probe *mcp.Server, server string, t *mcp.Tool) (nt *mcp.Tool, ok bool) {
	if !validToolName.MatchString(t.Name) {
		slog.Warn("upstream tool skipped: invalid name", "upstream", server, "name_bytes", len(t.Name))
		return nil, false
	}
	schema, isMap := t.InputSchema.(map[string]any)
	if !isMap || schema["type"] != "object" {
		slog.Warn("upstream tool skipped: input schema is not an object", "upstream", server, "tool", t.Name)
		return nil, false
	}
	nt = &mcp.Tool{
		Name:         t.Name,
		Title:        t.Title,
		Description:  t.Description,
		InputSchema:  t.InputSchema,
		OutputSchema: t.OutputSchema,
		Annotations:  t.Annotations,
	}
	defer func() {
		if recover() != nil {
			slog.Warn("upstream tool skipped: the SDK refused its definition", "upstream", server, "tool", t.Name)
			nt, ok = nil, false
		}
	}()
	probe.AddTool(nt, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, nil })
	return nt, true
}

func (u *Upstreams) Tools(ctx context.Context, sess session.Session, name string) ([]*mcp.Tool, bool, error) {
	def, ok := u.lookup(sess.ID, name)
	if !ok {
		return nil, false, nil
	}
	l, err := u.listing(ctx, sess.ID, upstreamRef{name: name, def: def})
	if err != nil {
		return nil, true, err
	}
	var out []*mcp.Tool
	for _, t := range l.tools {
		if !l.hidden[t.Name] {
			out = append(out, t)
		}
	}
	return out, true, nil
}

func (u *Upstreams) Call(ctx context.Context, sess session.Session, name, tool string, raw json.RawMessage) (*mcp.CallToolResult, error) {
	if !validToolName.MatchString(tool) {
		return nil, errors.New("invalid tool name")
	}
	def, ok := u.lookup(sess.ID, name)
	if !ok {
		return nil, errors.New("unknown upstream")
	}
	ref := upstreamRef{name: name, def: def}
	deadline := time.Now().Add(u.loginBudget)
	var l listing
	lerr := u.afterLogin(ctx, ctx, deadline, name, upstream.IsAuthError, func() (err error) {
		l, err = u.listing(ctx, sess.ID, ref)
		return err
	})
	if errors.Is(lerr, upstream.ErrCapacity) {
		return nil, upstream.ErrCapacity
	}
	if _, waited := errors.AsType[loginError](lerr); waited || upstream.IsAuthError(lerr) {
		return nil, errors.New(gate.BoundReason(lerr.Error()))
	}
	if lerr != nil || !slices.ContainsFunc(l.tools, func(t *mcp.Tool) bool { return t.Name == tool }) {
		return nil, fmt.Errorf("unknown tool %q", tool)
	}
	res, err := u.invoke(ctx, deadline, sess, ref, tool, raw)
	if err != nil {
		return nil, errors.New(gate.BoundReason(err.Error()))
	}
	return res, nil
}
