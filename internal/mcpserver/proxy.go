package mcpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/mcpname"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/tools"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

const (
	maxProxyArgsBytes   = 16 << 10
	maxProxyResultBytes = 4 << 20
)

type upstreamKey struct{}

type upstreamRef struct {
	name string
	def  upstream.Def
}

// proxy serves /mcp/<name>: one registered upstream of the caller's session.
type proxy struct {
	deps     *tools.Deps
	sessions *session.Store
	pool     *upstream.Pool
}

// lookup finds the session's upstream <name> and parses its stored definition.
func (px *proxy) lookup(sessionID, name string) (upstream.Def, bool) {
	if px.pool == nil || !mcpname.Valid(name) {
		return upstream.Def{}, false
	}
	stored, err := px.sessions.Upstreams(sessionID)
	if err != nil {
		return upstream.Def{}, false
	}
	for _, u := range stored {
		if u.Name != name {
			continue
		}
		def, perr := upstream.ParseDef(u.Definition)
		if perr != nil {
			slog.Warn("stored upstream definition is invalid", "session_id", sessionID, "upstream", name)
			return upstream.Def{}, false
		}
		return def, true
	}
	return upstream.Def{}, false
}

// route sends /mcp/<name> to the upstream server and everything else to next.
// Unknown or invalid upstreams are the plain 404 of any unknown path.
func (px *proxy) route(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, isUpstream := strings.CutPrefix(r.URL.Path, "/mcp/")
		if !isUpstream {
			next.ServeHTTP(w, r)
			return
		}
		sess, _ := r.Context().Value(ctxKey{}).(session.Session)
		def, ok := px.lookup(sess.ID, name)
		if !ok {
			http.NotFound(w, r)
			return
		}
		ctx := context.WithValue(r.Context(), upstreamKey{}, upstreamRef{name: name, def: def})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// server builds the per-request server for one upstream: its cached tools minus
// those the policy hides from the listing, each behind the gate. An unreachable upstream gives
// an empty tool list.
func (px *proxy) server(sess session.Session, ref upstreamRef, reqCtx context.Context) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "gatekeeper-mcp/" + ref.name, Version: Version}, nil)
	upTools, err := px.pool.Tools(reqCtx, sess.ID, ref.name, ref.def)
	if err != nil {
		slog.Warn("upstream tools unavailable", "session_id", sess.ID, "upstream", ref.name, "error", err)
		return s
	}
	cfg := px.deps.Policy()
	b := bound{sess: sess, reqCtx: reqCtx}
	hidden := map[string]bool{}
	for _, t := range upTools {
		if cfg != nil && cfg.MCPHidden(ref.name, t.Name) {
			hidden[t.Name] = true
		}
		px.addTool(s, sess, ref, t, b)
	}
	if len(hidden) > 0 {
		// Hidden tools stay registered and only leave tools/list: MCPHidden is a
		// listing hint, not an authority. A tool hidden by the server default can
		// still be allowed by an argument-conditional rule, so every call goes
		// through Gate.Do, where Evaluate decides.
		s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				res, err := next(ctx, method, req)
				if lr, ok := res.(*mcp.ListToolsResult); ok && err == nil {
					lr.Tools = slices.DeleteFunc(lr.Tools, func(t *mcp.Tool) bool { return hidden[t.Name] })
				}
				return res, err
			}
		})
	}
	return s
}

// validToolName bounds upstream-provided tool names: "/" would make the audit
// name mcp:<server>/<tool> ambiguous, and look-alike or zero-width characters
// could mislead a human on the approval page.
var validToolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

func (px *proxy) addTool(s *mcp.Server, sess session.Session, ref upstreamRef, t *mcp.Tool, b bound) {
	if !validToolName.MatchString(t.Name) {
		slog.Warn("upstream tool skipped: invalid name", "upstream", ref.name, "name_bytes", len(t.Name))
		return
	}
	schema, ok := t.InputSchema.(map[string]any)
	if !ok || schema["type"] != "object" {
		slog.Warn("upstream tool skipped: input schema is not an object", "upstream", ref.name, "tool", t.Name)
		return
	}
	nt := &mcp.Tool{
		Name:         t.Name,
		Title:        t.Title,
		Description:  t.Description,
		InputSchema:  t.InputSchema,
		OutputSchema: t.OutputSchema,
		Annotations:  t.Annotations,
	}
	defer func() {
		if recover() != nil {
			slog.Warn("upstream tool skipped: the SDK refused its definition", "upstream", ref.name, "tool", t.Name)
		}
	}()
	s.AddTool(nt, func(ctx context.Context, req *mcp.CallToolRequest) (res *mcp.CallToolResult, err error) {
		defer func() {
			if p := recover(); p != nil {
				slog.Error("proxy handler panicked", "upstream", ref.name, "tool", t.Name, "panic_type", fmt.Sprintf("%T", p))
				res, err = errResult("internal error"), nil
			}
		}()
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(b.reqCtx, cancel)()
		return px.call(ctx, sess, ref, t.Name, req.Params.Arguments), nil
	})
}

func errResult(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: gate.BoundReason(msg)}}}
}

// argSummary returns the sorted top-level argument names and the SHA-256 of the
// canonical (sorted-key) arguments, for the audit log.
func argSummary(raw []byte) (names []string, sum string, err error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, "", err
	}
	if m, ok := v.(map[string]any); ok {
		for k := range m {
			names = append(names, k)
		}
		slices.Sort(names)
	}
	canon, err := json.Marshal(v)
	if err != nil {
		return nil, "", err
	}
	h := sha256.Sum256(canon)
	return names, hex.EncodeToString(h[:]), nil
}

// call runs one tool call of an upstream through the gate. Every refusal is a
// tool error result; only the approved bytes are sent to the upstream.
func (px *proxy) call(ctx context.Context, sess session.Session, ref upstreamRef, tool string, raw json.RawMessage) *mcp.CallToolResult {
	full := "mcp:" + ref.name + "/" + tool
	// raw is copied once: the bytes shown for approval, hashed for the audit and
	// sent to the upstream are this one slice, so what runs is what was approved.
	raw = slices.Clone(raw)
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage("{}")
	}
	// facts are the only thing audited: names and a hash, never argument values.
	facts := map[string]string{"server": ref.name, "tool": tool}
	if names, sum, err := argSummary(raw); err == nil {
		facts["arg_names"] = strings.Join(names, ",")
		facts["args_sha256"] = sum
	}
	if err := px.deps.Gate.Admit(sess, full, facts); err != nil {
		return errResult(err.Error())
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, raw, "", "  "); err != nil {
		return errResult(px.deps.Gate.Reject(sess, full, facts, "arguments are not valid JSON").Error())
	}
	if pretty.Len() > maxProxyArgsBytes {
		return errResult(px.deps.Gate.Reject(sess, full, facts, "arguments are larger than 16 KiB").Error())
	}
	// Any ScalarArgs error (duplicate or case-colliding keys, bad UTF-8,
	// control characters, null, trailing data, ...) refuses the call before any
	// policy decision: what the policy saw must be what the upstream parses.
	// The reason is fixed so it can never echo input.
	scalars, err := policy.ScalarArgs(raw)
	if err != nil {
		return errResult(px.deps.Gate.Reject(sess, full, facts, "arguments are not acceptable").Error())
	}
	cfg := px.deps.Policy()
	if cfg == nil {
		return errResult(px.deps.Gate.Reject(sess, full, facts, "no policy loaded").Error())
	}
	var result *mcp.CallToolResult
	req := gate.Request{
		Policy:  cfg,
		Session: sess,
		Tool:    full,
		Action:  policy.Action{Tool: tool, Server: ref.name, Args: scalars, Profile: sess.Profile},
		Desc: approval.Desc{Tool: full, Facts: map[string]string{
			"server": ref.name, "tool": tool, "arguments": pretty.String(),
		}},
		AuditFacts: facts,
		// The tier 1 notification goes to a phone: argument names, no values.
		InfoSummary: approval.Summarize(approval.Desc{Tool: full, Facts: map[string]string{"args": facts["arg_names"]}}),
		Run: func(ctx context.Context) (gate.Output, error) {
			// The gate audits this error text as result.error: only the
			// pool's value-free errors may be returned from here.
			res, err := px.pool.Call(ctx, sess.ID, ref.name, ref.def, tool, raw)
			if err != nil {
				return gate.Output{}, err
			}
			b, merr := json.Marshal(res)
			if merr != nil {
				return gate.Output{}, errors.New("result could not be encoded")
			}
			if len(b) > maxProxyResultBytes {
				return gate.Output{}, errors.New("result is larger than 4 MiB")
			}
			result = res
			return gate.Output{}, nil
		},
	}
	if _, err := px.deps.Gate.Do(ctx, req); err != nil {
		return errResult(err.Error())
	}
	return result
}
