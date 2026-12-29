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
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/heartbeat"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

const maxProxyArgsBytes = 16 << 10

type upstreamKey struct{}

type upstreamRef struct {
	name string
	def  upstream.Def
}

// proxy serves /mcp/<name>: one registered upstream of the caller's session.
type proxy struct {
	*Upstreams
	notify *ToolNotifier
	beat   time.Duration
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
	s := mcp.NewServer(&mcp.Implementation{Name: "gatekeeper-mcp/" + ref.name, Version: Version}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{ListChanged: true}},
	})
	defer s.AddReceivingMiddleware(heartbeat.Middleware(px.beat))
	px.notify.watch(reqCtx, sess.ID, upstreamRef{name: ref.name, def: px.pool.Resolve(sess.ID, ref.name, ref.def)}, s)
	l, err := px.listing(reqCtx, sess.ID, ref)
	if err != nil {
		slog.Warn("upstream tools unavailable", "session_id", sess.ID, "upstream", ref.name, "error", err)
		if upstream.IsAuthError(err) {
			s.AddReceivingMiddleware(px.callAfterLogin(sess, ref, reqCtx))
		}
		return s
	}
	b := bound{sess: sess, reqCtx: reqCtx}
	for _, t := range l.tools {
		px.addTool(s, sess, ref, t, b)
	}
	if len(l.hidden) > 0 {
		// Hidden tools stay registered and only leave tools/list: MCPHidden is a
		// listing hint, not an authority. A tool hidden by the server default can
		// still be allowed by an argument-conditional rule, so every call goes
		// through Gate.Do, where Evaluate decides.
		s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				res, err := next(ctx, method, req)
				if lr, ok := res.(*mcp.ListToolsResult); ok && err == nil {
					lr.Tools = slices.DeleteFunc(lr.Tools, func(t *mcp.Tool) bool { return l.hidden[t.Name] })
				}
				return res, err
			}
		})
	}
	return s
}

func (px *proxy) addTool(s *mcp.Server, sess session.Session, ref upstreamRef, t *mcp.Tool, b bound) {
	tool := t.Name
	s.AddTool(t, func(ctx context.Context, req *mcp.CallToolRequest) (res *mcp.CallToolResult, err error) {
		defer func() {
			if p := recover(); p != nil {
				slog.Error("proxy handler panicked", "upstream", ref.name, "tool", tool, "panic_type", fmt.Sprintf("%T", p))
				res, err = errResult("internal error"), nil
			}
		}()
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(b.reqCtx, cancel)()
		return px.call(ctx, sess, ref, tool, req.Params.Arguments), nil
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

// invoke runs one tool call of an upstream through the gate. Every refusal is an
// error; only the approved bytes are sent to the upstream.
func (u *Upstreams) invoke(ctx context.Context, deadline time.Time, sess session.Session, ref upstreamRef, tool string, raw json.RawMessage) (*mcp.CallToolResult, error) {
	caller := ctx
	full := "mcp:" + ref.name + "/" + tool
	// raw is copied once: the bytes shown for approval, hashed for the audit and
	// sent to the upstream are this one slice, so what runs is what was approved.
	raw = slices.Clone(raw)
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage("{}")
	}
	// facts are the only thing audited: names and a hash, never argument values.
	facts := map[string]string{"server": ref.name, "tool": tool}
	if sess.Host != "" {
		facts["session_host"] = sess.Host
	}
	var argNames []string
	if names, sum, err := argSummary(raw); err == nil {
		argNames = names
		facts["arg_names"] = strings.Join(names, ",")
		facts["args_sha256"] = sum
	}
	if err := u.deps.Gate.Admit(sess, full, facts); err != nil {
		return nil, err
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, raw, "", "  "); err != nil {
		return nil, u.deps.Gate.Reject(sess, full, facts, "arguments are not valid JSON")
	}
	if pretty.Len() > maxProxyArgsBytes {
		return nil, u.deps.Gate.Reject(sess, full, facts, "arguments are larger than 16 KiB")
	}
	// Any ScalarArgs error (duplicate or case-colliding keys, bad UTF-8,
	// control characters, null, trailing data, ...) refuses the call before any
	// policy decision: what the policy saw must be what the upstream parses.
	// The reason is fixed so it can never echo input.
	scalars, err := policy.ScalarArgs(raw)
	if err != nil {
		return nil, u.deps.Gate.Reject(sess, full, facts, "arguments are not acceptable")
	}
	cfg := u.deps.Policy()
	if cfg == nil {
		return nil, u.deps.Gate.Reject(sess, full, facts, "no policy loaded")
	}
	var result *mcp.CallToolResult
	req := gate.Request{
		Policy:  cfg,
		Session: sess,
		Tool:    full,
		Action: policy.Action{
			Tool: full, Args: scalars, Profile: sess.Profile, SessionHost: sess.Host, Unsandboxed: sess.Unsandboxed,
			SessionID: sess.ID, SessionLabel: sess.Label, ArgNames: argNames, ArgsHash: facts["args_sha256"], ServerHash: ref.def.Hash(),
		},
		Desc: approval.Desc{Tool: full, Facts: map[string]string{
			"server": ref.name, "tool": tool, "arguments": pretty.String(),
		}},
		AuditFacts: facts,
		// The tier 1 notification goes to a phone: argument names, no values.
		InfoSummary: approval.Summarize(approval.Desc{Tool: full, Facts: map[string]string{"args": facts["arg_names"]}}),
		Run: func(ctx context.Context) (gate.Output, error) {
			// The gate audits this error text as result.error: only the
			// pool's value-free errors may be returned from here.
			tooLarge := fmt.Errorf("result of %s/%s is larger than 4 MiB", ref.name, tool)
			var res *mcp.CallToolResult
			err := u.afterLogin(caller, ctx, deadline, ref.name, upstream.RefusedBeforeRunning, func() error {
				cur, ok, lerr := u.lookupDef(sess.ID, ref.name)
				if lerr != nil {
					return errors.New("upstream definition unavailable")
				}
				if !ok || cur.Hash() != ref.def.Hash() {
					return errors.New("upstream changed while waiting for approval")
				}
				var cerr error
				res, cerr = u.pool.Call(ctx, sess.ID, ref.name, ref.def, tool, raw)
				return cerr
			})
			if errors.Is(err, upstream.ErrResultTooLarge) {
				return gate.Output{}, tooLarge
			}
			if err != nil {
				return gate.Output{}, err
			}
			b, merr := json.Marshal(res)
			if merr != nil {
				return gate.Output{}, errors.New("result could not be encoded")
			}
			if len(b) > upstream.MaxResultBytes {
				return gate.Output{}, tooLarge
			}
			result = res
			return gate.Output{}, nil
		},
	}
	if _, err := u.deps.Gate.Do(ctx, req); err != nil {
		return nil, err
	}
	return result, nil
}

func (u *Upstreams) call(ctx context.Context, sess session.Session, ref upstreamRef, tool string, raw json.RawMessage) *mcp.CallToolResult {
	res, err := u.invoke(ctx, time.Now().Add(u.loginBudget), sess, ref, tool, raw)
	if err != nil {
		return errResult(err.Error())
	}
	return res
}
