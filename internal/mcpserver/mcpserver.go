// Package mcpserver exposes the tool handlers as a stateless MCP server over
// streamable HTTP. Every request is authenticated with a session bearer token
// and served by a fresh mcp.Server bound to that request's session, so a token
// can never be paired with another session's MCP session id.
package mcpserver

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/heartbeat"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/tools"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

const (
	// maxBodyBytes caps every request body.
	maxBodyBytes = 1 << 20
	// Version is the server version announced to MCP clients.
	Version = "0.1.0"
)

type ctxKey struct{}

// Option configures Handler.
type Option func(*options)

type options struct {
	pool   *upstream.Pool
	notify *ToolNotifier
}

// WithUpstreams enables /mcp/<name> upstream endpoints backed by pool.
func WithUpstreams(p *upstream.Pool) Option { return func(o *options) { o.pool = p } }

// Handler serves the MCP endpoint. Checks run in this order for every method:
// Origin (403), bearer auth (401), method (405), body size (413), routing (404).
//
// Handler works on a copy of d. If d.AllRoots is nil it is set to the host roots
// of all sessions currently in the store, so the shadow-directory reachability
// check sees every session's roots. Without WithUpstreams every /mcp/<name> is
// a 404.
func Handler(d *tools.Deps, sessions *session.Store, opts ...Option) http.Handler {
	var o options
	for _, f := range opts {
		f(&o)
	}
	deps := *d
	if deps.AllRoots == nil {
		deps.AllRoots = func() []string { return HostRoots(sessions) }
	}
	if o.notify == nil {
		o.notify = NewToolNotifier()
	}
	px := &proxy{Upstreams: NewUpstreams(&deps, sessions, o.pool), notify: o.notify, beat: heartbeat.Interval}
	sdk := mcp.NewStreamableHTTPHandler(serverFor(&deps, px), &mcp.StreamableHTTPOptions{
		// The SDK's localhost check rejects a loopback connection carrying a
		// non-localhost Host header, which is what the sandbox sends when it
		// reaches the host via host.docker.internal. Origin rejection and the
		// bearer token cover DNS rebinding.
		DisableLocalhostProtection:   true,
		Stateless:                    true,
		MaxRequestBodyBytes:          maxBodyBytes,
		PropagateRequestCancellation: true,
	})
	return noOrigin(auth(sessions, postOnly(limitBody(px.route(sdk)))))
}

func HostRoots(sessions *session.Store) []string {
	var roots []string
	for _, s := range sessions.List() {
		for _, p := range s.PathMap {
			roots = append(roots, p.Host)
		}
	}
	return roots
}

// serverFor builds the per-request server from the session auth put in the
// request context; without one it returns nil, so no tools are ever served.
// A request routed to an upstream gets that upstream's proxy server.
func serverFor(d *tools.Deps, px *proxy) func(*http.Request) *mcp.Server {
	return func(r *http.Request) *mcp.Server {
		sess, ok := r.Context().Value(ctxKey{}).(session.Session)
		if !ok {
			return nil
		}
		if ref, ok := r.Context().Value(upstreamKey{}).(upstreamRef); ok {
			return px.server(sess, ref, r.Context())
		}
		return newServer(d, bound{sess: sess, reqCtx: r.Context()})
	}
}

// noOrigin refuses browser-originated requests: MCP clients never send Origin.
func noOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Origin")) > 0 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// bearerToken extracts the token from exactly one "Bearer <token>" header
// (scheme case-insensitive, one space, no whitespace inside the token).
func bearerToken(r *http.Request) (string, bool) {
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 {
		return "", false
	}
	scheme, tok, ok := strings.Cut(vals[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return "", false
	}
	return tok, true
}

func auth(sessions *session.Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := bearerToken(r)
		if !ok {
			unauthorized(w)
			return
		}
		sess, ok := sessions.Lookup(tok)
		if !ok {
			unauthorized(w)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess)))
	})
}

// unauthorized is the one response for every authentication failure.
func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

// postOnly lets only POST reach the SDK: the stateless transport has no use for
// GET (SSE) or DELETE. Defence in depth: the SDK also answers 405.
func postOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > maxBodyBytes {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		next.ServeHTTP(w, r)
	})
}

// bound ties a server to one authenticated session and to the HTTP request it
// was built for. In stateless mode the SDK does not cancel a running tool when
// the client disconnects, so guard cancels it from reqCtx: a blocked tier 2
// call then cancels its approval instead of waiting for the timeout.
type bound struct {
	sess   session.Session
	reqCtx context.Context
}

// guard turns a panic in fn into a generic error result: the log line and the
// result carry the tool name and panic type only, never panic values.
func guard[In any](name string, b bound, fn func(context.Context, session.Session, In) (gate.Output, error)) mcp.ToolHandlerFor[In, gate.Output] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in In) (res *mcp.CallToolResult, out gate.Output, err error) {
		defer func() {
			if p := recover(); p != nil {
				slog.Error("tool handler panicked", "tool", name, "panic_type", fmt.Sprintf("%T", p))
				res = &mcp.CallToolResult{
					IsError: true,
					Content: []mcp.Content{&mcp.TextContent{Text: "internal error"}},
				}
				out, err = gate.Output{}, nil
			}
		}()
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(b.reqCtx, cancel)()
		out, err = fn(ctx, b.sess, in)
		return nil, out, err
	}
}

func addTool[In any](s *mcp.Server, b bound, name, desc string, fn func(context.Context, session.Session, In) (gate.Output, error)) {
	mcp.AddTool(s, &mcp.Tool{Name: name, Description: desc}, guard(name, b, fn))
}

const policyNote = " Depending on the host's policy this runs immediately, runs and notifies the user, or waits for out-of-band user approval (the call may take minutes). The sandbox never holds credentials."

func newServer(d *tools.Deps, b bound) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "gatekeeper-mcp", Version: Version}, nil)
	s.AddReceivingMiddleware(heartbeat.Middleware(heartbeat.Interval))
	commit := "Commit the already-staged changes of a repository; the commit is not signed."
	if d.Sign {
		commit = "Commit the already-staged changes of a repository; the commit is signed on the host."
	}
	addTool(s, b, "git_commit", commit+policyNote, d.GitCommit)
	addTool(s, b, "git_push",
		"Push a local branch to the same-named branch of a configured remote."+policyNote, d.GitPush)
	addTool(s, b, "git_fetch",
		"Fetch all branches of a configured remote into refs/remotes/<remote>/."+policyNote, d.GitFetch)
	addTool(s, b, "pr_create",
		"Open a GitHub pull request or GitLab merge request against a configured remote's repository."+policyNote, d.PRCreate)
	addTool(s, b, "pr_comment",
		"Comment on a pull request or merge request."+policyNote, d.PRComment)
	addTool(s, b, "pr_merge",
		"Merge a pull request or merge request. Requires an approving review from someone other than the author and the host user on the current head commit."+policyNote, d.PRMerge)
	return s
}
