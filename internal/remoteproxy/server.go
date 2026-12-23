package remoteproxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/heartbeat"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

const (
	maxBodyBytes = 1 << 20
	Version      = "0.1.0"
	policyNote   = " Depending on the host's policy this runs immediately, runs and notifies the user, or waits for out-of-band user approval (the call may take minutes). The sandbox never holds credentials."
)

type ctxKey struct{}

type Server struct {
	Sessions  *Store
	Committer *Committer
	Upstream  UpstreamLink
	Now       func() time.Time
	inflight  sync.Map
	limiter   *callLimiter
	cache     toolCache
}

func NewServer(sessions *Store, c *Committer) *Server {
	return &Server{Sessions: sessions, Committer: c, limiter: newCallLimiter(maxSessionCalls)}
}

func (s *Server) Handler() http.Handler {
	sdk := mcp.NewStreamableHTTPHandler(s.serverFor, &mcp.StreamableHTTPOptions{
		DisableLocalhostProtection:   true,
		Stateless:                    true,
		MaxRequestBodyBytes:          maxBodyBytes,
		PropagateRequestCancellation: true,
	})
	return noOrigin(s.auth(postOnly(limitBody(s.route(sdk)))))
}

func prTool[In any](s *Server, srv *mcp.Server, sess Session, reqCtx context.Context, name, desc string, fn func(context.Context, Session, In) (string, error)) {
	mcp.AddTool(srv, &mcp.Tool{Name: name, Description: desc},
		func(ctx context.Context, _ *mcp.CallToolRequest, in In) (res *mcp.CallToolResult, out gate.Output, err error) {
			defer func() {
				if p := recover(); p != nil {
					slog.Error("tool handler panicked", "tool", name, "panic_type", fmt.Sprintf("%T", p))
					res = &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "internal error"}}}
					out, err = gate.Output{}, nil
				}
			}()
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			defer context.AfterFunc(reqCtx, cancel)()
			release, ok := s.limiter.acquire(sess.ID)
			if !ok {
				return nil, gate.Output{}, errors.New(errBusyText)
			}
			defer release()
			text, err := fn(ctx, sess, in)
			if err != nil {
				return nil, gate.Output{}, err
			}
			return nil, gate.Output{Stdout: text}, nil
		})
}

func serialized[In any](s *Server, kind, busy string, fn func(context.Context, Session, In) (string, error)) func(context.Context, Session, In) (string, error) {
	return func(ctx context.Context, sess Session, in In) (string, error) {
		mu, _ := s.inflight.LoadOrStore(kind+"\x00"+sess.ID, new(sync.Mutex))
		if !mu.(*sync.Mutex).TryLock() {
			return "", errors.New(busy)
		}
		defer mu.(*sync.Mutex).Unlock()
		return fn(ctx, sess, in)
	}
}

func (s *Server) serverFor(r *http.Request) *mcp.Server {
	sess, ok := r.Context().Value(ctxKey{}).(Session)
	if !ok {
		return nil
	}
	if name, ok := r.Context().Value(upstreamKey{}).(string); ok {
		return s.upstreamServer(sess, name, r.Context())
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: "gatekeeper-mcp", Version: Version}, nil)
	srv.AddReceivingMiddleware(heartbeat.Middleware(heartbeat.Interval))
	desc := "Commit the already-staged changes of a repository; the commit is signed on the host." + policyNote
	reqCtx := r.Context()
	prTool(s, srv, sess, reqCtx, hostproto.ToolPRCreate,
		"Open a GitHub pull request or GitLab merge request against a configured remote's repository."+policyNote, s.Committer.PRCreate)
	prTool(s, srv, sess, reqCtx, hostproto.ToolPRComment,
		"Comment on a pull request or merge request."+policyNote, s.Committer.PRComment)
	prTool(s, srv, sess, reqCtx, hostproto.ToolPRMerge,
		"Merge a pull request or merge request. Requires an approving review from someone other than the author and the host user on the current head commit."+policyNote, s.Committer.PRMerge)
	prTool(s, srv, sess, reqCtx, ToolPush,
		"Push a local branch to the same-named branch of a configured remote."+policyNote,
		serialized(s, "push", "another push of this session is still in progress", s.Committer.Push))
	prTool(s, srv, sess, reqCtx, hostproto.ToolGitFetch,
		"Fetch all branches of a configured remote into refs/remotes/<remote>/."+policyNote,
		serialized(s, "fetch", "another fetch of this session is still in progress", s.Committer.Fetch))
	mcp.AddTool(srv, &mcp.Tool{Name: ToolCommit, Description: desc},
		func(ctx context.Context, _ *mcp.CallToolRequest, in CommitInput) (res *mcp.CallToolResult, out gate.Output, err error) {
			defer func() {
				if p := recover(); p != nil {
					slog.Error("tool handler panicked", "tool", ToolCommit, "panic_type", fmt.Sprintf("%T", p))
					res = &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "internal error"}}}
					out, err = gate.Output{}, nil
				}
			}()
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			defer context.AfterFunc(reqCtx, cancel)()
			mu, _ := s.inflight.LoadOrStore(sess.ID, new(sync.Mutex))
			if !mu.(*sync.Mutex).TryLock() {
				return nil, gate.Output{}, fmt.Errorf("another commit of this session is still in progress")
			}
			defer mu.(*sync.Mutex).Unlock()
			text, err := s.Committer.Commit(ctx, sess, in)
			if err != nil {
				return nil, gate.Output{}, err
			}
			return nil, gate.Output{Stdout: text}, nil
		})
	return srv
}

func noOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Origin")) > 0 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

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

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := bearerToken(r)
		var sess Session
		if ok {
			sess, ok = s.Sessions.Lookup(tok)
		}
		if !ok {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess)))
	})
}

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

func ValidateListen(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !IsLoopbackHost(host) {
		return fmt.Errorf("listen address must be host:port on a loopback host")
	}
	return nil
}

var shutdownGrace = 30 * time.Second

func Serve(ctx context.Context, ln net.Listener, h http.Handler) error {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			return errors.Join(fmt.Errorf("shutdown: %w", err), srv.Close())
		}
		return nil
	}
}
