package remoteproxy

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/gate"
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
	inflight  sync.Map
}

func NewServer(sessions *Store, c *Committer) *Server {
	return &Server{Sessions: sessions, Committer: c}
}

func (s *Server) Handler() http.Handler {
	sdk := mcp.NewStreamableHTTPHandler(s.serverFor, &mcp.StreamableHTTPOptions{
		DisableLocalhostProtection:   true,
		Stateless:                    true,
		MaxRequestBodyBytes:          maxBodyBytes,
		PropagateRequestCancellation: true,
	})
	return noOrigin(s.auth(postOnly(limitBody(sdk))))
}

func (s *Server) serverFor(r *http.Request) *mcp.Server {
	sess, ok := r.Context().Value(ctxKey{}).(Session)
	if !ok {
		return nil
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: "gatekeeper-mcp", Version: Version}, nil)
	desc := "Commit the already-staged changes of a repository; the commit is signed on the host." + policyNote
	reqCtx := r.Context()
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
		srv.Shutdown(sctx)
		return nil
	}
}
