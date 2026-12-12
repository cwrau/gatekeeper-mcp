package remoteproxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

type serverRig struct {
	*rig
	srv    *httptest.Server
	server *Server
	store  *Store
	token  string
}

func newServerRig(t *testing.T) *serverRig {
	t.Helper()
	r := newRig(t)
	store := OpenStore(t.TempDir() + "/state")
	tok, _ := NewToken()
	r.sess.ID = "local-1"
	r.sess.TokenHash = HashToken(tok)
	r.sess.Upstreams = []string{"alpha", "beta"}
	if err := store.Add(r.sess); err != nil {
		t.Fatal(err)
	}
	r.c.Roots = store.Roots
	server := NewServer(store, r.c)
	srv := httptest.NewServer(server.Handler())
	t.Cleanup(srv.Close)
	return &serverRig{rig: r, srv: srv, token: tok, store: store, server: server}
}

func (s *serverRig) connect(t *testing.T) *mcp.ClientSession {
	t.Helper()
	tr := &mcp.StreamableClientTransport{Endpoint: s.srv.URL, HTTPClient: &http.Client{Transport: bearer{s.token}}}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(context.Background(), tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func textOf(res *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

func TestServerListsTheCommitAndPRTools(t *testing.T) {
	s := newServerRig(t)
	cs := s.connect(t)
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"git_commit", "git_fetch", "git_push", "pr_comment", "pr_create", "pr_merge"}) {
		t.Fatalf("tools = %v", names)
	}
	for _, tool := range res.Tools {
		if tool.Name != "git_commit" {
			continue
		}
		schema, _ := tool.InputSchema.(map[string]any)
		props, _ := schema["properties"].(map[string]any)
		if _, ok := props["repo_path"]; !ok || len(props) != 2 {
			t.Fatalf("schema = %v", schema)
		}
		if _, ok := props["message"]; !ok {
			t.Fatalf("schema = %v", schema)
		}
	}
}

func TestServerGitCommitOverMCP(t *testing.T) {
	s := newServerRig(t)
	s.stage("b.txt", "b\n")
	cs := s.connect(t)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "git_commit", Arguments: map[string]any{"repo_path": "/workspace", "message": "feat: b"},
	})
	if err != nil || res.IsError {
		t.Fatalf("res=%v err=%v", res, err)
	}
	if !strings.Contains(textOf(res), "feat: b") {
		t.Fatalf("text = %q", textOf(res))
	}
	if got := runGit(t, s.repo, "log", "-1", "--format=%s"); got != "feat: b" {
		t.Fatalf("log = %q", got)
	}
}

func TestServerToolErrorIsScrubbed(t *testing.T) {
	s := newServerRig(t)
	s.stage("b.txt", "b\n")
	s.host.failWith = "boom at " + s.repo + "/f and /root/.ssh/id"
	cs := s.connect(t)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "git_commit", Arguments: map[string]any{"repo_path": "/workspace", "message": "feat: b"},
	})
	if err != nil || !res.IsError {
		t.Fatalf("res=%v err=%v", res, err)
	}
	text := textOf(res)
	if strings.Contains(text, s.repo) || strings.Contains(text, "/root") || !strings.Contains(text, "/workspace/f") {
		t.Fatalf("text = %q", text)
	}
}

func TestServerRequiresBearer(t *testing.T) {
	s := newServerRig(t)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	for name, hdr := range map[string]map[string]string{
		"none":       {},
		"wrong":      {"Authorization": "Bearer nope"},
		"bare":       {"Authorization": "Bearer"},
		"basic":      {"Authorization": "Basic " + s.token},
		"two tokens": {"Authorization": "Bearer " + s.token + " x"},
	} {
		req, _ := http.NewRequest(http.MethodPost, s.srv.URL, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
}

func TestServerRefusesOriginAndOtherMethods(t *testing.T) {
	s := newServerRig(t)
	do := func(method string, hdr map[string]string, body string) int {
		req, _ := http.NewRequest(method, s.srv.URL, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+s.token)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	if got := do(http.MethodPost, map[string]string{"Origin": "https://evil.example"}, body); got != http.StatusForbidden {
		t.Errorf("origin: %d", got)
	}
	if got := do(http.MethodGet, nil, ""); got != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", got)
	}
	if got := do(http.MethodDelete, nil, ""); got != http.StatusMethodNotAllowed {
		t.Errorf("DELETE: %d", got)
	}
	if got := do(http.MethodPost, nil, strings.Repeat("x", maxBodyBytes+1)); got != http.StatusRequestEntityTooLarge {
		t.Errorf("big body: %d", got)
	}
}

func TestServerRevokedSessionStopsWorkingWithoutRestart(t *testing.T) {
	s := newServerRig(t)
	cs := s.connect(t)
	if _, err := cs.ListTools(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.Remove("local-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.ListTools(context.Background(), nil); err == nil {
		t.Fatal("revoked session still served")
	}
}

func TestServerRejectsConcurrentCommitsOfOneSession(t *testing.T) {
	s := newServerRig(t)
	s.stage("b.txt", "b\n")
	release := make(chan struct{})
	started := make(chan struct{})
	s.host.buildCommit = func(args hostproto.CommitArgs) ([]byte, error) {
		close(started)
		<-release
		return gitCommitObject(t, s.repo, args)
	}
	cs := s.connect(t)
	done := make(chan *mcp.CallToolResult, 1)
	go func() {
		res, _ := cs.CallTool(context.Background(), &mcp.CallToolParams{
			Name: "git_commit", Arguments: map[string]any{"repo_path": "/workspace", "message": "feat: b"},
		})
		done <- res
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("first call never reached the host")
	}
	cs2 := s.connect(t)
	res, err := cs2.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "git_commit", Arguments: map[string]any{"repo_path": "/workspace", "message": "feat: c"},
	})
	if err != nil || !res.IsError || !strings.Contains(textOf(res), "in progress") {
		t.Fatalf("res=%v err=%v", res, err)
	}
	close(release)
	if res := <-done; res == nil || res.IsError {
		t.Fatalf("first call failed: %v", res)
	}
}

func TestValidateListen(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:8080", "[::1]:1", "localhost:9"} {
		if err := ValidateListen(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:80", ":80", "10.1.2.3:80", "example.com:80", "127.0.0.1", ""} {
		if err := ValidateListen(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestServeWaitsForAnInFlightRequestAtShutdown(t *testing.T) {
	if shutdownGrace < 30*time.Second {
		t.Fatalf("shutdownGrace = %s", shutdownGrace)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		if _, err := w.Write([]byte("done")); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- Serve(ctx, ln, h) }()
	got := make(chan string, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String())
		if err != nil {
			got <- err.Error()
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		got <- string(b)
	}()
	<-started
	cancel()
	select {
	case err := <-served:
		t.Fatalf("Serve returned with a request in flight: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	if body := <-got; body != "done" {
		t.Fatalf("response = %q", body)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}
