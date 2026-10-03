package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const upstreamToken = "E2E-UPSTREAM-SECRET"

type echoIn struct {
	Text string `json:"text"`
}

func echoServer() *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "0"}, nil)
	mcp.AddTool(s, &mcp.Tool{Name: "echo", Description: "echo text"}, func(_ context.Context, _ *mcp.CallToolRequest, a echoIn) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "echo:" + a.Text}}}, nil, nil
	})
	return s
}

// runStdioHelper is the child process of the stdio upstream test. MCP uses
// stdout only, so notices a race-enabled test binary may print on stderr do
// not disturb the stream.
func runStdioHelper() {
	if err := echoServer().Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

// withMCPPolicy adds an mcp: section: the echo tool of upstream "fake" runs at
// tier 0, everything else of it at tier 2.
func withMCPPolicy() cfgOverride {
	return func(m map[string]any) {
		m["mcp"] = map[string]any{
			"fake": map[string]any{
				"rules": []any{map[string]any{"tool": "echo", "tier": 0}},
			},
		}
	}
}

// startHTTPUpstream serves an MCP server over streamable HTTP that requires the
// bearer token, so a successful call proves the stored header was used.
func startHTTPUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	s := echoServer()
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+upstreamToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func connectAt(t *testing.T, s *server, path, token string) *mcp.ClientSession {
	t.Helper()
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	ct := &mcp.StreamableClientTransport{
		Endpoint:   "http://" + s.addrs.MCP + path,
		HTTPClient: &http.Client{Transport: bearer{token, tr}},
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "0"}, nil).Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatalf("connect %s: %v", path, err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func statusAt(t *testing.T, s *server, path, token string) int {
	t.Helper()
	req, err := http.NewRequest("POST", "http://"+s.addrs.MCP+path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func echoCall(t *testing.T, cs *mcp.ClientSession, text string) string {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": text}})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("echo failed: %s", textOf(res))
	}
	return textOf(res)
}

func httpUpstreamDefs(url string) map[string]json.RawMessage {
	return map[string]json.RawMessage{
		"fake": json.RawMessage(`{"type":"http","url":"` + url + `","headers":{"Authorization":"Bearer ` + upstreamToken + `"}}`),
	}
}

func TestUpstreamProxyEndToEnd(t *testing.T) {
	up := startHTTPUpstream(t)
	w := newWorld(t)
	w.remember(upstreamToken)
	w.writeConfig(t, withMCPPolicy())
	s := w.start(t)
	reg := w.register(t, s, "lab")

	views, err := s.admin.SetUpstreams(reg.ID, httpUpstreamDefs(up.URL))
	if err != nil || len(views) != 1 || views[0].Name != "fake" || views[0].Type != "http" {
		t.Fatalf("SetUpstreams = %+v, %v", views, err)
	}

	cs := connectAt(t, s, "/mcp/fake", reg.Token)
	if got := echoCall(t, cs, "hi"); got != "echo:hi" {
		t.Fatalf("call = %q", got)
	}
	// The git tools stay on /mcp and never leak into the upstream endpoint.
	core := connectAt(t, s, "/mcp", reg.Token)
	for tl, err := range core.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		if tl.Name == "echo" {
			t.Fatal("the core endpoint lists an upstream tool")
		}
	}

	// Restart: sessions, token lookup and the definition persist, and the first
	// call after the restart reconnects.
	if err := s.stop(); err != nil {
		t.Fatal(err)
	}
	s2 := w.start(t)
	cs2 := connectAt(t, s2, "/mcp/fake", reg.Token)
	if got := echoCall(t, cs2, "again"); got != "echo:again" {
		t.Fatalf("call after restart = %q", got)
	}

	// Revoke: the old token is refused on the upstream endpoint.
	if err := s2.admin.Revoke(reg.ID); err != nil {
		t.Fatal(err)
	}
	if code := statusAt(t, s2, "/mcp/fake", reg.Token); code != http.StatusUnauthorized {
		t.Fatalf("revoked token status = %d, want 401", code)
	}
	// The upstream bearer token must not be in any log line (checked again by
	// the world's cleanup).
	w.assertNoSecretsLogged()
}

// The sweep runs once a minute, which is too slow for an e2e test (its effect
// is covered at unit level); the token lookup itself refuses an expired session
// at once, which is what this test pins end to end.
func TestUpstreamEndpointRefusesAnExpiredSession(t *testing.T) {
	up := startHTTPUpstream(t)
	w := newWorld(t)
	w.remember(upstreamToken)
	w.writeConfig(t, withMCPPolicy())
	s := w.start(t)
	reg, err := s.admin.Register(admin.RegisterRequest{
		Label:     "short",
		PathMap:   []session.PathPair{{Container: "/workspace", Host: w.proj}},
		ExpiresIn: "2s",
	})
	if err != nil {
		t.Fatal(err)
	}
	w.remember(reg.Token)
	if _, err := s.admin.SetUpstreams(reg.ID, httpUpstreamDefs(up.URL)); err != nil {
		t.Fatal(err)
	}
	cs := connectAt(t, s, "/mcp/fake", reg.Token)
	if got := echoCall(t, cs, "hi"); got != "echo:hi" {
		t.Fatalf("call = %q", got)
	}
	deadline := time.Now().Add(10 * time.Second)
	for statusAt(t, s, "/mcp/fake", reg.Token) != http.StatusUnauthorized {
		if time.Now().After(deadline) {
			t.Fatal("the expired session's token is still accepted")
		}
		time.Sleep(100 * time.Millisecond)
	}
	w.assertNoSecretsLogged()
}

func helperPIDs(t *testing.T) []string {
	t.Helper()
	out, err := exec.Command("pgrep", "-f", "e2e-upstream-helper-marker").Output()
	if err != nil {
		return nil // pgrep exits 1 when nothing matches
	}
	return strings.Fields(string(out))
}

func TestUpstreamStdioProcessIsKilledOnRevoke(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("process group handling is Linux-only")
	}
	if _, err := exec.LookPath("pgrep"); err != nil {
		t.Skip("pgrep not available")
	}
	w := newWorld(t)
	w.writeConfig(t, withMCPPolicy())
	s := w.start(t)
	reg := w.register(t, s, "lab")

	def := map[string]any{
		"command": os.Args[0],
		"args":    []string{"-test.run=^$", "e2e-upstream-helper-marker"},
		"env":     map[string]string{"E2E_UPSTREAM_HELPER": "1"},
	}
	raw, err := json.Marshal(def)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.admin.SetUpstreams(reg.ID, map[string]json.RawMessage{"fake": raw}); err != nil {
		t.Fatal(err)
	}
	cs := connectAt(t, s, "/mcp/fake", reg.Token)
	if got := echoCall(t, cs, "x"); got != "echo:x" {
		t.Fatalf("call = %q", got)
	}
	if len(helperPIDs(t)) == 0 {
		t.Fatal("the stdio upstream process is not running")
	}
	if err := s.admin.Revoke(reg.ID); err != nil {
		t.Fatal(err)
	}
	// The kill runs in the background after the revoke response.
	deadline := time.Now().Add(5 * time.Second)
	for len(helperPIDs(t)) > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the stdio upstream process survived the revoke: %v", helperPIDs(t))
		}
		time.Sleep(50 * time.Millisecond)
	}
}
