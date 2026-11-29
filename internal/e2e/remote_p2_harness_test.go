package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/app"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/cli"
	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

const (
	stubName   = "stub"
	stubSecret = "P2-STUB-SECRET-9f3a41"
	argSecret  = "ARG-SENTINEL-VALUE-4711"
)

type stubInfo struct {
	PID    int    `json:"pid"`
	Cwd    string `json:"cwd"`
	Gen    string `json:"gen"`
	Secret string `json:"secret"`
}

func runStubHelper() {
	s := mcp.NewServer(&mcp.Implementation{Name: "stub", Version: "0"}, nil)
	add := func(name string, run func(args map[string]any) *mcp.CallToolResult) {
		s.AddTool(&mcp.Tool{Name: name, Description: "stub " + name, InputSchema: map[string]any{"type": "object"}},
			func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				var args map[string]any
				_ = json.Unmarshal(req.Params.Arguments, &args)
				return run(args), nil
			})
	}
	text := func(v string) *mcp.CallToolResult {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: v}}}
	}
	add("echo", func(args map[string]any) *mcp.CallToolResult {
		v, _ := args["text"].(string)
		res := text("echo:" + v)
		res.StructuredContent = map[string]any{"echo": v}
		return res
	})
	add("whoami", func(map[string]any) *mcp.CallToolResult {
		cwd, _ := os.Getwd()
		b, _ := json.Marshal(stubInfo{PID: os.Getpid(), Cwd: cwd, Gen: os.Getenv("E2E_STUB_GEN"), Secret: os.Getenv("E2E_STUB_SECRET")})
		return text(string(b))
	})
	add("write", func(map[string]any) *mcp.CallToolResult { return text("write:ok") })
	add("danger", func(map[string]any) *mcp.CallToolResult { return text("danger:ok") })
	if err := s.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func stubDefs(t *testing.T, marker, gen string) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"command": os.Args[0],
		"args":    []string{"-test.run=^$", marker},
		"env": map[string]string{
			"E2E_UPSTREAM_HELPER": "1", "E2E_UPSTREAM_STUB": "1", "E2E_STUB_GEN": gen, "E2E_STUB_SECRET": stubSecret,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]json.RawMessage{stubName: raw}
}

func stubMarker(t *testing.T) string {
	t.Helper()
	requireProcessTools(t)
	m := newMarker(t)
	t.Cleanup(func() { _ = exec.Command("pkill", "-f", m).Run() })
	return m
}

func mcpRule(name string, tier any, pattern string, facts map[string]any) map[string]any {
	cond := map[string]any{}
	if facts != nil {
		cond["facts"] = facts
	}
	return map[string]any{"name": name, "tier": tier, "match": map[string]any{"tools": map[string]any{pattern: cond}}}
}

func (rw *rworld) reconfigure(t *testing.T, extra ...cfgOverride) {
	t.Helper()
	rw.writeConfig(t, append(rw.overrides(), extra...)...)
}

func withHostProcesses(host string, n int) cfgOverride {
	return func(m map[string]any) {
		m["remote_hosts"].(map[string]any)[host].(map[string]any)["max_processes"] = n
	}
}

func (rw *rworld) startHostsWith(t *testing.T, opts ...startOpt) *server {
	t.Helper()
	return rw.start(t, append([]startOpt{func(o *app.Options) { o.Listen.Hosts = "127.0.0.1:0" }}, opts...)...)
}

type recForge struct {
	*fakeForge
	mu       sync.Mutex
	creates  []string
	comments []string
}

func newRecForge(f *fakeForge) *recForge { return &recForge{fakeForge: f} }

func (f *recForge) Create(ctx context.Context, info remote.Info, title, body, base, head string, draft bool) (string, error) {
	f.mu.Lock()
	f.creates = append(f.creates, strings.Join([]string{info.Host + "/" + info.Path, title, body, base, head, strconv.FormatBool(draft)}, "|"))
	f.mu.Unlock()
	return f.fakeForge.Create(ctx, info, title, body, base, head, draft)
}

func (f *recForge) Comment(ctx context.Context, info remote.Info, n int, body string) error {
	f.mu.Lock()
	f.comments = append(f.comments, info.Host+"/"+info.Path+"|"+strconv.Itoa(n)+"|"+body)
	f.mu.Unlock()
	return f.fakeForge.Comment(ctx, info, n, body)
}

func (f *recForge) seen() (creates, comments []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.creates...), append([]string(nil), f.comments...)
}

func forgeOpt(f forge.Forge) startOpt {
	return func(o *app.Options) { o.Forges = map[string]forge.Forge{"github": f, "gitlab": f} }
}

type cliSession struct {
	Token    string `json:"token"`
	ID       string `json:"id"`
	RemoteID string `json:"remote_id"`
}

func (p *proxy) cliRegister(t *testing.T, label, repo string, ups ...string) (cliSession, int, string) {
	t.Helper()
	args := []string{"remote", "session", "register", "-state-dir", p.host.state, "-label", label, "-map", "/workspace=" + repo}
	for _, u := range ups {
		args = append(args, "-upstream", u)
	}
	var out, errb bytes.Buffer
	code := cli.Run(args, cli.Env{Stdout: &out, Stderr: &errb, Getenv: os.Getenv})
	var cs cliSession
	if code == cli.ExitOK {
		if err := json.Unmarshal(out.Bytes(), &cs); err != nil {
			t.Fatalf("register output %q: %v", out.String(), err)
		}
		p.rw.remember(cs.Token)
	}
	return cs, code, errb.String()
}

func (p *proxy) mustRegister(t *testing.T, label, repo string, ups ...string) cliSession {
	t.Helper()
	cs, code, stderr := p.cliRegister(t, label, repo, ups...)
	if code != cli.ExitOK {
		t.Fatalf("register %s: exit %d: %s", label, code, stderr)
	}
	return cs
}

func (p *proxy) connectUp(t *testing.T, token, name string) *mcp.ClientSession {
	t.Helper()
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	ct := &mcp.StreamableClientTransport{Endpoint: p.srv.URL + "/mcp/" + name, HTTPClient: &http.Client{Transport: bearer{token, tr}}}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e-remote-up", Version: "0"}, nil).Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatalf("connect to the proxy at /mcp/%s: %v", name, err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func toolAsync(cs *mcp.ClientSession, name string, args any) <-chan callResult {
	ch := make(chan callResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), remoteWait+15*time.Second)
		defer cancel()
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		ch <- callResult{res, err}
	}()
	return ch
}

func toolAwait(t *testing.T, ch <-chan callResult) *mcp.CallToolResult {
	t.Helper()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("tool call: %v", r.err)
		}
		return r.res
	case <-time.After(remoteWait + 20*time.Second):
		t.Fatal("tool call did not return")
		return nil
	}
}

func toolDo(t *testing.T, cs *mcp.ClientSession, name string, args any) *mcp.CallToolResult {
	t.Helper()
	return toolAwait(t, toolAsync(cs, name, args))
}

func mustText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if res.IsError {
		t.Fatalf("tool failed: %s", textOf(res))
	}
	return textOf(res)
}

func whoami(t *testing.T, cs *mcp.ClientSession) stubInfo {
	t.Helper()
	var si stubInfo
	if err := json.Unmarshal([]byte(mustText(t, toolDo(t, cs, "whoami", map[string]any{}))), &si); err != nil {
		t.Fatalf("whoami: %v", err)
	}
	return si
}

func listTools(t *testing.T, cs *mcp.ClientSession) []*mcp.Tool {
	t.Helper()
	var out []*mcp.Tool
	for tl, err := range cs.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatalf("tools/list: %v", err)
		}
		out = append(out, tl)
	}
	return out
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func waitPending(t *testing.T, s *server, n int) {
	t.Helper()
	eventually(t, "the expected number of approvals is not pending", func() bool {
		l, err := s.admin.Pending()
		return err == nil && len(l) == n
	})
}

func pidAlive(pid int) bool {
	_, err := os.Stat(filepath.Join("/proc", strconv.Itoa(pid)))
	return err == nil
}

func hasPID(marker string, pid int) bool {
	for _, p := range markerPIDs(marker) {
		if p == strconv.Itoa(pid) {
			return true
		}
	}
	return false
}

func (rw *rworld) auditFor(t *testing.T, sessionID, tool string) []audit.Record {
	t.Helper()
	var out []audit.Record
	for _, r := range rw.records(t) {
		if r.SessionID == sessionID && r.Tool == tool {
			out = append(out, r)
		}
	}
	return out
}

func (rw *rworld) auditText(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(rw.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (rw *rworld) assertClean(t *testing.T, what, text string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Errorf("%s contains %q", what, s)
		}
	}
}

func hostCall(t *testing.T, s *server, h *rhost, sessionID, tool string, args any) (int, string) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(hostproto.CallRequest{Session: sessionID, Tool: tool, Args: raw})
	if err != nil {
		t.Fatal(err)
	}
	sg := hostSigner(h)
	return rawHostCall(t, s.addrs.Hosts, &sg, "POST", hostproto.PathCalls, body)
}

func (s *server) pendingList(t *testing.T) []admin.PendingView {
	t.Helper()
	l, err := s.admin.Pending()
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (r *recNotifier) forApproval(t *testing.T, id string) approval.Notification {
	t.Helper()
	var found approval.Notification
	eventually(t, "no approval notification for "+id, func() bool {
		for _, n := range r.byKind("approval") {
			if n.ID == id {
				found = n
				return true
			}
		}
		return false
	})
	return found
}
