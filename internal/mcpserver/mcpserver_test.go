package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/tools"
)

const yamlCfg = `
listen:
  mcp: 0.0.0.0:1
  approval: 127.0.0.1:2
  admin_socket: /x
approval:
  base_url: https://g
audit_path: /a
sessions_path: /s
remotes:
  - host: example.test
    path: up/*
    role: upstream
    forge: github
rules:
  - tool: git_commit
    tier: 0
  - tool: pr_merge
    tier: 2
`

type notifier struct {
	mu        sync.Mutex
	approvals chan string
	count     int
}

func (n *notifier) Notify(_ context.Context, x approval.Notification) error {
	n.mu.Lock()
	n.count++
	n.mu.Unlock()
	if x.Kind == "approval" {
		select {
		case n.approvals <- x.ID:
		default:
		}
	}
	return nil
}

func (n *notifier) total() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.count
}

type fakeForge struct {
	mu     sync.Mutex
	merged []string
}

func (f *fakeForge) Create(context.Context, remote.Info, string, string, string, string, bool) (string, error) {
	return "", errors.New("unused")
}

func (f *fakeForge) Comment(context.Context, remote.Info, int, string) error {
	return errors.New("unused")
}

func (f *fakeForge) Approvals(context.Context, remote.Info, int) (forge.Review, error) {
	return forge.Review{Author: "alice", Self: "me", HeadSHA: "1111111111111111111111111111111111111111", Approvers: []string{"bob"}}, nil
}

func (f *fakeForge) Merge(_ context.Context, _ remote.Info, n int, sha, method string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.merged = append(f.merged, sha+" "+method)
	return "merged", nil
}

func (f *fakeForge) mergedCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.merged)
}

func gitEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			out = append(out, kv)
		}
	}
	return append(out, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
}

func sh(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = gitEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func mustWrite(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mkRepo(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	sh(t, dir, "init", "-q", "-b", "main")
	sh(t, dir, "config", "user.email", "t@example.com")
	sh(t, dir, "config", "user.name", "T")
	sh(t, dir, "remote", "add", "origin", "https://example.test/up/proj.git")
}

func stage(t *testing.T, dir, name string) {
	t.Helper()
	mustWrite(t, filepath.Join(dir, name), name)
	sh(t, dir, "add", name)
}

type env struct {
	srv      *httptest.Server
	store    *session.Store
	mgr      *approval.Manager
	notif    *notifier
	forge    *fakeForge
	root     string
	hostA    string
	hostB    string
	sessA    session.Session
	tokA     string
	sessB    session.Session
	tokB     string
	deps     *tools.Deps
	sessions string
}

func setup(t *testing.T) *env {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &env{root: root, hostA: filepath.Join(root, "projA"), hostB: filepath.Join(root, "projB")}
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	mkRepo(t, e.hostA)
	mkRepo(t, e.hostB)

	e.sessions = filepath.Join(root, "sessions.json")
	e.store, err = session.Open(e.sessions)
	if err != nil {
		t.Fatal(err)
	}
	e.sessA, e.tokA, err = e.store.Register("lab-a", "", []session.PathPair{{Container: "/workspace", Host: e.hostA}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	e.sessB, e.tokB, err = e.store.Register("lab-b", "", []session.PathPair{
		{Container: "/workspace", Host: e.hostB},
		{Container: "/b-only", Host: e.hostB},
	}, 0)
	if err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(root, "c.yaml")
	mustWrite(t, cfgPath, yamlCfg)
	cfg, err := policy.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	e.notif = &notifier{approvals: make(chan string, 8)}
	e.mgr = approval.NewManager(30*time.Second, "https://g", e.notif)
	al, err := audit.Open(filepath.Join(root, "audit", "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := al.Close(); err != nil {
			t.Error(err)
		}
	})
	g := &gate.Gate{Policy: func() *policy.Config { return cfg }, Approval: e.mgr, Notifier: e.notif, Audit: al}
	t.Cleanup(g.Close)
	e.forge = &fakeForge{}
	e.deps = &tools.Deps{
		Gate: g, Policy: func() *policy.Config { return cfg }, Git: gitexec.OSRunner{},
		Forges: map[string]forge.Forge{"github": e.forge}, Sign: false,
	}
	e.srv = httptest.NewServer(Handler(e.deps, e.store))
	t.Cleanup(e.srv.Close)
	return e
}

type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

func connect(t *testing.T, srv *httptest.Server, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	tr := &mcp.StreamableClientTransport{Endpoint: srv.URL, HTTPClient: &http.Client{Transport: bearer{token}}}
	cs, err := client.Connect(context.Background(), tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func textOf(res *mcp.CallToolResult) string {
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String()
}

func commitCall(t *testing.T, cs *mcp.ClientSession, repo, msg string) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "git_commit", Arguments: map[string]any{"repo_path": repo, "message": msg},
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func subjects(t *testing.T, dir string) string {
	t.Helper()
	cmd := exec.Command("git", "-C", dir, "log", "--format=%s")
	cmd.Env = gitEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		// An empty repository has no log: report it as no commits.
		if strings.Contains(string(out), "does not have any commits") {
			return ""
		}
		t.Fatalf("git log: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

const listBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

type rawResp struct {
	status int
	header http.Header
	body   string
}

// raw sends one POST with the standard MCP headers plus hdr (a nil value
// removes nothing: absent keys are simply not set).
func raw(t *testing.T, e *env, method, body string, hdr map[string]string) rawResp {
	t.Helper()
	req, err := http.NewRequest(method, e.srv.URL, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return rawResp{status: resp.StatusCode, header: resp.Header, body: string(b)}
}

// rpcResult extracts the JSON-RPC message from a JSON or SSE response body.
func rpcResult(t *testing.T, r rawResp) map[string]any {
	t.Helper()
	data := strings.TrimSpace(r.body)
	if strings.Contains(r.header.Get("Content-Type"), "text/event-stream") {
		data = ""
		for _, l := range strings.Split(r.body, "\n") {
			if rest, ok := strings.CutPrefix(l, "data:"); ok {
				data = strings.TrimSpace(rest)
			}
		}
	}
	var msg map[string]any
	if err := json.Unmarshal([]byte(data), &msg); err != nil {
		t.Fatalf("response %d %q: %v", r.status, r.body, err)
	}
	return msg
}

func TestRejectsBadAuthorization(t *testing.T) {
	e := setup(t)

	_, revokedTok, err := e.store.Register("gone", "", []session.PathPair{{Container: "/w", Host: e.hostA}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	gone := e.store.List()
	for _, s := range gone {
		if s.TokenHash == session.HashToken(revokedTok) {
			if ok, err := e.store.Revoke(s.ID); err != nil || !ok {
				t.Fatalf("revoke: %v %v", ok, err)
			}
		}
	}
	_, expiredTok, err := e.store.Register("old", "", []session.PathPair{{Container: "/w", Host: e.hostA}}, 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := e.store.Lookup(expiredTok); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("token did not expire")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, ok := e.store.Lookup(revokedTok); ok {
		t.Fatal("revoked token still resolves")
	}

	cases := map[string]map[string]string{
		"none":          nil,
		"bare scheme":   {"Authorization": "Bearer"},
		"empty token":   {"Authorization": "Bearer "},
		"basic":         {"Authorization": "Basic x"},
		"token scheme":  {"Authorization": "Token " + e.tokA},
		"wrong token":   {"Authorization": "Bearer " + strings.Repeat("0", 64)},
		"revoked":       {"Authorization": "Bearer " + revokedTok},
		"expired":       {"Authorization": "Bearer " + expiredTok},
		"extra spaces":  {"Authorization": "Bearer  " + e.tokA},
		"no scheme":     {"Authorization": e.tokA},
		"token in tab":  {"Authorization": "Bearer\t" + e.tokA},
		"token in args": {"X-Api-Key": e.tokA},
	}
	var ref *rawResp
	for name, h := range cases {
		r := raw(t, e, "POST", listBody, h)
		if r.status != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401 (body %q)", name, r.status, r.body)
			continue
		}
		if r.header.Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s: WWW-Authenticate = %q", name, r.header.Get("WWW-Authenticate"))
		}
		if ref == nil {
			ref = &r
			continue
		}
		if r.body != ref.body || !reflect.DeepEqual(r.header, ref.header) {
			t.Errorf("%s: response differs from the others: %+v vs %+v", name, r, *ref)
		}
	}
	if ref == nil || ref.body == "" {
		t.Fatal("no 401 body captured")
	}
	if strings.Contains(ref.body, e.tokA) {
		t.Fatal("401 body echoes a token")
	}

	// Positive controls: the same request with a valid token is served,
	// scheme case-insensitive.
	for _, scheme := range []string{"Bearer", "bearer", "BEARER"} {
		r := raw(t, e, "POST", listBody, map[string]string{"Authorization": scheme + " " + e.tokA})
		if r.status != http.StatusOK {
			t.Errorf("scheme %q: status %d body %q", scheme, r.status, r.body)
		}
	}

	// Two Authorization headers are never accepted.
	req, _ := http.NewRequest("POST", e.srv.URL, strings.NewReader(listBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Add("Authorization", "Bearer "+e.tokA)
	req.Header.Add("Authorization", "Bearer "+e.tokA)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("duplicate Authorization: status %d", resp.StatusCode)
	}
}

func TestOriginRejectedBeforeAuth(t *testing.T) {
	e := setup(t)
	for name, h := range map[string]map[string]string{
		"valid token": {"Authorization": "Bearer " + e.tokA, "Origin": "https://evil.example"},
		"no token":    {"Origin": "https://evil.example"},
		"bad token":   {"Authorization": "Bearer nope", "Origin": "null"},
		"empty value": {"Authorization": "Bearer " + e.tokA, "Origin": ""},
	} {
		for _, m := range []string{"POST", "GET", "DELETE"} {
			r := raw(t, e, m, listBody, h)
			if r.status != http.StatusForbidden {
				t.Errorf("%s %s: status %d, want 403", name, m, r.status)
			}
		}
	}
}

func TestOnlyPostReachesTheSDK(t *testing.T) {
	e := setup(t)
	for _, m := range []string{"GET", "DELETE", "PUT", "PATCH"} {
		r := raw(t, e, m, "", map[string]string{"Authorization": "Bearer " + e.tokA})
		if r.status != http.StatusMethodNotAllowed || r.header.Get("Allow") != "POST" {
			t.Errorf("%s authenticated: status %d Allow %q", m, r.status, r.header.Get("Allow"))
		}
		// Auth runs first for every method.
		r = raw(t, e, m, "", nil)
		if r.status != http.StatusUnauthorized {
			t.Errorf("%s unauthenticated: status %d, want 401", m, r.status)
		}
	}
}

func TestOversizedBodyIs413(t *testing.T) {
	e := setup(t)
	auth := map[string]string{"Authorization": "Bearer " + e.tokA}
	pad := strings.Repeat("a", maxBodyBytes+1)
	big := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"x":"` + pad + `"}}`
	if r := raw(t, e, "POST", big, auth); r.status != http.StatusRequestEntityTooLarge {
		t.Errorf("Content-Length body: status %d, want 413", r.status)
	}

	// Unknown length (chunked): the limit is enforced while reading.
	req, err := http.NewRequest("POST", e.srv.URL, io.NopCloser(strings.NewReader(big)))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+e.tokA)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("chunked body: status %d, want 413", resp.StatusCode)
	}

	// An unauthenticated oversized request is still just a 401.
	if r := raw(t, e, "POST", big, nil); r.status != http.StatusUnauthorized {
		t.Errorf("unauthenticated oversized: status %d, want 401", r.status)
	}
	// A body at the limit is not rejected for its size.
	small := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	if r := raw(t, e, "POST", small, auth); r.status != http.StatusOK {
		t.Errorf("small body: status %d", r.status)
	}
}

func TestListTools(t *testing.T) {
	e := setup(t)
	cs := connect(t, e.srv, e.tokA)
	list, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	props := map[string][]string{
		"git_commit": {"repo_path", "message"},
		"git_push":   {"repo_path", "remote", "branch", "force"},
		"git_fetch":  {"repo_path", "remote"},
		"pr_create":  {"repo_path", "remote", "title", "body", "base", "head", "draft"},
		"pr_comment": {"repo_path", "remote", "number", "body"},
		"pr_merge":   {"repo_path", "remote", "number", "method"},
	}
	got := map[string]*mcp.Tool{}
	for _, tl := range list.Tools {
		got[tl.Name] = tl
	}
	if len(got) != len(props) || len(list.Tools) != len(props) {
		t.Fatalf("tools = %d (%v), want exactly %d", len(list.Tools), reflect.ValueOf(got).MapKeys(), len(props))
	}
	for name, want := range props {
		tl, ok := got[name]
		if !ok {
			t.Errorf("tool %s missing", name)
			continue
		}
		if strings.TrimSpace(tl.Description) == "" {
			t.Errorf("%s: empty description", name)
		}
		for _, phrase := range []string{"approves out-of-band", "never holds credentials"} {
			if !strings.Contains(tl.Description, phrase) {
				t.Errorf("%s: description lacks %q: %q", name, phrase, tl.Description)
			}
		}
		raw, err := json.Marshal(tl.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		var schema struct {
			Properties map[string]json.RawMessage `json:"properties"`
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		for _, p := range want {
			if _, ok := schema.Properties[p]; !ok {
				t.Errorf("%s: input schema lacks property %q: %s", name, p, raw)
			}
		}
		if len(schema.Properties) != len(want) {
			t.Errorf("%s: schema properties %d, want %d: %s", name, len(schema.Properties), len(want), raw)
		}
	}
	if d := got["pr_merge"].Description; !strings.Contains(d, "someone other than the author and the host user on the current head commit") {
		t.Errorf("pr_merge description: %q", d)
	}
}

func TestCommitEndToEnd(t *testing.T) {
	e := setup(t)
	stage(t, e.hostA, "a")
	cs := connect(t, e.srv, e.tokA)
	res := commitCall(t, cs, "/workspace", "feat: a")
	if res.IsError {
		t.Fatalf("call failed: %s", textOf(res))
	}
	if got := subjects(t, e.hostA); got != "feat: a" {
		t.Fatalf("git log = %q", got)
	}
}

func TestToolErrorIsPathFreeIsError(t *testing.T) {
	e := setup(t)
	stage(t, e.hostA, "a")
	cs := connect(t, e.srv, e.tokA)
	res := commitCall(t, cs, "/etc", "m")
	if !res.IsError {
		t.Fatalf("path escape did not produce an error result: %s", textOf(res))
	}
	msg := textOf(res)
	if msg == "" {
		t.Fatal("empty error message")
	}
	for _, p := range []string{e.root, e.hostA, e.hostB, os.Getenv("HOME")} {
		if strings.Contains(msg, p) {
			t.Errorf("error leaks host path %q: %s", p, msg)
		}
	}
	if got := subjects(t, e.hostA); got != "" {
		t.Fatalf("nothing should be committed, log = %q", got)
	}
}

func TestSessionIsolation(t *testing.T) {
	e := setup(t)
	stage(t, e.hostA, "a")
	stage(t, e.hostB, "b")
	csA := connect(t, e.srv, e.tokA)

	// A names B's host path and B's container-only path: both must fail and leave B untouched.
	for _, p := range []string{e.hostB, "/b-only", "/b-only/"} {
		res := commitCall(t, csA, p, "feat: intrusion")
		if !res.IsError {
			t.Errorf("session A committed via %q: %s", p, textOf(res))
		}
	}
	if got := subjects(t, e.hostB); got != "" {
		t.Fatalf("session B's repo was touched by A: %q", got)
	}

	// The same container path resolves per session.
	res := commitCall(t, csA, "/workspace", "feat: from a")
	if res.IsError {
		t.Fatalf("A: %s", textOf(res))
	}
	if got := subjects(t, e.hostA); got != "feat: from a" {
		t.Fatalf("A log = %q", got)
	}
	if got := subjects(t, e.hostB); got != "" {
		t.Fatalf("A's commit landed in B: %q", got)
	}
	csB := connect(t, e.srv, e.tokB)
	if res := commitCall(t, csB, "/b-only", "feat: from b"); res.IsError {
		t.Fatalf("B: %s", textOf(res))
	}
	if got := subjects(t, e.hostB); got != "feat: from b" {
		t.Fatalf("B log = %q", got)
	}
	if got := subjects(t, e.hostA); got != "feat: from a" {
		t.Fatalf("B's commit landed in A: %q", got)
	}
}

func commitRPC(repo, msg string) string {
	b, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "git_commit", "arguments": map[string]any{"repo_path": repo, "message": msg}},
	})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func TestStatelessIgnoresMCPSessionID(t *testing.T) {
	e := setup(t)
	stage(t, e.hostA, "a")
	stage(t, e.hostB, "b")
	const sid = "shared-mcp-session-id"

	call := func(tok, repo, msg string) map[string]any {
		r := raw(t, e, "POST", commitRPC(repo, msg), map[string]string{
			"Authorization": "Bearer " + tok, "Mcp-Session-Id": sid,
		})
		if r.status != http.StatusOK {
			t.Fatalf("status %d: %s", r.status, r.body)
		}
		if got := r.header.Get("Mcp-Session-Id"); got != "" {
			t.Fatalf("stateless server set Mcp-Session-Id %q", got)
		}
		return rpcResult(t, r)
	}
	isErr := func(m map[string]any) bool {
		res, _ := m["result"].(map[string]any)
		v, _ := res["isError"].(bool)
		return v
	}

	// Same MCP session id, token A then token B: each acts as its own session.
	if m := call(e.tokA, "/workspace", "feat: a"); isErr(m) {
		t.Fatalf("A: %v", m)
	}
	if m := call(e.tokB, "/b-only", "feat: b"); isErr(m) {
		t.Fatalf("B: %v", m)
	}
	// Token B on the id first used by A cannot reach A's host path or act as A.
	if m := call(e.tokB, e.hostA, "feat: b-in-a"); !isErr(m) {
		t.Fatalf("B reached A's repo: %v", m)
	}
	// And a token-less request carrying the id is refused.
	r := raw(t, e, "POST", commitRPC("/workspace", "x"), map[string]string{"Mcp-Session-Id": sid})
	if r.status != http.StatusUnauthorized {
		t.Fatalf("no token with a known session id: status %d", r.status)
	}
	if got := subjects(t, e.hostA); got != "feat: a" {
		t.Fatalf("A log = %q", got)
	}
	if got := subjects(t, e.hostB); got != "feat: b" {
		t.Fatalf("B log = %q", got)
	}
}

func TestCancelledCallCancelsPendingApproval(t *testing.T) {
	e := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "pr_merge", "arguments": map[string]any{
			"repo_path": "/workspace", "remote": "origin", "number": 7, "method": "merge",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", e.srv.URL, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+e.tokA)
	done := make(chan error, 1)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		done <- err
	}()

	var id string
	select {
	case id = <-e.notif.approvals:
	case err := <-done:
		t.Fatalf("call ended before an approval was requested: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("no approval requested")
	}
	if views := e.mgr.PendingViews(); len(views) != 1 || views[0].ID != id || views[0].SessionID != e.sessA.ID {
		t.Fatalf("pending = %+v, want exactly approval %s of session A", views, id)
	}

	cancel() // the client disconnects
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("client error = %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for len(e.mgr.PendingViews()) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("approval still pending after the client left: %+v", e.mgr.PendingViews())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := e.mgr.DecideID(id, true, "test"); !errors.Is(err, approval.ErrNotPending) {
		t.Fatalf("deciding the cancelled approval: %v, want ErrNotPending", err)
	}
	time.Sleep(100 * time.Millisecond) // a late merge would show up by now
	if m := e.forge.mergedCalls(); len(m) != 0 {
		t.Fatalf("the merge ran: %v", m)
	}
}

func TestGuardRecoversPanics(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	addTool(s, bound{sess: session.Session{ID: "x"}, reqCtx: context.Background()}, "boom", "panics", func(context.Context, session.Session, tools.CommitInput) (gate.Output, error) {
		panic("secret-value /home/user/.ssh")
	})
	ct, st := mcp.NewInMemoryTransports()
	ss, err := s.Connect(context.Background(), st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	for range 2 { // the server survives and keeps answering
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
			Name: "boom", Arguments: map[string]any{"repo_path": "/x", "message": "m"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError || textOf(res) != "internal error" {
			t.Fatalf("result = %+v %q", res, textOf(res))
		}
	}
	if !strings.Contains(logs.String(), "tool handler panicked") || !strings.Contains(logs.String(), "tool=boom") {
		t.Fatalf("panic not logged: %q", logs.String())
	}
	if strings.Contains(logs.String(), "secret-value") || strings.Contains(logs.String(), ".ssh") {
		t.Fatalf("panic value leaked to the log: %q", logs.String())
	}
}

func TestTokensNeverLogged(t *testing.T) {
	var (
		mu   sync.Mutex
		logs bytes.Buffer
	)
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(lockedWriter{&mu, &logs}, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })

	e := setup(t)
	stage(t, e.hostA, "a")
	wrong := "wrongtoken-" + strings.Repeat("f", 40)
	for _, h := range []map[string]string{
		{"Authorization": "Bearer " + wrong},
		{"Authorization": "Basic " + wrong},
		{"Authorization": "Bearer  " + e.tokA},
		{"Authorization": "Bearer " + e.tokA, "Origin": "https://evil.example"},
		nil,
	} {
		raw(t, e, "POST", listBody, h)
	}
	cs := connect(t, e.srv, e.tokA)
	if res := commitCall(t, cs, "/workspace", "feat: a"); res.IsError {
		t.Fatal(textOf(res))
	}
	if res := commitCall(t, cs, "/etc", "m"); !res.IsError {
		t.Fatal("expected an error result")
	}
	slog.Info("control line") // proves the capture works

	mu.Lock()
	out := logs.String()
	mu.Unlock()
	if !strings.Contains(out, "control line") {
		t.Fatalf("log capture broken: %q", out)
	}
	for _, secret := range []string{e.tokA, e.tokB, wrong, session.HashToken(e.tokA), "Authorization", "Bearer"} {
		if strings.Contains(out, secret) {
			t.Errorf("log contains %q:\n%s", secret, out)
		}
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func TestNoSessionInContextServesNothing(t *testing.T) {
	e := setup(t)
	req := httptest.NewRequest("POST", "/", strings.NewReader(listBody))
	if s := serverFor(e.deps)(req); s != nil {
		t.Fatal("server built without an authenticated session")
	}
	ctx := context.WithValue(req.Context(), ctxKey{}, e.sessA)
	if s := serverFor(e.deps)(req.WithContext(ctx)); s == nil {
		t.Fatal("no server for an authenticated session")
	}
}

func TestBearerTokenParsing(t *testing.T) {
	for hdr, want := range map[string]string{
		"Bearer abc":   "abc",
		"bearer abc":   "abc",
		"BeArEr abc":   "abc",
		"Bearer abc ":  "", // the Go client strips this on the wire, so check the parser directly
		"Bearer  abc":  "",
		"Bearer a b":   "",
		"Bearer\tabc":  "",
		"Bearer":       "",
		"Bearer ":      "",
		"Basic abc":    "",
		"abc":          "",
		"Bearerabc":    "",
		"Bearer abc\n": "",
	} {
		r := httptest.NewRequest("POST", "/", nil)
		r.Header["Authorization"] = []string{hdr}
		tok, ok := bearerToken(r)
		if tok != want || ok != (want != "") {
			t.Errorf("%q: got %q %v, want %q", hdr, tok, ok, want)
		}
	}
}
