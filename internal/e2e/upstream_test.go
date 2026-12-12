package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const upstreamToken = "E2E-UPSTREAM-SECRET"

// recorder is an upstream MCP server that remembers the raw arguments of every
// call, so a test can see exactly which bytes arrived.
type recorder struct {
	mu    sync.Mutex
	calls map[string][][]byte
}

func (r *recorder) received(tool string) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls[tool])
}

func newRecorder(tools ...string) (*recorder, *mcp.Server) {
	r := &recorder{calls: map[string][][]byte{}}
	s := mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "0"}, nil)
	for _, name := range tools {
		s.AddTool(&mcp.Tool{Name: name, Description: name, InputSchema: map[string]any{"type": "object"}},
			func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				r.mu.Lock()
				r.calls[name] = append(r.calls[name], slices.Clone(req.Params.Arguments))
				r.mu.Unlock()
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: name + ":ok"}}}, nil
			})
	}
	return r, s
}

func echoServer() *mcp.Server {
	_, s := newRecorder("echo")
	return s
}

// runStdioHelper is the child process of the stdio upstream tests. MCP uses
// stdout only, so notices a race-enabled test binary may print on stderr do
// not disturb the stream. In grandchild mode it also starts a long-lived
// grandchild (carrying the same arguments, so the same marker) and ignores
// stdin EOF afterwards: only killing the whole process group stops either.
func runStdioHelper() {
	if os.Getenv("E2E_UPSTREAM_STUB") == "1" {
		runStubHelper()
	}
	if os.Getenv("E2E_UPSTREAM_GRANDCHILD") == "1" {
		gc := exec.Command(os.Args[0], os.Args[1:]...)
		gc.Env = append(os.Environ(), "E2E_UPSTREAM_SLEEP=1")
		if err := gc.Start(); err != nil {
			os.Exit(2)
		}
		_ = echoServer().Run(context.Background(), &mcp.StdioTransport{})
		time.Sleep(10 * time.Minute) // ignores EOF; a leak ends by itself
		os.Exit(0)
	}
	if err := echoServer().Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

// runSleeper is the grandchild: it only has to stay alive.
func runSleeper() {
	time.Sleep(10 * time.Minute)
	os.Exit(0)
}

// withMCPRules puts rules for tools of upstream "fake" in front of the
// example's rules. Each rule is {"tool": <tool name>, "tier": <tier>}.
func withMCPRules(rules ...map[string]any) cfgOverride {
	return func(m map[string]any) {
		rs := make([]any, 0, len(rules))
		for _, r := range rules {
			rs = append(rs, map[string]any{
				"tier":  r["tier"],
				"match": map[string]any{"tools": map[string]any{"mcp:fake/" + regexp.QuoteMeta(r["tool"].(string)): map[string]any{}}},
			})
		}
		m["rules"] = append(rs, m["rules"].([]any)...)
	}
}

// withMCPPolicy: the echo tool of upstream "fake" runs at tier 0, everything
// else of it at tier 2 (the default for an unmatched tool).
func withMCPPolicy() cfgOverride {
	return withMCPRules(map[string]any{"tool": "echo", "tier": 0})
}

// startHTTPUpstream serves an MCP server over streamable HTTP that requires the
// bearer token, so a successful call proves the stored header was used.
func startHTTPUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	return startHTTPUpstreamFor(t, echoServer())
}

func startHTTPUpstreamFor(t *testing.T, s *mcp.Server) *httptest.Server {
	t.Helper()
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+upstreamToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}))
	// Close alone waits for connections the gatekeeper's pool keeps open.
	t.Cleanup(func() { ts.CloseClientConnections(); ts.Close() })
	return ts
}

// eventually polls cond (bounded) and fails with msg when it never holds.
func eventually(t *testing.T, msg string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitFor)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal(msg)
		}
		time.Sleep(20 * time.Millisecond)
	}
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
	req, err := http.NewRequest(http.MethodPost, "http://"+s.addrs.MCP+path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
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
	w.remember(up.URL)
	w.writeConfig(t, withMCPPolicy())
	s := w.start(t)
	reg := w.register(t, s, "lab")

	views, err := s.admin.SetUpstreams(reg.ID, httpUpstreamDefs(up.URL))
	if err != nil || len(views) != 1 || views[0].Name != "fake" || views[0].Type != "http" {
		t.Fatalf("SetUpstreams = %+v, %v", views, err)
	}

	cs := connectAt(t, s, "/mcp/fake", reg.Token)
	if got := echoCall(t, cs, "hi"); got != "echo:ok" {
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
	if got := echoCall(t, cs2, "again"); got != "echo:ok" {
		t.Fatalf("call after restart = %q", got)
	}

	// Revoke: the old token is refused on the upstream endpoint and on /mcp.
	if err := s2.admin.Revoke(reg.ID); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/mcp/fake", "/mcp"} {
		if code := statusAt(t, s2, path, reg.Token); code != http.StatusUnauthorized {
			t.Fatalf("revoked token status at %s = %d, want 401", path, code)
		}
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
	if got := echoCall(t, cs, "hi"); got != "echo:ok" {
		t.Fatalf("call = %q", got)
	}
	eventually(t, "the expired session's token is still accepted", func() bool {
		return statusAt(t, s, "/mcp/fake", reg.Token) == http.StatusUnauthorized
	})
	w.assertNoSecretsLogged()
}

// newMarker is a per-test nonce for the command line of the stdio helpers, so
// pgrep finds only this test's processes (not a sibling run's, not a shell).
func newMarker(t *testing.T) string {
	t.Helper()
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	name := regexp.MustCompile(`[^A-Za-z0-9]`).ReplaceAllString(t.Name(), "")
	return "e2emarker" + name + hex.EncodeToString(b)
}

// markerPIDs lists the processes whose command line contains marker.
func markerPIDs(marker string) []string {
	out, err := exec.Command("pgrep", "-f", marker).Output()
	if err != nil {
		return nil // pgrep exits 1 when nothing matches
	}
	return strings.Fields(string(out))
}

func requireProcessTools(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("process group handling is Linux-only")
	}
	if _, err := exec.LookPath("pgrep"); err != nil {
		t.Skip("pgrep not available")
	}
}

// stdioDef is the test binary itself as the stdio upstream; grandchild makes it
// start a grandchild and ignore stdin EOF.
func stdioDef(t *testing.T, marker string, grandchild bool) map[string]json.RawMessage {
	t.Helper()
	env := map[string]string{"E2E_UPSTREAM_HELPER": "1"}
	if grandchild {
		env["E2E_UPSTREAM_GRANDCHILD"] = "1"
	}
	raw, err := json.Marshal(map[string]any{
		"command": os.Args[0],
		"args":    []string{"-test.run=^$", marker},
		"env":     env,
	})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]json.RawMessage{"fake": raw}
}

// startStdioUpstream registers the helper upstream, makes one call and waits
// until the helper and its grandchild both run.
func startStdioUpstream(t *testing.T, w *world, s *server, reg admin.RegisterResponse, marker string) {
	t.Helper()
	if _, err := s.admin.SetUpstreams(reg.ID, stdioDef(t, marker, true)); err != nil {
		t.Fatal(err)
	}
	cs := connectAt(t, s, "/mcp/fake", reg.Token)
	if got := echoCall(t, cs, "x"); got != "echo:ok" {
		t.Fatalf("call = %q", got)
	}
	eventually(t, "the helper and its grandchild are not both running", func() bool { return len(markerPIDs(marker)) >= 2 })
}

func TestUpstreamStdioProcessGroupIsKilledOnRevoke(t *testing.T) {
	requireProcessTools(t)
	w := newWorld(t)
	w.writeConfig(t, withMCPPolicy())
	s := w.start(t)
	reg := w.register(t, s, "lab")
	marker := newMarker(t)
	t.Cleanup(func() { _ = exec.Command("pkill", "-f", marker).Run() }) // a failing test must not leak

	startStdioUpstream(t, w, s, reg, marker)
	if err := s.admin.Revoke(reg.ID); err != nil {
		t.Fatal(err)
	}
	// The kill runs in the background after the revoke response. The helper
	// ignores stdin EOF and the grandchild is no child of the pool's: only the
	// process group kill ends them.
	eventually(t, "the stdio upstream (helper and grandchild) survived the revoke", func() bool { return len(markerPIDs(marker)) == 0 })
}

func TestUpstreamSetStopsARemovedStdioUpstream(t *testing.T) {
	requireProcessTools(t)
	w := newWorld(t)
	w.writeConfig(t, withMCPPolicy())
	s := w.start(t)
	reg := w.register(t, s, "lab")
	marker := newMarker(t)
	t.Cleanup(func() { _ = exec.Command("pkill", "-f", marker).Run() })

	startStdioUpstream(t, w, s, reg, marker)
	if _, err := s.admin.SetUpstreams(reg.ID, map[string]json.RawMessage{}); err != nil {
		t.Fatal(err)
	}
	// The stop runs in the background after the response; the session lives on.
	eventually(t, "the removed stdio upstream (helper and grandchild) is still running", func() bool { return len(markerPIDs(marker)) == 0 })
}

func TestUpstreamSetStopsAChangedStdioUpstream(t *testing.T) {
	requireProcessTools(t)
	w := newWorld(t)
	w.writeConfig(t, withMCPPolicy())
	s := w.start(t)
	reg := w.register(t, s, "lab")
	oldMarker, newMark := newMarker(t), newMarker(t)
	t.Cleanup(func() { _ = exec.Command("pkill", "-f", oldMarker).Run() })
	t.Cleanup(func() { _ = exec.Command("pkill", "-f", newMark).Run() })

	startStdioUpstream(t, w, s, reg, oldMarker)
	if _, err := s.admin.SetUpstreams(reg.ID, stdioDef(t, newMark, false)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the old definition's process is still running", func() bool { return len(markerPIDs(oldMarker)) == 0 })
	cs := connectAt(t, s, "/mcp/fake", reg.Token)
	if got := echoCall(t, cs, "x"); got != "echo:ok" {
		t.Fatalf("call after the change = %q", got)
	}
	eventually(t, "the new definition's process is not running", func() bool { return len(markerPIDs(newMark)) >= 1 })
}

func TestUpstreamStdioProcessGroupIsKilledOnShutdown(t *testing.T) {
	requireProcessTools(t)
	w := newWorld(t)
	w.writeConfig(t, withMCPPolicy())
	s := w.start(t)
	reg := w.register(t, s, "lab")
	marker := newMarker(t)
	t.Cleanup(func() { _ = exec.Command("pkill", "-f", marker).Run() })

	startStdioUpstream(t, w, s, reg, marker)
	// No revoke: closing the pool at shutdown must end the processes.
	if err := s.stop(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the stdio upstream survived the shutdown", func() bool { return len(markerPIDs(marker)) == 0 })
}

func TestAdminRefusesTheUpstreamWorkingDirectoryAsAHostPath(t *testing.T) {
	requireProcessTools(t)
	w := newWorld(t)
	w.writeConfig(t, withMCPPolicy())
	s := w.start(t)
	reg := w.register(t, s, "lab")
	marker := newMarker(t)
	t.Cleanup(func() { _ = exec.Command("pkill", "-f", marker).Run() })
	startStdioUpstream(t, w, s, reg, marker) // creates the directory

	dir := filepath.Join(filepath.Dir(w.dbPath), "upstream")
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		t.Fatalf("upstream dir %s: %v", dir, err)
	}
	inside := filepath.Join(dir, "plant")
	mustMkdir(t, inside, 0o700)
	for name, host := range map[string]string{"the directory": dir, "a path inside it": inside} {
		_, err := s.admin.Register(admin.RegisterRequest{Label: "x", PathMap: []session.PathPair{{Container: "/w", Host: host}}})
		var ae *admin.Error
		if !errors.As(err, &ae) || ae.Status != http.StatusBadRequest || !strings.Contains(ae.Message, "gatekeeper state") {
			t.Fatalf("register %s: %v", name, err)
		}
	}
}

func compactJSON(t *testing.T, b []byte) string {
	t.Helper()
	var out bytes.Buffer
	if err := json.Compact(&out, b); err != nil {
		t.Fatalf("compact %q: %v", b, err)
	}
	return out.String()
}

func TestUpstreamTier2CallIsApprovedOnTheRealPage(t *testing.T) {
	rec, srv := newRecorder("echo", "write")
	up := startHTTPUpstreamFor(t, srv)
	w := newWorld(t)
	w.remember(upstreamToken)
	w.remember(up.URL)
	w.writeConfig(t, withMCPPolicy())
	s := w.start(t)
	reg := w.register(t, s, "lab")
	if _, err := s.admin.SetUpstreams(reg.ID, httpUpstreamDefs(up.URL)); err != nil {
		t.Fatal(err)
	}
	cs := connectAt(t, s, "/mcp/fake", reg.Token)

	args := map[string]any{"path": "/etc/x", "content": "h\u00e9llo \"q\" <b>", "n": 1}
	ch := callAsync(cs, "write", args)
	n := w.notif.wait(t, "approval", 1)[0]
	pv := s.pendingOne(t)
	if pv.ID != n.ID || pv.Tool != "mcp:fake/write" || pv.SessionID != reg.ID {
		t.Fatalf("pending = %+v", pv)
	}
	// The approval shows the full arguments (not only their names).
	shown := pv.Facts["arguments"]
	var got map[string]any
	if err := json.Unmarshal([]byte(shown), &got); err != nil || !reflect.DeepEqual(got, map[string]any{"path": "/etc/x", "content": "h\u00e9llo \"q\" <b>", "n": float64(1)}) {
		t.Fatalf("pending arguments = %q (%v)", shown, err)
	}
	code, page := httpDo(t, http.MethodGet, s.pageURL(t, n.URL), "", "")
	if code != http.StatusOK || !strings.Contains(page, "/etc/x") {
		t.Fatalf("approval page (%d) lacks the arguments", code)
	}
	if calls := rec.received("write"); len(calls) != 0 {
		t.Fatalf("the upstream was called before the approval: %q", calls)
	}
	select {
	case r := <-ch:
		t.Fatalf("the call returned before the approval: %+v", r)
	default:
	}
	s.decidePage(t, n.URL, "approve")
	res := await(t, ch)
	if res.err != nil || res.res.IsError || textOf(res.res) != "write:ok" {
		t.Fatalf("result = %+v", res)
	}
	calls := rec.received("write")
	if len(calls) != 1 || compactJSON(t, calls[0]) != compactJSON(t, []byte(shown)) {
		t.Fatalf("upstream received %q, approval showed %s", calls, shown)
	}
	if got := w.decisions(t, "mcp:fake/write"); !slices.Equal(got, []string{"decision/pending-approval", "decision/approved", "result/executed"}) {
		t.Fatalf("audit = %q", got)
	}
	w.assertNoSecretsLogged()
}

func TestUpstreamsAreIsolatedBetweenSessions(t *testing.T) {
	up := startHTTPUpstream(t)
	w := newWorld(t)
	w.writeConfig(t, withMCPPolicy())
	s := w.start(t)
	a := w.register(t, s, "a")
	b := w.register(t, s, "b")
	if _, err := s.admin.SetUpstreams(a.ID, httpUpstreamDefs(up.URL)); err != nil {
		t.Fatal(err)
	}
	if code := statusAt(t, s, "/mcp/fake", b.Token); code != http.StatusNotFound {
		t.Fatalf("session B on A's upstream = %d, want 404", code)
	}
	if code := statusAt(t, s, "/mcp/fake", a.Token); code != http.StatusOK {
		t.Fatalf("session A on its own upstream = %d, want 200", code)
	}
	if l, err := s.admin.Upstreams(b.ID); err != nil || len(l) != 0 {
		t.Fatalf("session B upstreams = %+v, %v", l, err)
	}
}

func TestUpstreamToolDeniedByPolicyIsHiddenAndRefused(t *testing.T) {
	rec, srv := newRecorder("echo", "danger")
	up := startHTTPUpstreamFor(t, srv)
	w := newWorld(t)
	w.writeConfig(t, withMCPRules(map[string]any{"tool": "danger", "tier": "deny"}, map[string]any{"tool": "echo", "tier": 0}))
	s := w.start(t)
	reg := w.register(t, s, "lab")
	if _, err := s.admin.SetUpstreams(reg.ID, httpUpstreamDefs(up.URL)); err != nil {
		t.Fatal(err)
	}
	cs := connectAt(t, s, "/mcp/fake", reg.Token)
	var names []string
	for tl, err := range cs.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, tl.Name)
	}
	if !slices.Equal(names, []string{"echo"}) {
		t.Fatalf("listed tools = %q, want only echo", names)
	}
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "danger", Arguments: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("a denied tool ran: %q", textOf(res))
	}
	if calls := rec.received("danger"); len(calls) != 0 {
		t.Fatalf("the upstream saw a denied call: %q", calls)
	}
	found := false
	for _, r := range w.records(t) {
		if r.Tool == "mcp:fake/danger" && r.Decision == "denied" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no audited deny for mcp:fake/danger: %+v", w.records(t))
	}
}

func TestUpstreamSecretsStayOutOfAuditResponsesAndErrors(t *testing.T) {
	const sentinel = "ARG-SENTINEL-VALUE-4711"
	up := startHTTPUpstream(t)
	w := newWorld(t)
	for _, secret := range []string{upstreamToken, up.URL, sentinel} {
		w.remember(secret)
	}
	w.writeConfig(t, withMCPPolicy())
	s := w.start(t)
	reg := w.register(t, s, "lab")
	secrets := []string{upstreamToken, up.URL, strings.TrimPrefix(up.URL, "http://")}
	clean := func(what string, b []byte) {
		t.Helper()
		for _, sec := range secrets {
			if bytes.Contains(b, []byte(sec)) {
				t.Errorf("%s contains %q: %s", what, sec, b)
			}
		}
	}

	views, err := s.admin.SetUpstreams(reg.ID, httpUpstreamDefs(up.URL))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(views)
	clean("SetUpstreams response", raw)
	list, err := s.admin.Upstreams(reg.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(list)
	clean("list response", raw)

	// A failing registration (a url on a stdio-looking definition) must not echo
	// the values it was given.
	bad := map[string]json.RawMessage{"fake": json.RawMessage(`{"type":"http","command":"x","url":"` + up.URL + `","headers":{"Authorization":"Bearer ` + upstreamToken + `"}}`)}
	_, err = s.admin.SetUpstreams(reg.ID, bad)
	if _, ok := errors.AsType[*admin.Error](err); !ok {
		t.Fatalf("a bad definition was accepted or failed oddly: %v", err)
	}
	clean("registration error", []byte(err.Error()))
	_, err = s.admin.SetUpstreams("no-such-session", httpUpstreamDefs(up.URL))
	if err == nil {
		t.Fatal("unknown session accepted")
	}
	clean("unknown session error", []byte(err.Error()))

	// A tier 0 call: the audit record has the argument names and a hash, never a value.
	cs := connectAt(t, s, "/mcp/fake", reg.Token)
	if got := echoCall(t, cs, sentinel); got != "echo:ok" {
		t.Fatalf("call = %q", got)
	}
	r := w.lastRecord(t, "mcp:fake/echo")
	if r.Facts["arg_names"] != "text" || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(r.Facts["args_sha256"]) {
		t.Fatalf("audit facts = %+v", r.Facts)
	}
	auditBytes, err := os.ReadFile(w.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	clean("audit file", auditBytes)
	if bytes.Contains(auditBytes, []byte(sentinel)) {
		t.Errorf("the audit file contains an argument value: %s", auditBytes)
	}
	w.assertNoSecretsLogged()
}
