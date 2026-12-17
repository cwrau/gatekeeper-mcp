package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

const proxySentinel = "ARGUMENT-SENTINEL-VALUE"

// callLog records the raw arguments the fake upstream received.
type callLog struct {
	mu   sync.Mutex
	args []string
}

func (c *callLog) add(raw json.RawMessage) {
	c.mu.Lock()
	c.args = append(c.args, string(raw))
	c.mu.Unlock()
}

func (c *callLog) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.args)
}

func (c *callLog) last() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.args) == 0 {
		return ""
	}
	return c.args[len(c.args)-1]
}

// recv waits at most 5 seconds for a value, so a regression fails fast
// instead of hanging until the test binary times out.
func recv[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

func objSchema() map[string]any {
	return map[string]any{
		"type":       "object",
		"properties": map[string]any{"text": map[string]any{"type": "string"}},
	}
}

func fakeUpstreamServer(log *callLog) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "0"}, nil)
	text := func(v string) *mcp.CallToolResult {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: v}}}
	}
	s.AddTool(&mcp.Tool{Name: "echo", Description: "echo text", InputSchema: objSchema()},
		func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			log.add(req.Params.Arguments)
			var in struct{ Text string }
			_ = json.Unmarshal(req.Params.Arguments, &in)
			return text("echo:" + in.Text), nil
		})
	s.AddTool(&mcp.Tool{Name: "secret_tool", Description: "hidden by policy", InputSchema: objSchema()},
		func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			log.add(req.Params.Arguments)
			return text("secret"), nil
		})
	s.AddTool(&mcp.Tool{Name: "big", Description: "returns a huge result", InputSchema: objSchema()},
		func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			log.add(req.Params.Arguments)
			return text(strings.Repeat("x", 5<<20)), nil
		})
	return s
}

type proxyEnv struct {
	*env
	pool     *upstream.Pool
	srv      *httptest.Server
	log      *callLog
	cfg      *policy.Config
	srvUp    *mcp.Server
	failDial *atomic.Bool // makes the fake upstream refuse connections
	dials    *atomic.Int32
	notify   *ToolNotifier
}

// setupProxy starts a gatekeeper handler with a pool whose "fake" upstream is
// served in memory. mcpYAML is the policy part of the config (version: 2 and
// the rules) appended to the base test config. The fake upstream is
// registered for session A only.
//
// tweak, if given, adjusts the gate (for example its rate limits) before the
// handler starts serving.
func setupProxy(t *testing.T, mcpYAML string, tweak ...func(*gate.Gate)) *proxyEnv {
	t.Helper()
	return setupProxyWith(t, mcpYAML, false, tweak...)
}

func setupProxyWith(t *testing.T, mcpYAML string, overHTTP bool, tweak ...func(*gate.Gate)) *proxyEnv {
	t.Helper()
	e := setup(t)
	for _, f := range tweak {
		f(e.deps.Gate)
	}
	log := &callLog{}
	srv := fakeUpstreamServer(log)
	var failDial atomic.Bool
	var dials atomic.Int32
	opts := upstream.Options{StateDir: t.TempDir(), MaxProcesses: 4}
	def := upstream.Def{Command: "unused", Env: map[string]string{"TOKEN": "UPSTREAM-SECRET"}}
	if overHTTP {
		up := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil))
		t.Cleanup(up.Close)
		def = upstream.Def{Type: "http", URL: up.URL}
	} else {
		opts.Dial = func(d upstream.Def, env []string, dir string) (mcp.Transport, *exec.Cmd, error) {
			dials.Add(1)
			if failDial.Load() {
				return nil, nil, os.ErrNotExist
			}
			ct, st := mcp.NewInMemoryTransports()
			go func() { _, _ = srv.Connect(context.Background(), st, nil) }()
			return ct, nil, nil
		}
	}
	pool := upstream.NewPool(opts)
	t.Cleanup(pool.Close)

	cfgPath := filepath.Join(e.root, "proxy.yaml")
	mustWrite(t, cfgPath, yamlHeader+mcpYAML)
	cfg, err := policy.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	deps := *e.deps
	deps.Policy = func() *policy.Config { return cfg }
	if err := e.store.SetUpstreams(e.sessA.ID, map[string]session.StoredUpstream{
		"fake": {Name: "fake", Definition: def.Canonical(), Hash: def.Hash()},
	}); err != nil {
		t.Fatal(err)
	}
	notify := NewToolNotifier()
	ts := httptest.NewServer(Handler(&deps, e.store, WithUpstreams(pool), WithToolNotifier(notify)))
	t.Cleanup(ts.Close)
	return &proxyEnv{env: e, pool: pool, srv: ts, log: log, cfg: cfg, failDial: &failDial, dials: &dials, srvUp: srv, notify: notify}
}

func (p *proxyEnv) connectPath(t *testing.T, path, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	tr := &mcp.StreamableClientTransport{Endpoint: p.srv.URL + path, HTTPClient: &http.Client{Transport: bearer{token}}}
	cs, err := client.Connect(context.Background(), tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func (p *proxyEnv) callEcho(t *testing.T, cs *mcp.ClientSession, text string) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": text}})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func toolNames(t *testing.T, cs *mcp.ClientSession) []string {
	t.Helper()
	var out []string
	for tl, err := range cs.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, tl.Name)
	}
	return out
}

const tier0Echo = "version: 2\nrules:\n  - tier: 0\n    match:\n      tools:\n        'mcp:fake/echo': {}\n        'mcp:fake/big': {}\n"

func TestProxyListsToolsWithTheUpstreamSchema(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	var found *mcp.Tool
	for tl, err := range cs.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		if tl.Name == "echo" {
			found = tl
		}
	}
	if found == nil {
		t.Fatal("echo not listed")
	}
	b, _ := json.Marshal(found.InputSchema)
	if !strings.Contains(string(b), `"text"`) {
		t.Fatalf("schema was not passed through: %s", b)
	}
	if found.Description != "echo text" {
		t.Fatalf("description = %q", found.Description)
	}
}

func TestProxyTier0CallRunsAtOnce(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	res := p.callEcho(t, cs, "hi")
	if res.IsError || textOf(res) != "echo:hi" {
		t.Fatalf("result = %+v %q", res, textOf(res))
	}
	if p.log.count() != 1 {
		t.Fatalf("upstream calls = %d", p.log.count())
	}
}

func TestProxyUnmatchedToolIsTier2AndRunsOnlyAfterApproval(t *testing.T) {
	p := setupProxy(t, "version: 2\n")
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	type result struct {
		res *mcp.CallToolResult
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "do it"}})
		done <- result{res, err}
	}()
	id := recv(t, p.notif.approvals, "an approval request")
	if p.log.count() != 0 {
		t.Fatal("the upstream ran before approval")
	}
	views := p.mgr.PendingViews()
	if len(views) != 1 {
		t.Fatalf("pending views = %d", len(views))
	}
	facts := views[0].Desc.Facts
	if facts["server"] != "fake" || facts["tool"] != "echo" || !strings.Contains(facts["arguments"], `"do it"`) {
		t.Fatalf("approval facts = %v", facts)
	}
	if err := p.mgr.DecideID(id, true, "test"); err != nil {
		t.Fatal(err)
	}
	r := recv(t, done, "the call result")
	if r.err != nil || r.res.IsError || textOf(r.res) != "echo:do it" {
		t.Fatalf("result = %+v, %v", r.res, r.err)
	}
	// What ran is exactly what was approved.
	var shownC, ranC bytes.Buffer
	if err := json.Compact(&shownC, []byte(facts["arguments"])); err != nil {
		t.Fatal(err)
	}
	if err := json.Compact(&ranC, []byte(p.log.last())); err != nil {
		t.Fatal(err)
	}
	if shownC.String() != ranC.String() {
		t.Fatalf("approved %s but ran %s", shownC.String(), ranC.String())
	}
	var shown, ran map[string]any
	_ = json.Unmarshal([]byte(facts["arguments"]), &shown)
	_ = json.Unmarshal([]byte(p.log.last()), &ran)
	if len(shown) != 1 || !reflect.DeepEqual(shown, ran) {
		t.Fatalf("approved %v but ran %v", shown, ran)
	}
}

func TestProxyDeniedApprovalNeverReachesTheUpstream(t *testing.T) {
	p := setupProxy(t, "version: 2\n")
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	done := make(chan *mcp.CallToolResult, 1)
	go func() {
		res, _ := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "no"}})
		done <- res
	}()
	id := recv(t, p.notif.approvals, "an approval request")
	if err := p.mgr.DecideID(id, false, "test"); err != nil {
		t.Fatal(err)
	}
	res := recv(t, done, "the call result")
	if res == nil || !res.IsError {
		t.Fatalf("result = %+v", res)
	}
	if p.log.count() != 0 {
		t.Fatal("a denied call reached the upstream")
	}
}

func TestProxyDenyRuleHidesTheToolAndRefusesTheCall(t *testing.T) {
	p := setupProxy(t, "version: 2\nrules:\n  - tier: deny\n    match:\n      tools:\n        'mcp:fake/secret_.*': {}\n  - tier: 0\n    match:\n      tools:\n        'mcp:fake/echo': {}\n")
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	for _, n := range toolNames(t, cs) {
		if n == "secret_tool" {
			t.Fatal("a denied tool is listed")
		}
	}
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "secret_tool", Arguments: map[string]any{}})
	if err == nil && (res == nil || !res.IsError) {
		t.Fatalf("calling a hidden tool succeeded: %+v", res)
	}
	if p.log.count() != 0 {
		t.Fatal("a hidden tool reached the upstream")
	}
}

func TestProxyArgumentRules(t *testing.T) {
	p := setupProxy(t, "version: 2\nmcp_default: deny\nrules:\n  - tier: 0\n    match:\n      tools:\n        'mcp:fake/echo':\n          args: {text: ['ok.*', fine]}\n")
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	if res := p.callEcho(t, cs, "ok-1"); res.IsError {
		t.Fatalf("matching argument was refused: %q", textOf(res))
	}
	if res := p.callEcho(t, cs, "bad"); !res.IsError {
		t.Fatal("non-matching argument must fall to the default (deny)")
	}
	if p.log.count() != 1 {
		t.Fatalf("upstream calls = %d, want 1", p.log.count())
	}
}

func TestProxyAuditHasNoArgumentValues(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	if res := p.callEcho(t, cs, proxySentinel); res.IsError {
		t.Fatalf("call failed: %q", textOf(res))
	}
	data, err := os.ReadFile(p.auditP)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(proxySentinel)) {
		t.Fatal("an argument value was written to the audit log")
	}
	if !bytes.Contains(data, []byte(`"arg_names":"text"`)) || !bytes.Contains(data, []byte(`"args_sha256"`)) || !bytes.Contains(data, []byte("mcp:fake/echo")) {
		t.Fatalf("audit record misses server, tool, argument names or hash:\n%s", data)
	}
	if bytes.Contains(data, []byte("UPSTREAM-SECRET")) {
		t.Fatal("an upstream secret was written to the audit log")
	}
}

func TestProxyRoutingAndAuthOrder(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	do := func(method, path, token string, hdr map[string]string) int {
		req, _ := http.NewRequest(method, p.srv.URL+path, strings.NewReader(listBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	cases := []struct {
		name   string
		method string
		path   string
		token  string
		hdr    map[string]string
		want   int
	}{
		{"no token", "POST", "/mcp/fake", "", nil, 401},
		{"bad token", "POST", "/mcp/fake", "nope", nil, 401},
		{"origin header", "POST", "/mcp/fake", p.tokA, map[string]string{"Origin": "https://evil"}, 403},
		{"GET not allowed", "GET", "/mcp/fake", p.tokA, nil, 405},
		{"unknown name", "POST", "/mcp/nothere", p.tokA, nil, 404},
		{"invalid name", "POST", "/mcp/Bad_Name", p.tokA, nil, 404},
		{"extra segment", "POST", "/mcp/fake/extra", p.tokA, nil, 404},
		{"other session has no such upstream", "POST", "/mcp/fake", p.tokB, nil, 404},
		{"known upstream", "POST", "/mcp/fake", p.tokA, nil, 200},
	}
	for _, tc := range cases {
		if got := do(tc.method, tc.path, tc.token, tc.hdr); got != tc.want {
			t.Errorf("%s: status = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestProxyCoreEndpointIsUnchanged(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	core := p.connectPath(t, "/mcp", p.tokA)
	var hasGit bool
	for _, n := range toolNames(t, core) {
		if n == "git_commit" {
			hasGit = true
		}
		if n == "echo" {
			t.Fatal("the core endpoint must not list upstream tools")
		}
	}
	if !hasGit {
		t.Fatal("git_commit missing on /mcp")
	}
	up := p.connectPath(t, "/mcp/fake", p.tokA)
	for _, n := range toolNames(t, up) {
		if n == "git_commit" {
			t.Fatal("an upstream endpoint must not list the git tools")
		}
	}
}

func TestProxyUpstreamDownGivesEmptyListAndACallError(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	p.failDial.Store(true)
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	if names := toolNames(t, cs); len(names) != 0 {
		t.Fatalf("tools of an unreachable upstream = %v", names)
	}
	// With nothing listed the call fails as an unknown tool; it must not carry
	// the definition.
	_, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "x"}})
	if err == nil {
		t.Fatal("a call to an unreachable upstream succeeded")
	}
	if strings.Contains(err.Error(), "UPSTREAM-SECRET") || strings.Contains(err.Error(), "unused") {
		t.Fatalf("error leaked definition content: %v", err)
	}
}

func TestProxyOversizedArgumentsAreRefusedNotTruncated(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	res := p.callEcho(t, cs, strings.Repeat("a", 20<<10))
	if !res.IsError || !strings.Contains(textOf(res), "16 KiB") {
		t.Fatalf("result = %+v %q", res, textOf(res))
	}
	if p.log.count() != 0 {
		t.Fatal("an oversized call reached the upstream")
	}
}

func TestProxyOversizedResultBecomesAnError(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "big", Arguments: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || textOf(res) != "result of fake/big is larger than 4 MiB" {
		t.Fatalf("result = %q (isError=%v)", textOf(res)[:min(len(textOf(res)), 80)], res.IsError)
	}
}

func TestProxyOversizedHTTPResultIsNoUpstreamOutage(t *testing.T) {
	p := setupProxyWith(t, tier0Echo, true)
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "big", Arguments: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	const want = "result of fake/big is larger than 4 MiB"
	if !res.IsError || textOf(res) != want {
		t.Fatalf("result = %q (isError=%v)", textOf(res)[:min(len(textOf(res)), 80)], res.IsError)
	}
	if got := p.callEcho(t, cs, "after"); got.IsError || textOf(got) != "echo:after" {
		t.Fatalf("call after the oversized result = %q", textOf(got))
	}
	data, err := os.ReadFile(p.auditP)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for line := range bytes.Lines(data) {
		var rec struct{ Phase, Tool, Decision, Error string }
		if json.Unmarshal(line, &rec) == nil && rec.Phase == "result" && rec.Tool == "mcp:fake/big" {
			found = rec.Decision == "failed" && rec.Error == want
		}
	}
	if !found {
		t.Fatalf("no failed result record naming the limit for mcp:fake/big:\n%s", data)
	}
}

func TestProxyNoUpstreamSecretReachesTheAgent(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	p.failDial.Store(true)
	p.pool.CloseSession(p.sessA.ID)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "x"}})
	var body string
	if res != nil {
		body = textOf(res)
	}
	if err != nil {
		body += err.Error()
	}
	if strings.Contains(body, "UPSTREAM-SECRET") || strings.Contains(body, "unused") {
		t.Fatalf("an error leaked definition content: %q", body)
	}
}

// auditData returns the whole audit file and fails if it carries an argument
// value, an upstream secret, or lacks a record for mcp:fake/echo.
func (p *proxyEnv) checkAuditClean(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile(p.auditP)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(proxySentinel)) {
		t.Fatalf("an argument value was written to the audit log:\n%s", data)
	}
	if bytes.Contains(data, []byte("UPSTREAM-SECRET")) {
		t.Fatalf("an upstream secret was written to the audit log:\n%s", data)
	}
	if !bytes.Contains(data, []byte("mcp:fake/echo")) {
		t.Fatalf("no audit record for the call:\n%s", data)
	}
}

func TestProxyAuditHasNoArgumentValuesOnAnyPath(t *testing.T) {
	const tier2 = "version: 2\n"
	const deny = "version: 2\nrules:\n  - tier: deny\n    match:\n      tools:\n        'mcp:fake/echo': {}\n"
	cases := []struct {
		name  string
		yaml  string
		tweak []func(*gate.Gate)
		run   func(t *testing.T, p *proxyEnv, cs *mcp.ClientSession)
	}{
		{"tier 2 approved", tier2, nil, func(t *testing.T, p *proxyEnv, cs *mcp.ClientSession) {
			done := make(chan *mcp.CallToolResult, 1)
			go func() {
				res, _ := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": proxySentinel}})
				done <- res
			}()
			id := recv(t, p.notif.approvals, "an approval request")
			views := p.mgr.PendingViews()
			if len(views) != 1 || !strings.Contains(views[0].Desc.Facts["arguments"], proxySentinel) {
				t.Fatalf("the approval page must show the full arguments: %+v", views)
			}
			if err := p.mgr.DecideID(id, true, "test"); err != nil {
				t.Fatal(err)
			}
			if res := recv(t, done, "the call result"); res == nil || res.IsError {
				t.Fatalf("result = %+v", res)
			}
		}},
		{"tier 2 denied", tier2, nil, func(t *testing.T, p *proxyEnv, cs *mcp.ClientSession) {
			done := make(chan *mcp.CallToolResult, 1)
			go func() {
				res, _ := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": proxySentinel}})
				done <- res
			}()
			id := recv(t, p.notif.approvals, "an approval request")
			if err := p.mgr.DecideID(id, false, "test"); err != nil {
				t.Fatal(err)
			}
			if res := recv(t, done, "the call result"); res == nil || !res.IsError {
				t.Fatalf("result = %+v", res)
			}
		}},
		{"deny rule", deny, nil, func(t *testing.T, p *proxyEnv, cs *mcp.ClientSession) {
			if res := p.callEcho(t, cs, proxySentinel); !res.IsError {
				t.Fatal("a denied call succeeded")
			}
		}},
		{"scalar args refused", tier0Echo, nil, func(t *testing.T, p *proxyEnv, cs *mcp.ClientSession) {
			res := p.rawCall(t, cs, `{"text":"`+proxySentinel+`","text":"b"}`)
			if !res.IsError {
				t.Fatal("duplicate key accepted")
			}
		}},
		{"rate limited", tier0Echo, []func(*gate.Gate){func(g *gate.Gate) { g.ToolCallsPerMinute, g.ToolCallBurst = 1, 1 }}, func(t *testing.T, p *proxyEnv, cs *mcp.ClientSession) {
			p.callEcho(t, cs, proxySentinel)
			res := p.callEcho(t, cs, proxySentinel)
			if !res.IsError || !strings.Contains(textOf(res), gate.ErrRateLimited.Error()) {
				t.Fatalf("second call = %q", textOf(res))
			}
		}},
		{"oversized", tier0Echo, nil, func(t *testing.T, p *proxyEnv, cs *mcp.ClientSession) {
			if res := p.callEcho(t, cs, proxySentinel+strings.Repeat("a", 20<<10)); !res.IsError {
				t.Fatal("oversized arguments accepted")
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := setupProxy(t, tc.yaml, tc.tweak...)
			cs := p.connectPath(t, "/mcp/fake", p.tokA)
			tc.run(t, p, cs)
			p.checkAuditClean(t)
		})
	}
}

// rawCall sends raw JSON text as the tool arguments, bypassing client-side
// marshaling, so malformed or ambiguous documents reach the server.
func (p *proxyEnv) rawCall(t *testing.T, cs *mcp.ClientSession, args string) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: json.RawMessage(args)})
	if err != nil {
		// A protocol-level refusal is a refusal as well.
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}}}
	}
	return res
}

func TestProxyRefusesAmbiguousArguments(t *testing.T) {
	cases := []struct{ name, args string }{
		{"duplicate key", `{"text":"a","text":"b"}`},
		{"case-variant duplicate", `{"text":"a","TEXT":"b"}`},
		{"null", `null`},
		{"trailing data", `{"text":"a"} {"text":"b"}`},
		{"invalid UTF-8", "{\"text\":\"\xff\"}"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := setupProxy(t, tier0Echo)
			cs := p.connectPath(t, "/mcp/fake", p.tokA)
			res := p.rawCall(t, cs, tc.args)
			if !res.IsError {
				t.Fatalf("accepted: %q", textOf(res))
			}
			if p.log.count() != 0 {
				t.Fatal("refused arguments reached the upstream")
			}
		})
	}
}

func TestProxyTier1NotificationCarriesNoArgumentValues(t *testing.T) {
	p := setupProxy(t, "version: 2\nrules:\n  - tier: 1\n    match:\n      tools:\n        'mcp:fake/echo': {}\n")
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	if res := p.callEcho(t, cs, proxySentinel); res.IsError {
		t.Fatalf("call failed: %q", textOf(res))
	}
	sum := recv(t, p.notif.infos, "the tier 1 notification")
	if strings.Contains(sum, proxySentinel) {
		t.Fatalf("an argument value reached the notification: %q", sum)
	}
	if !strings.Contains(sum, "mcp:fake/echo") || !strings.Contains(sum, "text") {
		t.Fatalf("summary lacks tool or argument name: %q", sum)
	}
}

func TestProxyRefusesInvalidUpstreamToolNames(t *testing.T) {
	p := setupProxy(t, "version: 2\nrules:\n  - tier: 0\n    match:\n      tools:\n        'mcp:fake/.*': {}\n")
	bad := []string{"a/b", "evil\u200bname", strings.Repeat("a", 129)}
	for _, n := range bad {
		p.srvUp.AddTool(&mcp.Tool{Name: n, InputSchema: objSchema()},
			func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				p.log.add(req.Params.Arguments)
				return &mcp.CallToolResult{}, nil
			})
	}
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	names := toolNames(t, cs)
	for _, n := range names {
		if slices.Contains(bad, n) {
			t.Fatalf("invalid tool name listed: %q", n)
		}
	}
	if !slices.Contains(names, "echo") {
		t.Fatalf("a valid name is missing: %v", names)
	}
	for _, n := range bad {
		if res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: n, Arguments: map[string]any{}}); err == nil && !res.IsError {
			t.Fatalf("invalid tool %q was callable", n)
		}
	}
	if p.log.count() != 0 {
		t.Fatal("an invalid tool reached the upstream")
	}
	if res := p.callEcho(t, cs, "ok"); res.IsError {
		t.Fatalf("valid tool broke: %q", textOf(res))
	}
}
