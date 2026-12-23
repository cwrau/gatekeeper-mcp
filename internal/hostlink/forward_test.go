package hostlink

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/mcpserver"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

type callRecord struct {
	sess             session.Session
	name, tool, args string
}

type fakeUpstreams struct {
	mu       sync.Mutex
	infos    map[string][]mcpserver.UpstreamInfo
	tools    map[string][]*mcp.Tool
	toolsErr error
	call     func(ctx context.Context, sess session.Session, name, tool string, raw json.RawMessage) (*mcp.CallToolResult, error)
	calls    []callRecord
}

func (f *fakeUpstreams) List(sess session.Session) []mcpserver.UpstreamInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.infos[sess.ID]
}

func (f *fakeUpstreams) Tools(_ context.Context, sess session.Session, name string) ([]*mcp.Tool, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	known := false
	for _, i := range f.infos[sess.ID] {
		known = known || i.Name == name
	}
	if !known {
		return nil, false, nil
	}
	if f.toolsErr != nil {
		return nil, true, f.toolsErr
	}
	return f.tools[name], true, nil
}

func (f *fakeUpstreams) Call(ctx context.Context, sess session.Session, name, tool string, raw json.RawMessage) (*mcp.CallToolResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, callRecord{sess, name, tool, string(raw)})
	fn := f.call
	f.mu.Unlock()
	if fn == nil {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	}
	return fn(ctx, sess, name, tool, raw)
}

func (f *fakeUpstreams) seen() []callRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]callRecord(nil), f.calls...)
}

type fakePRs struct {
	mu   sync.Mutex
	seen []string
	fn   func(ctx context.Context, tool string) (gate.Output, error)
}

func (f *fakePRs) run(ctx context.Context, sess session.Session, tool string, args any) (gate.Output, error) {
	b, _ := json.Marshal(args)
	f.mu.Lock()
	f.seen = append(f.seen, tool+" "+sess.ID+" "+sess.Host+" "+string(b))
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, tool)
	}
	if tool == "pr_create" {
		return gate.Output{Stdout: "https://example.test/up/proj/pull/9"}, nil
	}
	return gate.Output{}, nil
}

func (f *fakePRs) RemotePRCreate(ctx context.Context, sess session.Session, a hostproto.PRCreateArgs) (gate.Output, error) {
	return f.run(ctx, sess, "pr_create", a)
}

func (f *fakePRs) RemotePRComment(ctx context.Context, sess session.Session, a hostproto.PRCommentArgs) (gate.Output, error) {
	return f.run(ctx, sess, "pr_comment", a)
}

func (f *fakePRs) RemotePRMerge(ctx context.Context, sess session.Session, a hostproto.PRMergeArgs) (gate.Output, error) {
	return f.run(ctx, sess, "pr_merge", a)
}

func (f *fakePRs) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.seen...)
}

type fwdEnv struct {
	*env
	ups *fakeUpstreams
	prs *fakePRs
}

func newFwdEnv(t *testing.T, mod func(*Options)) *fwdEnv {
	t.Helper()
	ups := &fakeUpstreams{infos: map[string][]mcpserver.UpstreamInfo{}, tools: map[string][]*mcp.Tool{}}
	prs := &fakePRs{}
	e := newEnv(t, func(o *Options) {
		o.Upstreams, o.PRs = ups, prs
		if mod != nil {
			mod(o)
		}
	})
	return &fwdEnv{env: e, ups: ups, prs: prs}
}

func (e *fwdEnv) catalog(host string, names ...string) {
	e.t.Helper()
	defs := map[string]session.StoredUpstream{}
	for _, n := range names {
		d := upstream.Def{Command: "unused-" + n}
		defs[n] = session.StoredUpstream{Name: n, Definition: d.Canonical(), Hash: d.Hash()}
	}
	if _, err := e.store.SetHostUpstreams(host, defs); err != nil {
		e.t.Fatal(err)
	}
}

func (e *fwdEnv) sessionWith(s *hostauth.Signer, names ...string) string {
	e.t.Helper()
	rec := e.do(s, "POST", hostproto.PathSessions, mustJSON(e.t, hostproto.SessionRequest{Label: "lab", Upstreams: names}))
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("session: %d %s", rec.Code, rec.Body)
	}
	id := decode[hostproto.SessionResponse](e.t, rec).ID
	infos := make([]mcpserver.UpstreamInfo, 0, len(names))
	for _, n := range names {
		infos = append(infos, mcpserver.UpstreamInfo{Name: n, Type: "stdio"})
	}
	e.ups.mu.Lock()
	e.ups.infos[id] = infos
	e.ups.mu.Unlock()
	return id
}

func (e *fwdEnv) run(s *hostauth.Signer, sid, tool string, args any) hostproto.CallStatus {
	e.t.Helper()
	rec := e.submit(s, sid, tool, args)
	if rec.Code != http.StatusAccepted {
		e.t.Fatalf("submit %s: %d %s", tool, rec.Code, rec.Body)
	}
	return decode[hostproto.CallStatus](e.t, e.poll(s, decode[hostproto.CallResponse](e.t, rec).CallID, 5))
}

func TestSessionWithUpstreams(t *testing.T) {
	e := newFwdEnv(t, nil)
	e.catalog("example-host", "alpha", "beta")
	rec := e.req("POST", hostproto.PathSessions, mustJSON(t, hostproto.SessionRequest{Label: "lab", Upstreams: []string{"beta", "alpha"}}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	resp := decode[hostproto.SessionResponse](t, rec)
	if strings.Join(resp.Upstreams, ",") != "alpha,beta" {
		t.Fatalf("upstreams = %v", resp.Upstreams)
	}
	stored, err := e.store.Upstreams(resp.ID)
	if err != nil || len(stored) != 2 {
		t.Fatalf("stored = %v %v", stored, err)
	}
}

func TestSessionWithoutUpstreamsStaysWorking(t *testing.T) {
	e := newFwdEnv(t, nil)
	rec := e.req("POST", hostproto.PathSessions, mustJSON(t, hostproto.SessionRequest{Label: "lab"}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if resp := decode[hostproto.SessionResponse](t, rec); len(resp.Upstreams) != 0 {
		t.Fatalf("%+v", resp)
	}
}

func TestSessionWithUnknownUpstreamIsRefusedWithoutRevealingTheCatalog(t *testing.T) {
	e := newFwdEnv(t, nil)
	other := e.addHost("other")
	e.catalog("example-host", "alpha")
	e.catalog("other", "secret-entry")
	before := len(e.store.List())
	unknown := e.req("POST", hostproto.PathSessions, mustJSON(t, hostproto.SessionRequest{Label: "lab", Upstreams: []string{"missing"}}))
	foreign := e.req("POST", hostproto.PathSessions, mustJSON(t, hostproto.SessionRequest{Label: "lab", Upstreams: []string{"secret-entry"}}))
	invalid := e.req("POST", hostproto.PathSessions, mustJSON(t, hostproto.SessionRequest{Label: "lab", Upstreams: []string{"../x"}}))
	for name, rec := range map[string]*struct {
		code int
		body string
	}{
		"unknown": {unknown.Code, unknown.Body.String()},
		"foreign": {foreign.Code, foreign.Body.String()},
		"invalid": {invalid.Code, invalid.Body.String()},
	} {
		if rec.code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %s", name, rec.code, rec.body)
		}
		for _, leak := range []string{"alpha", "secret-entry", "missing", "../x", "other"} {
			if strings.Contains(rec.body, leak) {
				t.Errorf("%s: body leaks %q: %s", name, leak, rec.body)
			}
		}
	}
	if unknown.Body.String() != foreign.Body.String() {
		t.Fatalf("unknown and foreign differ: %q vs %q", unknown.Body, foreign.Body)
	}
	if len(e.store.List()) != before {
		t.Fatal("a session was registered")
	}
	if rec := e.do(&other, "POST", hostproto.PathSessions, mustJSON(t, hostproto.SessionRequest{Label: "lab", Upstreams: []string{"secret-entry"}})); rec.Code != http.StatusCreated {
		t.Fatalf("own entry: %d %s", rec.Code, rec.Body)
	}
}

func TestListUpstreams(t *testing.T) {
	e := newFwdEnv(t, nil)
	e.catalog("example-host", "alpha")
	sid := e.sessionWith(&e.signer, "alpha")
	rec := e.req("GET", hostproto.UpstreamsPath(sid), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	got := decode[hostproto.UpstreamsResponse](t, rec)
	if len(got.Upstreams) != 1 || got.Upstreams[0].Name != "alpha" || got.Upstreams[0].Type != "stdio" {
		t.Fatalf("%+v", got)
	}
	empty := e.newSession(&e.signer)
	if rec := e.req("GET", hostproto.UpstreamsPath(empty), nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"upstreams":[]`) {
		t.Fatalf("empty list: %d %s", rec.Code, rec.Body)
	}
}

func TestUpstreamRoutesLookUnknownForForeignRevokedAndMissing(t *testing.T) {
	e := newFwdEnv(t, nil)
	other := e.addHost("other")
	e.catalog("example-host", "alpha")
	sid := e.sessionWith(&e.signer, "alpha")
	revoked := e.sessionWith(&e.signer)
	if _, err := e.store.Revoke(revoked); err != nil {
		t.Fatal(err)
	}
	paths := map[string]string{
		"list":  hostproto.UpstreamsPath(sid),
		"tools": hostproto.UpstreamToolsPath(sid, "alpha"),
	}
	for name, p := range paths {
		foreign := e.do(&other, "GET", p, nil)
		missing := e.req("GET", hostproto.UpstreamsPath("nope"), nil)
		if foreign.Code != http.StatusNotFound || foreign.Body.String() != missing.Body.String() {
			t.Errorf("%s foreign: %d %q vs %q", name, foreign.Code, foreign.Body, missing.Body)
		}
		if rec := e.do(nil, "GET", p, nil); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s unsigned: %d", name, rec.Code)
		}
	}
	if rec := e.req("GET", hostproto.UpstreamsPath(revoked), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("revoked list: %d", rec.Code)
	}
	if rec := e.req("GET", hostproto.UpstreamToolsPath(revoked, "alpha"), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("revoked tools: %d", rec.Code)
	}
	missingName := e.req("GET", hostproto.UpstreamToolsPath(sid, "nope"), nil)
	missingSession := e.req("GET", hostproto.UpstreamToolsPath("nope", "alpha"), nil)
	if missingName.Code != http.StatusNotFound || missingName.Body.String() == missingSession.Body.String() || !strings.Contains(missingName.Body.String(), "unknown upstream") {
		t.Fatalf("unknown name %d %q vs unknown session %d %q", missingName.Code, missingName.Body, missingSession.Code, missingSession.Body)
	}
	gone := e.sessionWith(&e.signer)
	if removed := e.req("GET", hostproto.UpstreamToolsPath(gone, "alpha"), nil); removed.Code != http.StatusNotFound || removed.Body.String() != missingName.Body.String() {
		t.Fatalf("removed upstream %d %q vs unknown name %q", removed.Code, removed.Body, missingName.Body)
	}
	if rec := e.req("GET", hostproto.UpstreamToolsPath(sid, "../x"), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("invalid name: %d", rec.Code)
	}
}

func TestListUpstreamTools(t *testing.T) {
	e := newFwdEnv(t, nil)
	e.catalog("example-host", "alpha")
	sid := e.sessionWith(&e.signer, "alpha")
	e.ups.tools["alpha"] = []*mcp.Tool{{
		Name: "echo", Title: "Echo", Description: "echo text",
		InputSchema:  map[string]any{"type": "object", "properties": map[string]any{"text": map[string]any{"type": "string"}}},
		OutputSchema: map[string]any{"type": "object"},
		Annotations:  &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, {
		Name: "plain", InputSchema: map[string]any{"type": "object"},
	}}
	rec := e.req("GET", hostproto.UpstreamToolsPath(sid, "alpha"), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	got := decode[hostproto.ToolsResponse](t, rec)
	if len(got.Tools) != 2 {
		t.Fatalf("%+v", got)
	}
	echo := got.Tools[0]
	if echo.Name != "echo" || echo.Title != "Echo" || echo.Description != "echo text" ||
		!strings.Contains(string(echo.InputSchema), `"text"`) || string(echo.OutputSchema) != `{"type":"object"}` ||
		!strings.Contains(string(echo.Annotations), "readOnlyHint") {
		t.Fatalf("%+v", echo)
	}
	plain := got.Tools[1]
	if len(plain.OutputSchema) != 0 || len(plain.Annotations) != 0 {
		t.Fatalf("%+v", plain)
	}
}

func TestListUpstreamToolsFailureIsFixed(t *testing.T) {
	e := newFwdEnv(t, nil)
	e.catalog("example-host", "alpha")
	sid := e.sessionWith(&e.signer, "alpha")
	e.ups.toolsErr = errors.New("dial /usr/bin/secret-binary TOKEN=hunter2 failed")
	rec := e.req("GET", hostproto.UpstreamToolsPath(sid, "alpha"), nil)
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "hunter2") || strings.Contains(rec.Body.String(), "secret-binary") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestUpstreamRoutesWithoutAnUpstreamsObjectAreNotFound(t *testing.T) {
	e := newEnv(t, nil)
	sid := e.newSession(&e.signer)
	if rec := e.req("GET", hostproto.UpstreamsPath(sid), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("%d", rec.Code)
	}
	if rec := e.req("GET", hostproto.UpstreamToolsPath(sid, "alpha"), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("%d", rec.Code)
	}
	st := decode[hostproto.CallStatus](t, e.poll(&e.signer, decode[hostproto.CallResponse](t, e.submit(&e.signer, sid, "pr_create", hostproto.PRCreateArgs{RepoURL: "https://example.test/a/b"})).CallID, 5))
	if st.State != hostproto.StateFailed || st.Error != unsupportedMsg {
		t.Fatalf("%+v", st)
	}
	st = decode[hostproto.CallStatus](t, e.poll(&e.signer, decode[hostproto.CallResponse](t, e.submit(&e.signer, sid, "mcp:alpha/echo", map[string]any{})).CallID, 5))
	if st.State != hostproto.StateFailed || st.Error != unsupportedMsg {
		t.Fatalf("mcp call %+v", st)
	}
}

func TestMCPCallReturnsTheResultUnmodified(t *testing.T) {
	e := newFwdEnv(t, nil)
	e.catalog("example-host", "alpha")
	sid := e.sessionWith(&e.signer, "alpha")
	want := &mcp.CallToolResult{
		Content:           []mcp.Content{&mcp.TextContent{Text: "echo:hi"}},
		StructuredContent: map[string]any{"n": 1},
	}
	e.ups.call = func(context.Context, session.Session, string, string, json.RawMessage) (*mcp.CallToolResult, error) {
		return want, nil
	}
	st := e.run(&e.signer, sid, "mcp:alpha/echo", map[string]any{"text": "hi", "n": 1})
	if st.State != hostproto.StateDone || st.Output == nil {
		t.Fatalf("%+v", st)
	}
	wantJSON, _ := json.Marshal(want)
	if string(st.Output.Result) != string(wantJSON) {
		t.Fatalf("result %s, want %s", st.Output.Result, wantJSON)
	}
	seen := e.ups.seen()
	if len(seen) != 1 || seen[0].sess.ID != sid || seen[0].sess.Host != "example-host" || seen[0].name != "alpha" ||
		seen[0].tool != "echo" || seen[0].args != string(mustJSON(t, map[string]any{"text": "hi", "n": 1})) {
		t.Fatalf("seen = %+v", seen)
	}
}

func TestMCPCallUpstreamErrorResultIsStillDone(t *testing.T) {
	e := newFwdEnv(t, nil)
	e.catalog("example-host", "alpha")
	sid := e.sessionWith(&e.signer, "alpha")
	e.ups.call = func(context.Context, session.Session, string, string, json.RawMessage) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "tool said no"}}}, nil
	}
	st := e.run(&e.signer, sid, "mcp:alpha/echo", map[string]any{})
	if st.State != hostproto.StateDone || st.Output == nil || !strings.Contains(string(st.Output.Result), `"isError":true`) {
		t.Fatalf("%+v", st)
	}
}

func TestMCPCallGateRefusalFailsWithTheGateText(t *testing.T) {
	e := newFwdEnv(t, nil)
	e.catalog("example-host", "alpha")
	sid := e.sessionWith(&e.signer, "alpha")
	e.ups.call = func(context.Context, session.Session, string, string, json.RawMessage) (*mcp.CallToolResult, error) {
		return nil, errors.New("denied by policy")
	}
	st := e.run(&e.signer, sid, "mcp:alpha/echo", map[string]any{})
	if st.State != hostproto.StateFailed || st.Error != "denied by policy" || st.Output != nil {
		t.Fatalf("%+v", st)
	}
}

func TestMCPCallOversizedResultFails(t *testing.T) {
	e := newFwdEnv(t, nil)
	e.catalog("example-host", "alpha")
	sid := e.sessionWith(&e.signer, "alpha")
	e.ups.call = func(context.Context, session.Session, string, string, json.RawMessage) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: strings.Repeat("x", 4<<20)}}}, nil
	}
	st := e.run(&e.signer, sid, "mcp:alpha/echo", map[string]any{})
	if st.State != hostproto.StateFailed || st.Error != "result of alpha/echo is larger than 4 MiB" {
		t.Fatalf("%+v", st)
	}
}

func TestMCPCallToolNameShapeAndUnknownUpstream(t *testing.T) {
	e := newFwdEnv(t, nil)
	other := e.addHost("other")
	e.catalog("example-host", "alpha")
	e.catalog("other", "beta")
	sid := e.sessionWith(&e.signer, "alpha")
	osid := e.sessionWith(&other, "beta")
	for _, tool := range []string{"mcp:", "mcp:alpha", "mcp:alpha/", "mcp:/echo", "mcp:alpha/a/b", "mcp:Alpha/echo",
		"mcp:alpha/evil\u200bname", "mcp:alpha/" + strings.Repeat("a", 129), "mcp:../x/echo", "mcp:alpha/ech o"} {
		if rec := e.submit(&e.signer, sid, tool, map[string]any{}); rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound {
			t.Errorf("%q: %d %s", tool, rec.Code, rec.Body)
		}
	}
	unknown := e.submit(&e.signer, sid, "mcp:nope/echo", map[string]any{})
	foreignName := e.submit(&e.signer, sid, "mcp:beta/echo", map[string]any{})
	foreignSession := e.submit(&e.signer, osid, "mcp:beta/echo", map[string]any{})
	missingSession := e.submit(&e.signer, "nope", "mcp:alpha/echo", map[string]any{})
	for name, rec := range map[string]*struct {
		code int
		body string
	}{
		"foreign session": {foreignSession.Code, foreignSession.Body.String()},
	} {
		if rec.code != http.StatusNotFound || rec.body != missingSession.Body.String() {
			t.Errorf("%s: %d %q vs %q", name, rec.code, rec.body, missingSession.Body)
		}
	}
	for name, rec := range map[string]*httptest.ResponseRecorder{"unknown name": unknown, "foreign name": foreignName} {
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "unknown upstream") || rec.Body.String() != unknown.Body.String() {
			t.Errorf("%s: %d %q", name, rec.Code, rec.Body)
		}
	}
	if n := len(e.ups.seen()); n != 0 {
		t.Fatalf("%d calls reached the upstreams", n)
	}
}

func TestMCPCallBadArguments(t *testing.T) {
	e := newFwdEnv(t, nil)
	e.catalog("example-host", "alpha")
	sid := e.sessionWith(&e.signer, "alpha")
	body := mustJSON(t, map[string]any{"session": sid, "tool": "mcp:alpha/echo", "args": []int{1}, "x": 1})
	if rec := e.req("POST", hostproto.PathCalls, body); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", rec.Code)
	}
}

func TestMCPCallPassesRawArgumentsThrough(t *testing.T) {
	e := newFwdEnv(t, nil)
	e.catalog("example-host", "alpha")
	sid := e.sessionWith(&e.signer, "alpha")
	raw := `{"text":"a","text":"b"}`
	body := []byte(`{"session":"` + sid + `","tool":"mcp:alpha/echo","args":` + raw + `}`)
	rec := e.req("POST", hostproto.PathCalls, body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	e.poll(&e.signer, decode[hostproto.CallResponse](t, rec).CallID, 5)
	seen := e.ups.seen()
	if len(seen) != 1 || seen[0].args != raw {
		t.Fatalf("seen = %+v", seen)
	}
}

func TestRunningMCPAndPRCallsAreBoundedPerSession(t *testing.T) {
	e := newFwdEnv(t, func(o *Options) { o.MaxCallsPerSession = 2; o.MaxRunningCalls = 8 })
	e.catalog("example-host", "alpha")
	sid := e.sessionWith(&e.signer, "alpha")
	sid2 := e.sessionWith(&e.signer, "alpha")
	release := make(chan struct{})
	started := make(chan struct{}, 8)
	block := func(ctx context.Context) (gate.Output, error) {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return gate.Output{}, nil
	}
	e.prs.fn = func(ctx context.Context, _ string) (gate.Output, error) { return block(ctx) }
	e.ups.call = func(ctx context.Context, _ session.Session, _, _ string, _ json.RawMessage) (*mcp.CallToolResult, error) {
		_, err := block(ctx)
		return &mcp.CallToolResult{}, err
	}
	t.Cleanup(func() { close(release) })
	for _, tool := range []string{"mcp:alpha/echo", "pr_comment"} {
		args := any(map[string]any{})
		if tool == "pr_comment" {
			args = hostproto.PRCommentArgs{RepoURL: "https://example.test/a/b", Number: 1, Body: "x"}
		}
		rec := e.submit(&e.signer, sid, tool, args)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("%s: %d %s", tool, rec.Code, rec.Body)
		}
		<-started
	}
	if rec := e.submit(&e.signer, sid, "mcp:alpha/echo", map[string]any{}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("third call: %d %s", rec.Code, rec.Body)
	}
	if rec := e.submit(&e.signer, sid2, "mcp:alpha/echo", map[string]any{}); rec.Code != http.StatusAccepted {
		t.Fatalf("another session: %d %s", rec.Code, rec.Body)
	}
	<-started
}

func TestSessionCallSlotIsFreedWhenTheCallEnds(t *testing.T) {
	e := newFwdEnv(t, func(o *Options) { o.MaxCallsPerSession = 1 })
	e.catalog("example-host", "alpha")
	sid := e.sessionWith(&e.signer, "alpha")
	for range 3 {
		if st := e.run(&e.signer, sid, "mcp:alpha/echo", map[string]any{}); st.State != hostproto.StateDone {
			t.Fatalf("%+v", st)
		}
	}
}

func TestRevokeCancelsARunningMCPCall(t *testing.T) {
	e := newFwdEnv(t, nil)
	e.catalog("example-host", "alpha")
	sid := e.sessionWith(&e.signer, "alpha")
	started := make(chan struct{})
	e.ups.call = func(ctx context.Context, _ session.Session, _, _ string, _ json.RawMessage) (*mcp.CallToolResult, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	rec := e.submit(&e.signer, sid, "mcp:alpha/echo", map[string]any{})
	id := decode[hostproto.CallResponse](t, rec).CallID
	<-started
	if rec := e.req("DELETE", hostproto.SessionPath(sid), nil); rec.Code != http.StatusNoContent {
		t.Fatalf("%d", rec.Code)
	}
	st := decode[hostproto.CallStatus](t, e.poll(&e.signer, id, 5))
	if st.State != hostproto.StateFailed || !strings.Contains(st.Error, "revoked") {
		t.Fatalf("%+v", st)
	}
}

func TestDeletingASessionCallsOnRevoke(t *testing.T) {
	var mu sync.Mutex
	var got []string
	e := newFwdEnv(t, func(o *Options) {
		o.OnRevoke = func(id string) { mu.Lock(); got = append(got, id); mu.Unlock() }
	})
	sid := e.newSession(&e.signer)
	if rec := e.req("DELETE", hostproto.SessionPath(sid), nil); rec.Code != http.StatusNoContent {
		t.Fatalf("%d", rec.Code)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != sid {
		t.Fatalf("got %v", got)
	}
}

func TestMCPCallPanicBecomesAFailure(t *testing.T) {
	e := newFwdEnv(t, nil)
	e.catalog("example-host", "alpha")
	sid := e.sessionWith(&e.signer, "alpha")
	e.ups.call = func(context.Context, session.Session, string, string, json.RawMessage) (*mcp.CallToolResult, error) {
		panic("boom")
	}
	if st := e.run(&e.signer, sid, "mcp:alpha/echo", map[string]any{}); st.State != hostproto.StateFailed || strings.Contains(st.Error, "boom") {
		t.Fatalf("%+v", st)
	}
}

func TestPRCallsDispatch(t *testing.T) {
	e := newFwdEnv(t, nil)
	sid := e.newSession(&e.signer)
	st := e.run(&e.signer, sid, "pr_create", hostproto.PRCreateArgs{RepoURL: "https://example.test/up/proj.git", RepoPath: "/home/dev/proj", Remote: "origin", Title: "t", Body: "b", Base: "main", Head: "x"})
	if st.State != hostproto.StateDone || st.Output == nil || st.Output.Stdout != "https://example.test/up/proj/pull/9" {
		t.Fatalf("create %+v", st)
	}
	st = e.run(&e.signer, sid, "pr_comment", hostproto.PRCommentArgs{RepoURL: "https://example.test/up/proj.git", Number: 3, Body: "hi"})
	if st.State != hostproto.StateDone || st.Output == nil || st.Output.Stdout != "" {
		t.Fatalf("comment %+v", st)
	}
	st = e.run(&e.signer, sid, "pr_merge", hostproto.PRMergeArgs{RepoURL: "https://example.test/up/proj.git", Number: 3, Method: "squash"})
	if st.State != hostproto.StateDone {
		t.Fatalf("merge %+v", st)
	}
	calls := e.prs.calls()
	if len(calls) != 3 || !strings.HasPrefix(calls[0], "pr_create "+sid+" example-host ") || !strings.Contains(calls[0], `"repo_path":"/home/dev/proj"`) ||
		!strings.HasPrefix(calls[1], "pr_comment ") || !strings.HasPrefix(calls[2], "pr_merge ") {
		t.Fatalf("calls = %v", calls)
	}
}

func TestPRCallFailureCarriesTheText(t *testing.T) {
	e := newFwdEnv(t, nil)
	sid := e.newSession(&e.signer)
	e.prs.fn = func(context.Context, string) (gate.Output, error) {
		return gate.Output{}, errors.New("denied: by policy")
	}
	st := e.run(&e.signer, sid, "pr_merge", hostproto.PRMergeArgs{RepoURL: "https://example.test/up/proj.git", Number: 3, Method: "squash"})
	if st.State != hostproto.StateFailed || st.Error != "denied: by policy" {
		t.Fatalf("%+v", st)
	}
}

func TestPRCallBadArgumentsAndURLs(t *testing.T) {
	e := newFwdEnv(t, nil)
	sid := e.newSession(&e.signer)
	for name, args := range map[string]any{
		"unknown field": map[string]any{"repo_url": "https://example.test/a/b", "nope": 1},
		"wrong type":    map[string]any{"repo_url": "https://example.test/a/b", "number": "x"},
	} {
		if rec := e.submit(&e.signer, sid, "pr_comment", args); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	for name, u := range map[string]string{
		"control": "https://example.test/a\x1bb",
		"newline": "https://example.test/a\nb",
		"long":    "https://example.test/" + strings.Repeat("a", 5000),
	} {
		if rec := e.submit(&e.signer, sid, "pr_comment", hostproto.PRCommentArgs{RepoURL: u, Number: 1, Body: "x"}); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	if n := len(e.prs.calls()); n != 0 {
		t.Fatalf("%d calls reached the tools", n)
	}
}

func TestPRCallsOfAnotherHostsSessionLookUnknown(t *testing.T) {
	e := newFwdEnv(t, nil)
	other := e.addHost("other")
	osid := e.newSession(&other)
	if rec := e.submit(&e.signer, osid, "pr_create", hostproto.PRCreateArgs{RepoURL: "https://example.test/a/b"}); rec.Code != http.StatusNotFound {
		t.Fatalf("%d", rec.Code)
	}
	if n := len(e.prs.calls()); n != 0 {
		t.Fatal("the tools were reached")
	}
}

func TestForwardedCallTimeoutDeadlineIsAdvertised(t *testing.T) {
	e := newFwdEnv(t, func(o *Options) { o.ApprovalTimeout = func() time.Duration { return 10 * time.Minute } })
	sid := e.newSession(&e.signer)
	rec := e.submit(&e.signer, sid, "pr_create", hostproto.PRCreateArgs{RepoURL: "https://example.test/a/b"})
	if resp := decode[hostproto.CallResponse](t, rec); resp.DeadlineSeconds != int((10*time.Minute+deadlineMargin)/time.Second) {
		t.Fatalf("%+v", resp)
	}
}

func TestAShortApprovalTimeoutStillLeavesTimeForALogin(t *testing.T) {
	e := newFwdEnv(t, func(o *Options) { o.ApprovalTimeout = func() time.Duration { return time.Minute } })
	sid := e.newSession(&e.signer)
	rec := e.submit(&e.signer, sid, "pr_create", hostproto.PRCreateArgs{RepoURL: "https://example.test/a/b"})
	if resp := decode[hostproto.CallResponse](t, rec); resp.DeadlineSeconds != int((minCallWait+deadlineMargin)/time.Second) {
		t.Fatalf("%+v", resp)
	}
}

func TestRepoURLWithCredentialsIsRefusedEverywhere(t *testing.T) {
	e := newFwdEnv(t, nil)
	sid := e.newSession(&e.signer)
	repoID := strings.Repeat("a", 32)
	for name, u := range map[string]string{
		"https password": "https://user:s3cret@example.test/a/b",
		"https token":    "https://s3cret@example.test/a/b",
		"ssh password":   "ssh://git:s3cret@example.test/a/b",
	} {
		recs := map[string]*httptest.ResponseRecorder{
			"pr_create":  e.submit(&e.signer, sid, "pr_create", hostproto.PRCreateArgs{RepoURL: u}),
			"pr_comment": e.submit(&e.signer, sid, "pr_comment", hostproto.PRCommentArgs{RepoURL: u, Number: 1, Body: "x"}),
			"pr_merge":   e.submit(&e.signer, sid, "pr_merge", hostproto.PRMergeArgs{RepoURL: u, Number: 1, Method: "merge"}),
			"commit":     e.submit(&e.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID, RepoURL: u}),
			"have":       e.req("GET", hostproto.HavePath(repoID, u), nil),
			"upload":     e.req("POST", hostproto.UploadsPath(repoID, u), nil),
		}
		for what, rec := range recs {
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "credentials") || strings.Contains(rec.Body.String(), "s3cret") {
				t.Errorf("%s %s: %d %q", name, what, rec.Code, rec.Body)
			}
		}
	}
	if n := len(e.prs.calls()); n != 0 {
		t.Fatalf("%d calls reached the tools", n)
	}
	ok := e.submit(&e.signer, sid, "pr_comment", hostproto.PRCommentArgs{RepoURL: "ssh://git@example.test/a/b", Number: 1, Body: "x"})
	if ok.Code != http.StatusAccepted {
		t.Fatalf("username-only ssh url: %d %s", ok.Code, ok.Body)
	}
}

func TestMCPCallUnescapesOnlyHTMLEscapesInStrings(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"escaped", `{"cmd":"a ~u0026~u0026 b ~u003cx~u003e ~u003C~u003E"}`, `{"cmd":"a && b <x> <>"}`},
		{"already plain", `{"cmd":"a && b <x>"}`, `{"cmd":"a && b <x>"}`},
		{"escaped backslash is kept", `{"cmd":"~~u003c"}`, `{"cmd":"~~u003c"}`},
		{"other escapes are kept", `{"cmd":"~n~u0041~u2028~"~u003c"}`, `{"cmd":"~n~u0041~u2028~"<"}`},
		{"key order and duplicates are kept", `{"b":"~u003c","a":1,"b":"~u0026"}`, `{"b":"<","a":1,"b":"&"}`},
		{"outside strings nothing changes", `{"a" : [1, 2] }`, `{"a" : [1, 2] }`},
	}
	bs := strings.NewReplacer("~", `\`)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newFwdEnv(t, nil)
			e.catalog("example-host", "alpha")
			sid := e.sessionWith(&e.signer, "alpha")
			body := []byte(`{"session":"` + sid + `","tool":"mcp:alpha/echo","args":` + bs.Replace(c.in) + `}`)
			rec := e.req("POST", hostproto.PathCalls, body)
			if rec.Code != http.StatusAccepted {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			e.poll(&e.signer, decode[hostproto.CallResponse](t, rec).CallID, 5)
			seen := e.ups.seen()
			if want := bs.Replace(c.want); len(seen) != 1 || seen[0].args != want {
				t.Fatalf("seen = %+v, want %s", seen, want)
			}
		})
	}
}

func TestHostileRepoURLsAreRefusedEverywhere(t *testing.T) {
	bs := strings.NewReplacer("~", `\`)
	urls := []string{
		"HTTPS://glpat-s3cret@gitlab.com/o/r", bs.Replace("https:/~u:s3cret@host/o/r"), "https://u:s3%40cret@host/o/r",
		"https://u:s3cret@host/o/r with space", "s3cret:x@example.test:up/pro@j.git", "Https://s3cret@host/o/r",
	}
	e := newFwdEnv(t, nil)
	sid := e.newSession(&e.signer)
	repoID := strings.Repeat("a", 32)
	for _, u := range urls {
		recs := map[string]*httptest.ResponseRecorder{
			"pr_create":  e.submit(&e.signer, sid, "pr_create", hostproto.PRCreateArgs{RepoURL: u}),
			"pr_comment": e.submit(&e.signer, sid, "pr_comment", hostproto.PRCommentArgs{RepoURL: u, Number: 1, Body: "x"}),
			"pr_merge":   e.submit(&e.signer, sid, "pr_merge", hostproto.PRMergeArgs{RepoURL: u, Number: 1, Method: "merge"}),
			"commit":     e.submit(&e.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID, RepoURL: u}),
			"have":       e.req("GET", hostproto.HavePath(repoID, u), nil),
			"upload":     e.req("POST", hostproto.UploadsPath(repoID, u), nil),
		}
		for what, rec := range recs {
			if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "s3cret") {
				t.Errorf("%q %s: %d %q", u, what, rec.Code, rec.Body)
			}
		}
	}
	if n := len(e.prs.calls()); n != 0 {
		t.Fatalf("%d calls reached the tools", n)
	}
}

func TestStoredResultsAreBoundedPerHostOldestFinishedFirst(t *testing.T) {
	e := newFwdEnv(t, func(o *Options) { o.MaxStoredResultBytes = 3500 })
	e.catalog("example-host", "alpha")
	sid := e.sessionWith(&e.signer, "alpha")
	release := make(chan struct{})
	e.ups.call = func(_ context.Context, _ session.Session, _, tool string, _ json.RawMessage) (*mcp.CallToolResult, error) {
		if tool == "slow" {
			<-release
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: strings.Repeat("x", 1000)}}}, nil
	}
	submit := func(tool string) string {
		rec := e.submit(&e.signer, sid, "mcp:alpha/"+tool, map[string]any{})
		if rec.Code != http.StatusAccepted {
			t.Fatalf("submit: %d %s", rec.Code, rec.Body)
		}
		return decode[hostproto.CallResponse](t, rec).CallID
	}
	slow := submit("slow")
	var ids []string
	for range 6 {
		id := submit("fast")
		if rec := e.poll(&e.signer, id, 5); decode[hostproto.CallStatus](t, rec).State != hostproto.StateDone {
			t.Fatalf("call did not finish: %s", rec.Body)
		}
		ids = append(ids, id)
	}
	for i, id := range ids {
		code := e.poll(&e.signer, id, 0).Code
		switch {
		case i < 3 && code != http.StatusNotFound:
			t.Errorf("old result %d still stored (%d)", i, code)
		case i >= 4 && code != http.StatusOK:
			t.Errorf("recent result %d dropped (%d)", i, code)
		}
	}
	if st := decode[hostproto.CallStatus](t, e.poll(&e.signer, slow, 0)); st.State != hostproto.StateRunning {
		t.Fatalf("running call dropped or changed: %+v", st)
	}
	close(release)
	if st := decode[hostproto.CallStatus](t, e.poll(&e.signer, slow, 5)); st.State != hostproto.StateDone {
		t.Fatalf("slow call = %+v", st)
	}
}
