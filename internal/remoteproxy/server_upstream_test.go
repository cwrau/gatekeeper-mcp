package remoteproxy

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/tools"
)

const unreachableText = "main gatekeeper unreachable, retry later"

func (s *serverRig) connectTo(t *testing.T, path string) *mcp.ClientSession {
	t.Helper()
	tr := &mcp.StreamableClientTransport{Endpoint: s.srv.URL + path, HTTPClient: &http.Client{Transport: bearer{s.token}}}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(context.Background(), tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func echoTool() hostproto.ToolInfo {
	return hostproto.ToolInfo{
		Name: "echo", Title: "Echo", Description: "echo back",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"text":{"type":"string"}}}`),
		Annotations: json.RawMessage(`{"readOnlyHint":true}`),
	}
}

func resultJSON(t *testing.T, res *mcp.CallToolResult) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func textResult(t *testing.T, text string, isErr bool) hostproto.CallStatus {
	t.Helper()
	return hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{
		Result: resultJSON(t, &mcp.CallToolResult{IsError: isErr, Content: []mcp.Content{&mcp.TextContent{Text: text}}}),
	}}
}

func (s *serverRig) withEcho(t *testing.T) {
	t.Helper()
	s.host.upstreamTools["alpha"] = []hostproto.ToolInfo{echoTool()}
	s.host.handle = func(cr hostproto.CallRequest) hostproto.CallStatus { return textResult(t, "hi", false) }
}

func rawPost(t *testing.T, s *serverRig, method, path string, hdr map[string]string, body string) int {
	t.Helper()
	req, _ := http.NewRequest(method, s.srv.URL+path, strings.NewReader(body))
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
	return resp.StatusCode
}

func TestUpstreamEndpointRoutingAndAuth(t *testing.T) {
	s := newServerRig(t)
	s.withEcho(t)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	auth := map[string]string{"Authorization": "Bearer " + s.token}
	for _, name := range []string{"gamma", "ALPHA", "..", "a%2Fb", "alpha/x", ""} {
		if got := rawPost(t, s, http.MethodPost, "/mcp/"+name, auth, body); got != http.StatusNotFound {
			t.Errorf("%q: status %d", name, got)
		}
	}
	if got := rawPost(t, s, http.MethodPost, "/mcp/alpha", nil, body); got != http.StatusUnauthorized {
		t.Errorf("no token: %d", got)
	}
	if got := rawPost(t, s, http.MethodPost, "/mcp/gamma", nil, body); got != http.StatusUnauthorized {
		t.Errorf("no token, unknown name: %d", got)
	}
	if got := rawPost(t, s, http.MethodPost, "/mcp/alpha", map[string]string{"Authorization": "Bearer " + s.token, "Origin": "https://evil.example"}, body); got != http.StatusForbidden {
		t.Errorf("origin: %d", got)
	}
	if got := rawPost(t, s, http.MethodGet, "/mcp/alpha", auth, ""); got != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", got)
	}
	if got := rawPost(t, s, http.MethodDelete, "/mcp/alpha", auth, ""); got != http.StatusMethodNotAllowed {
		t.Errorf("DELETE: %d", got)
	}
	if got := rawPost(t, s, http.MethodPost, "/mcp/alpha", auth, strings.Repeat("x", maxBodyBytes+1)); got != http.StatusRequestEntityTooLarge {
		t.Errorf("big body: %d", got)
	}
	if got := rawPost(t, s, http.MethodPost, "/mcp/alpha", auth, body); got != http.StatusOK {
		t.Errorf("valid: %d", got)
	}
}

func TestUpstreamEndpointIsNotServedToAnotherSession(t *testing.T) {
	s := newServerRig(t)
	other := s.sess
	other.ID, other.Upstreams = "local-2", []string{"beta"}
	tok, _ := NewToken()
	other.TokenHash = HashToken(tok)
	if err := s.store.Add(other); err != nil {
		t.Fatal(err)
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	if got := rawPost(t, s, http.MethodPost, "/mcp/alpha", map[string]string{"Authorization": "Bearer " + tok}, body); got != http.StatusNotFound {
		t.Fatalf("status %d", got)
	}
	if got := rawPost(t, s, http.MethodPost, "/mcp/beta", map[string]string{"Authorization": "Bearer " + tok}, body); got != http.StatusOK {
		t.Fatalf("status %d", got)
	}
}

func TestUpstreamToolListComesFromMainWithLocalSanity(t *testing.T) {
	s := newServerRig(t)
	s.host.upstreamTools["alpha"] = []hostproto.ToolInfo{
		echoTool(),
		{Name: "bad/name", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: "bad name", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: strings.Repeat("a", 129), InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: "array_schema", InputSchema: json.RawMessage(`{"type":"array"}`)},
		{Name: "string_schema", InputSchema: json.RawMessage(`"object"`)},
		{Name: "no_schema"},
		{Name: "null_schema", InputSchema: json.RawMessage(`null`)},
		{Name: "bad_output", InputSchema: json.RawMessage(`{"type":"object"}`), OutputSchema: json.RawMessage(`[1]`)},
		{Name: "bad_annotations", InputSchema: json.RawMessage(`{"type":"object"}`), Annotations: json.RawMessage(`"x"`)},
		{Name: "second", Description: "d", InputSchema: json.RawMessage(`{"type":"object"}`), OutputSchema: json.RawMessage(`{"type":"object"}`)},
	}
	cs := s.connectTo(t, "/mcp/alpha")
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"echo", "second"}) {
		t.Fatalf("tools = %v", names)
	}
	for _, tool := range res.Tools {
		if tool.Name == "echo" && (tool.Title != "Echo" || tool.Description != "echo back" || tool.Annotations == nil || !tool.Annotations.ReadOnlyHint) {
			t.Fatalf("echo = %+v", tool)
		}
	}
}

func TestUpstreamToolListIsCachedPerSessionAndNameForAMinute(t *testing.T) {
	s := newServerRig(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.server.Now = func() time.Time { return now }
	s.host.upstreamTools["alpha"] = []hostproto.ToolInfo{echoTool()}
	s.host.upstreamTools["beta"] = []hostproto.ToolInfo{echoTool()}
	list := func(path string) {
		t.Helper()
		if _, err := s.connectTo(t, path).ListTools(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
	}
	list("/mcp/alpha")
	list("/mcp/alpha")
	if n := s.host.toolsGets; n != 1 {
		t.Fatalf("fetches = %d, want 1", n)
	}
	list("/mcp/beta")
	if n := s.host.toolsGets; n != 2 {
		t.Fatalf("fetches = %d, want 2 (per name)", n)
	}
	now = now.Add(59 * time.Second)
	list("/mcp/alpha")
	if n := s.host.toolsGets; n != 2 {
		t.Fatalf("fetches = %d, want 2 inside the minute", n)
	}
	now = now.Add(2 * time.Second)
	list("/mcp/alpha")
	if n := s.host.toolsGets; n != 3 {
		t.Fatalf("fetches = %d, want 3 after expiry", n)
	}
}

func TestUpstreamUnreachableListsNothingAndDoesNotCacheTheFailure(t *testing.T) {
	s := newServerRig(t)
	s.host.upstreamTools["alpha"] = []hostproto.ToolInfo{echoTool()}
	s.host.toolsDown.Store(true)
	cs := s.connectTo(t, "/mcp/alpha")
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil || len(res.Tools) != 0 {
		t.Fatalf("res=%v err=%v", res, err)
	}
	s.host.toolsDown.Store(false)
	res, err = cs.ListTools(context.Background(), nil)
	if err != nil || len(res.Tools) != 1 {
		t.Fatalf("after recovery: res=%v err=%v", res, err)
	}
}

func TestUpstreamCallIsRelayedAsAnMCPCall(t *testing.T) {
	s := newServerRig(t)
	s.withEcho(t)
	cs := s.connectTo(t, "/mcp/alpha")
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "yo", "n": 3}})
	if err != nil || res.IsError || textOf(res) != "hi" {
		t.Fatalf("res=%v err=%v", res, err)
	}
	call := s.lastCall()
	if call.Tool != "mcp:alpha/echo" || call.Session != "rs-1" {
		t.Fatalf("call = %+v", call)
	}
	var got map[string]any
	if json.Unmarshal(call.Args, &got) != nil || got["text"] != "yo" || got["n"] != float64(3) || len(got) != 2 {
		t.Fatalf("args = %s", call.Args)
	}
}

func TestUpstreamCallWithoutArgumentsSendsAnEmptyObject(t *testing.T) {
	s := newServerRig(t)
	s.withEcho(t)
	cs := s.connectTo(t, "/mcp/alpha")
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(s.lastCall().Args)); got != "{}" {
		t.Fatalf("args = %q", got)
	}
}

func TestUpstreamResultIsConvertedWithStructuredContentAndErrorFlag(t *testing.T) {
	s := newServerRig(t)
	s.withEcho(t)
	s.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{
			Result: json.RawMessage(`{"content":[{"type":"text","text":"boom"}],"isError":true,"structuredContent":{"k":1}}`),
		}}
	}
	cs := s.connectTo(t, "/mcp/alpha")
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"})
	if err != nil || !res.IsError || textOf(res) != "boom" {
		t.Fatalf("res=%v err=%v", res, err)
	}
	sc, _ := res.StructuredContent.(map[string]any)
	if sc["k"] != json.Number("1") {
		t.Fatalf("structured = %v", res.StructuredContent)
	}
}

func TestUpstreamFailureIsScrubbed(t *testing.T) {
	s := newServerRig(t)
	s.withEcho(t)
	s.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateFailed, Error: "denied by policy at " + s.repo + "/x and /root/.ssh/id\x07"}
	}
	cs := s.connectTo(t, "/mcp/alpha")
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"})
	if err != nil || !res.IsError {
		t.Fatalf("res=%v err=%v", res, err)
	}
	text := textOf(res)
	if strings.Contains(text, s.repo) || strings.Contains(text, "/root") || strings.Contains(text, "\x07") || !strings.Contains(text, "denied by policy") {
		t.Fatalf("text = %q", text)
	}
}

func TestUpstreamFailureWithoutTextIsGeneric(t *testing.T) {
	s := newServerRig(t)
	s.withEcho(t)
	s.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateFailed}
	}
	cs := s.connectTo(t, "/mcp/alpha")
	res, _ := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"})
	if res == nil || !res.IsError || strings.Contains(textOf(res), "commit") || textOf(res) == "" {
		t.Fatalf("res=%v", res)
	}
}

func TestUpstreamMainUnreachableOnCallIsTheFixedText(t *testing.T) {
	s := newServerRig(t)
	s.withEcho(t)
	cs := s.connectTo(t, "/mcp/alpha")
	s.host.statusFor["call"] = []int{530}
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"})
	if err != nil || !res.IsError || textOf(res) != unreachableText {
		t.Fatalf("res=%v err=%v", res, err)
	}
	if n := s.host.count("call"); n != 1 {
		t.Fatalf("POST /calls sent %d times", n)
	}
	s.host.srv.Close()
	res, err = cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"})
	if err != nil || !res.IsError || textOf(res) != unreachableText {
		t.Fatalf("closed: res=%v err=%v", res, err)
	}
}

func TestUpstreamUnknownSessionAtMainIsReported(t *testing.T) {
	s := newServerRig(t)
	s.withEcho(t)
	cs := s.connectTo(t, "/mcp/alpha")
	s.host.statusFor["call"] = []int{404}
	res, _ := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"})
	if res == nil || !res.IsError || !strings.Contains(textOf(res), "register it again") {
		t.Fatalf("res=%v", res)
	}
}

func TestUpstreamArgumentsAreCappedOnTheProxy(t *testing.T) {
	s := newServerRig(t)
	s.withEcho(t)
	cs := s.connectTo(t, "/mcp/alpha")
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": strings.Repeat("x", 16<<10)}})
	if err != nil || !res.IsError || !strings.Contains(textOf(res), "16 KiB") {
		t.Fatalf("res=%v err=%v", res, err)
	}
	if n := s.host.count("call"); n != 0 {
		t.Fatalf("%d calls reached main", n)
	}
	res, err = cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": strings.Repeat("x", 15<<10)}})
	if err != nil || res.IsError {
		t.Fatalf("below the cap: res=%v err=%v", res, err)
	}
}

func TestUpstreamResultIsCappedOnTheProxy(t *testing.T) {
	s := newServerRig(t)
	s.withEcho(t)
	big := `{"content":[{"type":"text","text":"` + strings.Repeat("x", 4<<20) + `"}]}`
	cases := map[string]json.RawMessage{
		"over the cap":  json.RawMessage(big),
		"not json":      json.RawMessage(`"x"`),
		"not an object": json.RawMessage(`[1]`),
	}
	cs := s.connectTo(t, "/mcp/alpha")
	for name, raw := range cases {
		s.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
			return hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{Result: raw}}
		}
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"})
		if err != nil || res == nil || !res.IsError {
			t.Errorf("%s: res=%v err=%v", name, res, err)
			continue
		}
		if len(textOf(res)) > 600 {
			t.Errorf("%s: error text of %d bytes", name, len(textOf(res)))
		}
		if name == "over the cap" && textOf(res) != "result of alpha/echo is larger than 4 MiB" {
			t.Errorf("%s: error text %q", name, textOf(res))
		}
	}
	s.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{}}
	}
	res, _ := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"})
	if res == nil || !res.IsError {
		t.Fatalf("missing result accepted: %v", res)
	}
}

func TestUpstreamOnlyToolsAreForwarded(t *testing.T) {
	s := newServerRig(t)
	s.withEcho(t)
	cs := s.connectTo(t, "/mcp/alpha")
	if res, err := cs.ListResources(context.Background(), nil); err == nil && len(res.Resources) != 0 {
		t.Fatal("resources listed")
	}
	if res, err := cs.ListPrompts(context.Background(), nil); err == nil && len(res.Prompts) != 0 {
		t.Fatal("prompts listed")
	}
	if n := s.host.count("call") + s.host.count("upstreams"); n != 0 {
		t.Fatalf("%d unexpected requests", n)
	}
}

func TestUpstreamAllowsFourConcurrentCallsPerSessionAndRefusesTheFifth(t *testing.T) {
	s := newServerRig(t)
	s.withEcho(t)
	release := make(chan struct{})
	var mu sync.Mutex
	started := 0
	startedc := make(chan struct{}, 8)
	s.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		mu.Lock()
		started++
		mu.Unlock()
		startedc <- struct{}{}
		<-release
		return textResult(t, "hi", false)
	}
	var wg sync.WaitGroup
	results := make(chan *mcp.CallToolResult, 4)
	for range 4 {
		cs := s.connectTo(t, "/mcp/alpha")
		wg.Go(func() {
			res, _ := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"})
			results <- res
		})
	}
	for range 4 {
		select {
		case <-startedc:
		case <-time.After(10 * time.Second):
			t.Fatal("calls never reached the host")
		}
	}
	res, err := s.connectTo(t, "/mcp/alpha").CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"})
	if err != nil || !res.IsError || !strings.Contains(textOf(res), "too many") {
		t.Fatalf("fifth: res=%v err=%v", res, err)
	}
	if n := s.host.count("call"); n != 4 {
		t.Fatalf("calls = %d", n)
	}
	close(release)
	wg.Wait()
	close(results)
	for res := range results {
		if res == nil || res.IsError {
			t.Fatalf("call failed: %v", res)
		}
	}
	res, err = s.connectTo(t, "/mcp/alpha").CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"})
	if err != nil || res.IsError {
		t.Fatalf("slot not released: res=%v err=%v", res, err)
	}
}

func TestServerPRToolsHaveTheLocalSchemasAndDescriptions(t *testing.T) {
	s := newServerRig(t)
	cs := s.connect(t)
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	remote := map[string]*mcp.Tool{}
	for _, tool := range res.Tools {
		remote[tool.Name] = tool
	}
	local := localSchemas(t)
	for name, want := range local {
		got := remote[name]
		if got == nil {
			t.Fatalf("%s missing", name)
		}
		a, _ := json.Marshal(got.InputSchema)
		b, _ := json.Marshal(want.InputSchema)
		if string(a) != string(b) {
			t.Errorf("%s schema\nremote %s\nlocal  %s", name, a, b)
		}
		a, _ = json.Marshal(got.OutputSchema)
		b, _ = json.Marshal(want.OutputSchema)
		if string(a) != string(b) {
			t.Errorf("%s output schema\nremote %s\nlocal  %s", name, a, b)
		}
		if got.Description != want.Description {
			t.Errorf("%s description\nremote %q\nlocal  %q", name, got.Description, want.Description)
		}
	}
}

func localSchemas(t *testing.T) map[string]*mcp.Tool {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "local", Version: "0"}, nil)
	const note = " Depending on the host's policy this runs immediately, runs and notifies the user, or waits for out-of-band user approval (the call may take minutes). The sandbox never holds credentials."
	mcp.AddTool(srv, &mcp.Tool{Name: "pr_create", Description: "Open a GitHub pull request or GitLab merge request against a configured remote's repository." + note},
		func(context.Context, *mcp.CallToolRequest, tools.PRCreateInput) (*mcp.CallToolResult, gate.Output, error) {
			return nil, gate.Output{}, nil
		})
	mcp.AddTool(srv, &mcp.Tool{Name: "git_push", Description: "Push a local branch to the same-named branch of a configured remote." + note},
		func(context.Context, *mcp.CallToolRequest, tools.PushInput) (*mcp.CallToolResult, gate.Output, error) {
			return nil, gate.Output{}, nil
		})
	mcp.AddTool(srv, &mcp.Tool{Name: "git_fetch", Description: "Fetch all branches of a configured remote into refs/remotes/<remote>/." + note},
		func(context.Context, *mcp.CallToolRequest, tools.FetchInput) (*mcp.CallToolResult, gate.Output, error) {
			return nil, gate.Output{}, nil
		})
	mcp.AddTool(srv, &mcp.Tool{Name: "pr_comment", Description: "Comment on a pull request or merge request." + note},
		func(context.Context, *mcp.CallToolRequest, tools.PRCommentInput) (*mcp.CallToolResult, gate.Output, error) {
			return nil, gate.Output{}, nil
		})
	mcp.AddTool(srv, &mcp.Tool{Name: "pr_merge", Description: "Merge a pull request or merge request. Requires an approving review from someone other than the author and the host user on the current head commit." + note},
		func(context.Context, *mcp.CallToolRequest, tools.PRMergeInput) (*mcp.CallToolResult, gate.Output, error) {
			return nil, gate.Output{}, nil
		})
	ct, st := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(context.Background(), st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "0"}, nil).Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*mcp.Tool{}
	for _, tool := range res.Tools {
		out[tool.Name] = tool
	}
	return out
}

func TestServerPRToolsRelayThroughTheMainGatekeeper(t *testing.T) {
	s := newServerRig(t)
	s.prRepo()
	s.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{Stdout: prURL}}
	}
	cs := s.connect(t)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "pr_create", Arguments: map[string]any{
		"repo_path": "/workspace", "remote": "origin", "title": "feat: x", "body": "b", "base": "main", "head": "feat/x",
	}})
	if err != nil || res.IsError {
		t.Fatalf("res=%v err=%v", res, err)
	}
	sc, _ := res.StructuredContent.(map[string]any)
	if sc["stdout"] != prURL {
		t.Fatalf("structured = %v", res.StructuredContent)
	}
	if s.lastCall().Tool != "pr_create" {
		t.Fatalf("call = %+v", s.lastCall())
	}
}

func TestServerPRToolErrorsAreScrubbedAndUnreachableIsFixed(t *testing.T) {
	s := newServerRig(t)
	s.prRepo()
	cs := s.connect(t)
	args := map[string]any{"repo_path": "/workspace", "remote": "nope", "number": 1, "body": "x"}
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "pr_comment", Arguments: args})
	if err != nil || !res.IsError || strings.Contains(textOf(res), s.repo) {
		t.Fatalf("res=%v err=%v", res, err)
	}
	args["remote"] = "origin"
	s.host.statusFor["call"] = []int{530}
	res, err = cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "pr_comment", Arguments: args})
	if err != nil || !res.IsError || textOf(res) != unreachableText {
		t.Fatalf("res=%v err=%v", res, err)
	}
}

func TestServerPRCallsShareTheSessionConcurrencyCap(t *testing.T) {
	s := newServerRig(t)
	s.prRepo()
	s.withEcho(t)
	release := make(chan struct{})
	startedc := make(chan struct{}, 8)
	s.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		startedc <- struct{}{}
		<-release
		return hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{}}
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if _, err := s.connectTo(t, "/mcp/alpha").CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"}); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			if _, err := s.connect(t).CallTool(context.Background(), &mcp.CallToolParams{Name: "pr_comment", Arguments: map[string]any{"repo_path": "/workspace", "remote": "origin", "number": 1, "body": "x"}}); err != nil {
				t.Error(err)
			}
		})
	}
	for range 4 {
		select {
		case <-startedc:
		case <-time.After(10 * time.Second):
			t.Fatal("calls never reached the host")
		}
	}
	res, err := s.connect(t).CallTool(context.Background(), &mcp.CallToolParams{Name: "pr_comment", Arguments: map[string]any{"repo_path": "/workspace", "remote": "origin", "number": 1, "body": "x"}})
	if err != nil || !res.IsError || !strings.Contains(textOf(res), "too many") {
		t.Fatalf("res=%v err=%v", res, err)
	}
	close(release)
	wg.Wait()
}

func TestCallLimiter(t *testing.T) {
	l := newCallLimiter(2)
	a, ok := l.acquire("s1")
	if !ok {
		t.Fatal("first refused")
	}
	b, ok := l.acquire("s1")
	if !ok {
		t.Fatal("second refused")
	}
	if _, ok := l.acquire("s1"); ok {
		t.Fatal("third accepted")
	}
	if c, ok := l.acquire("s2"); !ok {
		t.Fatal("other session refused")
	} else {
		c()
	}
	a()
	a()
	if _, ok := l.acquire("s1"); !ok {
		t.Fatal("slot not freed")
	}
	b()
	if n := l.size(); n != 1 {
		t.Fatalf("tracked sessions = %d", n)
	}
}

func TestUpstreamResultOfExactlyTheMainCapPasses(t *testing.T) {
	s := newServerRig(t)
	s.withEcho(t)
	prefix, suffix := `{"content":[{"type":"text","text":"`, `"}]}`
	pad := maxUpstreamResultBytes - len(prefix) - len(suffix)
	raw := prefix + strings.Repeat("x", pad) + suffix
	if len(raw) != maxUpstreamResultBytes {
		t.Fatalf("test result is %d bytes", len(raw))
	}
	s.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{Result: json.RawMessage(raw)}}
	}
	cs := s.connectTo(t, "/mcp/alpha")
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"})
	if err != nil || res.IsError || len(textOf(res)) != pad {
		t.Fatalf("res error=%v err=%v text=%d bytes", res != nil && res.IsError, err, len(textOf(res)))
	}
}

func TestUpstreamRemovedAtMainIsReportedAsNoLongerAvailable(t *testing.T) {
	s := newServerRig(t)
	s.withEcho(t)
	cs := s.connectTo(t, "/mcp/alpha")
	s.host.statusFor["call"] = []int{404}
	s.host.errorBody = "unknown upstream"
	res, _ := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"})
	if res == nil || !res.IsError || textOf(res) != "upstream no longer available" {
		t.Fatalf("res=%v", res)
	}
}
