package mcpserver

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

func (p *proxyEnv) upstreams() *Upstreams {
	deps := *p.deps
	deps.Policy = func() *policy.Config { return p.cfg }
	return NewUpstreams(&deps, p.store, p.pool)
}

func resultText(res *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

func TestUpstreamsListNamesAndTypes(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	u := p.upstreams()
	got := u.List(p.sessA)
	if len(got) != 1 || got[0].Name != "fake" || got[0].Type != string(upstream.Def{Command: "x"}.Kind()) {
		t.Fatalf("List = %+v", got)
	}
	if other := u.List(p.sessB); len(other) != 0 {
		t.Fatalf("another session sees upstreams: %+v", other)
	}
}

func TestUpstreamsToolsApplyTheLocalListingFilters(t *testing.T) {
	p := setupProxy(t, "version: 2\nrules:\n  - tier: deny\n    match:\n      tools:\n        'mcp:fake/secret_.*': {}\n  - tier: 0\n    match:\n      tools:\n        'mcp:fake/echo': {}\n")
	bad := []string{"a/b", "evil\u200bname", strings.Repeat("a", 129)}
	for _, n := range bad {
		p.srvUp.AddTool(&mcp.Tool{Name: n, InputSchema: objSchema()},
			func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{}, nil
			})
	}
	p.srvUp.AddTool(&mcp.Tool{Name: "flat", InputSchema: map[string]any{"type": "object", "properties": map[string]any{}}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		})
	tools, ok, err := p.upstreams().Tools(context.Background(), p.sessA, "fake")
	if err != nil || !ok {
		t.Fatalf("Tools: ok=%v err=%v", ok, err)
	}
	var names []string
	for _, tl := range tools {
		names = append(names, tl.Name)
	}
	for _, n := range append(bad, "secret_tool") {
		if slices.Contains(names, n) {
			t.Fatalf("%q listed: %v", n, names)
		}
	}
	if !slices.Contains(names, "echo") || !slices.Contains(names, "flat") {
		t.Fatalf("valid tools missing: %v", names)
	}
}

func TestUpstreamsToolsUnknownOrForeignNameIsNotFound(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	u := p.upstreams()
	for _, tc := range []struct {
		sess string
		name string
	}{{"b", "fake"}, {"a", "nope"}, {"a", "../x"}, {"a", ""}} {
		sess := p.sessA
		if tc.sess == "b" {
			sess = p.sessB
		}
		if _, ok, err := u.Tools(context.Background(), sess, tc.name); ok || err != nil {
			t.Fatalf("%+v: ok=%v err=%v", tc, ok, err)
		}
	}
}

func TestUpstreamsToolsUpstreamDownIsAnError(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	p.failDial.Store(true)
	if _, ok, err := p.upstreams().Tools(context.Background(), p.sessA, "fake"); !ok || err == nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
}

func TestUpstreamsCallRunsThroughTheGate(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	res, err := p.upstreams().Call(context.Background(), p.sessA, "fake", "echo", json.RawMessage(`{"text":"hi"}`))
	if err != nil || res.IsError || resultText(res) != "echo:hi" {
		t.Fatalf("result = %+v %q %v", res, resultText(res), err)
	}
	if p.log.count() != 1 {
		t.Fatalf("upstream calls = %d", p.log.count())
	}
}

func TestUpstreamsCallRefusesWhatTheLocalPathRefuses(t *testing.T) {
	cases := map[string]string{
		"duplicate key":      `{"text":"a","text":"b"}`,
		"case-variant":       `{"text":"a","TEXT":"b"}`,
		"null":               `null`,
		"trailing data":      `{"text":"a"} {"text":"b"}`,
		"invalid UTF-8":      "{\"text\":\"\xff\"}",
		"control character":  "{\"text\":\"a\\u0000b\"}",
		"not json":           `{`,
		"larger than 16 KiB": `{"text":"` + strings.Repeat("x", 17<<10) + `"}`,
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			p := setupProxy(t, tier0Echo)
			res, err := p.upstreams().Call(context.Background(), p.sessA, "fake", "echo", json.RawMessage(args))
			if err == nil {
				t.Fatalf("accepted: %+v", res)
			}
			if p.log.count() != 0 {
				t.Fatal("refused arguments reached the upstream")
			}
		})
	}
}

func TestUpstreamsCallOversizedResultIsAnError(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	_, err := p.upstreams().Call(context.Background(), p.sessA, "fake", "big", json.RawMessage(`{}`))
	if err == nil || !strings.Contains(err.Error(), "4 MiB") {
		t.Fatalf("err = %v", err)
	}
}

func TestUpstreamsCallDeniedByPolicyIsAnError(t *testing.T) {
	p := setupProxy(t, "version: 2\nrules:\n  - tier: deny\n    match:\n      tools:\n        'mcp:fake/echo': {}\n")
	if _, err := p.upstreams().Call(context.Background(), p.sessA, "fake", "echo", json.RawMessage(`{}`)); err == nil {
		t.Fatal("denied call succeeded")
	}
	if p.log.count() != 0 {
		t.Fatal("a denied call reached the upstream")
	}
}

func TestUpstreamsCallOfAnotherSessionsUpstreamNeverReachesIt(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	if _, err := p.upstreams().Call(context.Background(), p.sessB, "fake", "echo", json.RawMessage(`{"text":"hi"}`)); err == nil {
		t.Fatal("foreign upstream was callable")
	}
	if p.log.count() != 0 {
		t.Fatal("the call reached the upstream")
	}
}

func TestUpstreamsCallInvalidToolNameIsRefused(t *testing.T) {
	p := setupProxy(t, "version: 2\nrules:\n  - tier: 0\n    match:\n      tools:\n        'mcp:fake/.*': {}\n")
	for _, n := range []string{"a/b", "", "evil\u200bname", strings.Repeat("a", 129)} {
		if _, err := p.upstreams().Call(context.Background(), p.sessA, "fake", n, json.RawMessage(`{}`)); err == nil {
			t.Fatalf("tool %q accepted", n)
		}
	}
	if p.log.count() != 0 {
		t.Fatal("an invalid tool name reached the upstream")
	}
}

func TestValidToolNameMatchesTheListingRule(t *testing.T) {
	if !ValidToolName("a.b-c_1") || ValidToolName("a/b") || ValidToolName("") || ValidToolName(strings.Repeat("a", 129)) {
		t.Fatal("ValidToolName disagrees with the listing rule")
	}
}

func TestUpstreamsCallCarriesTheSessionHostIntoThePolicy(t *testing.T) {
	p := setupProxy(t, "version: 2\nmcp_default: deny\nrules:\n  - tier: 0\n    match:\n      tools:\n        'mcp:fake/echo':\n          facts:\n            session_host: example-host\n")
	u := p.upstreams()
	hostSess := p.sessA
	hostSess.Host = "example-host"
	if res, err := u.Call(context.Background(), hostSess, "fake", "echo", json.RawMessage(`{"text":"hi"}`)); err != nil || res.IsError {
		t.Fatalf("the host's session was refused: %v %+v", err, res)
	}
	other := p.sessA
	other.Host = "another"
	if _, err := u.Call(context.Background(), other, "fake", "echo", json.RawMessage(`{"text":"hi"}`)); err == nil {
		t.Fatal("another host's session matched the rule")
	}
	if _, err := u.Call(context.Background(), p.sessA, "fake", "echo", json.RawMessage(`{"text":"hi"}`)); err == nil {
		t.Fatal("a local session matched a host rule")
	}
}

func TestUpstreamsCallCarriesSandboxedIntoThePolicy(t *testing.T) {
	p := setupProxy(t, "version: 2\nmcp_default: deny\nrules:\n  - tier: 0\n    match:\n      tools:\n        'mcp:fake/echo':\n          facts:\n            sandboxed: false\n            session_host: '()'\n")
	u := p.upstreams()
	unsandboxed := p.sessA
	unsandboxed.Unsandboxed = true
	if res, err := u.Call(context.Background(), unsandboxed, "fake", "echo", json.RawMessage(`{"text":"hi"}`)); err != nil || res.IsError {
		t.Fatalf("the unsandboxed session was refused: %v %+v", err, res)
	}
	if _, err := u.Call(context.Background(), p.sessA, "fake", "echo", json.RawMessage(`{"text":"hi"}`)); err == nil {
		t.Fatal("a sandboxed session matched the sandboxed: false rule")
	}
}

func TestUpstreamsCallRefusesToolsTheLocalHandlerDoesNotKnow(t *testing.T) {
	p := setupProxy(t, "version: 2\nrules:\n  - tier: 0\n    match:\n      tools:\n        'mcp:fake/.*': {}\n")
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	for _, tool := range []string{"nonexistent", "other_tool"} {
		_, localErr := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: map[string]any{}})
		if localErr == nil {
			t.Fatalf("local %s: no error", tool)
		}
		_, err := p.upstreams().Call(context.Background(), p.sessA, "fake", tool, json.RawMessage(`{}`))
		if err == nil {
			t.Fatalf("remote %s was callable", tool)
		}
		if !strings.Contains(localErr.Error(), err.Error()) {
			t.Fatalf("remote refusal %q differs from the local %q", err, localErr)
		}
	}
	if p.log.count() != 0 {
		t.Fatal("an unknown tool reached the upstream")
	}
	if res, err := p.upstreams().Call(context.Background(), p.sessA, "fake", "echo", json.RawMessage(`{"text":"hi"}`)); err != nil || res.IsError {
		t.Fatalf("a listed tool broke: %v", err)
	}
}

func TestUpstreamsCallKeepsHiddenToolsCallable(t *testing.T) {
	p := setupProxy(t, "version: 2\nmcp_default: deny\nrules:\n  - tier: 0\n    match:\n      tools:\n        'mcp:fake/secret_tool':\n          args: {x: y}\n")
	res, err := p.upstreams().Call(context.Background(), p.sessA, "fake", "secret_tool", json.RawMessage(`{"x":"y"}`))
	if err != nil || res.IsError || resultText(res) != "secret" {
		t.Fatalf("hidden tool not callable: %v %+v", err, res)
	}
}

func TestUpstreamsCallToAnUnreachableUpstreamIsAnUnknownTool(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	p.failDial.Store(true)
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	_, localErr := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "x"}})
	_, err := p.upstreams().Call(context.Background(), p.sessA, "fake", "echo", json.RawMessage(`{"text":"x"}`))
	if localErr == nil || err == nil || !strings.Contains(localErr.Error(), err.Error()) {
		t.Fatalf("local %v, remote %v", localErr, err)
	}
}
