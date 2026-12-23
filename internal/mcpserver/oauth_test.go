package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

type loginOAuth struct{}

func (loginOAuth) Token(context.Context, upstream.OAuthTarget) (string, error) { return "", nil }

func (loginOAuth) Unauthorized(_ context.Context, t upstream.OAuthTarget, _, _ string) (string, error) {
	return "", &actions.NeededError{Kind: actions.OAuthLogin, Summary: "upstream " + t.Name + " needs a login"}
}

func (loginOAuth) InsufficientScope(_ context.Context, t upstream.OAuthTarget, _, _ string) error {
	return &actions.NeededError{Kind: actions.OAuthScope, Summary: "upstream " + t.Name + " needs a login"}
}

func (loginOAuth) Rejected(_ context.Context, t upstream.OAuthTarget, _ string) error {
	return &actions.NeededError{Kind: actions.OAuthLogin, Summary: "upstream " + t.Name + " needs a login"}
}

func TestUpstreamCallReportsPendingLogin(t *testing.T) {
	p := setupProxy(t, tier0Echo)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer scope="read"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	pool := upstream.NewPool(upstream.Options{Transport: srv.Client().Transport, OAuth: loginOAuth{}})
	t.Cleanup(pool.Close)
	def := upstream.Def{Type: "http", URL: srv.URL + "/mcp"}
	if err := p.store.SetUpstreams(p.sessA.ID, map[string]session.StoredUpstream{
		"fake": {Name: "fake", Definition: def.Canonical(), Hash: def.Hash()},
	}); err != nil {
		t.Fatal(err)
	}
	p.pool = pool
	_, err := p.upstreams().Call(context.Background(), p.sessA, "fake", "echo", []byte(`{"text":"x"}`))
	if err == nil || err.Error() != "upstream fake needs a login; the user was notified" {
		t.Fatalf("err %v", err)
	}
}

func TestUpstreamReadOnlyHintIsNotAPolicyFact(t *testing.T) {
	p := setupProxy(t, "version: 2\nmcp_default: deny\nrules: []\n")
	p.srvUp.AddTool(&mcp.Tool{Name: "lookup", InputSchema: objSchema(), Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ran"}}}, nil
		})
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "lookup", Arguments: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(textOf(res), "mcp_default") {
		t.Fatalf("a tool the upstream labels read-only ran past mcp_default deny: %q", textOf(res))
	}
}
