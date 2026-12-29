package app

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

func annotatedDial(got *[]string) func(upstream.Def, []string, string) (mcp.Transport, *exec.Cmd, error) {
	return func(d upstream.Def, _ []string, _ string) (mcp.Transport, *exec.Cmd, error) {
		*got = append(*got, d.URL)
		s := mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "0"}, nil)
		h := func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		}
		schema := map[string]any{"type": "object"}
		s.AddTool(&mcp.Tool{Name: "read_it", InputSchema: schema, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, h)
		s.AddTool(&mcp.Tool{Name: "write_it", InputSchema: schema}, h)
		s.AddTool(&mcp.Tool{Name: "never", InputSchema: schema}, h)
		ct, st := mcp.NewInMemoryTransports()
		go func() { _, _ = s.Connect(context.Background(), st, nil) }()
		return ct, nil, nil
	}
}

func TestListingAServerForAoe(t *testing.T) {
	a, _, _, _ := newTamperApp(t)
	var dialed []string
	a.pool = newTestPool(t, a, annotatedDial(&dialed))
	t.Cleanup(a.pool.Close)
	cfg := loadCfg(t, configYAML(privateDir(t))+rule("mcp:docs/never", "deny"))

	got, err := a.listAoETools(context.Background(), cfg, "docs", "http", "http://127.0.0.1:1/mcp")
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(got, func(a, b admin.AoETool) int { return len(a.Name) - len(b.Name) })
	if want := []admin.AoETool{{Name: "read_it", ReadOnly: true}, {Name: "write_it"}}; !slices.Equal(got, want) {
		t.Fatalf("tools %+v", got)
	}
	if len(dialed) != 1 || dialed[0] != "http://127.0.0.1:1/mcp" {
		t.Fatalf("dialed %v", dialed)
	}

	for name, in := range map[string][3]string{
		"stdio":    {"docs", "stdio", ""},
		"no type":  {"docs", "", "http://127.0.0.1:1/mcp"},
		"bad url":  {"docs", "http", "file:///etc/passwd"},
		"bad name": {"a/b", "http", "http://127.0.0.1:1/mcp"},
	} {
		if _, err := a.listAoETools(context.Background(), cfg, in[0], in[1], in[2]); !errors.Is(err, admin.ErrBadServer) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(dialed) != 1 {
		t.Fatalf("dialed %v", dialed)
	}
}

func TestAConfiguredURLIsPinnedToItsNameAndALoginTargetByPlaceholder(t *testing.T) {
	a, _, sess, _ := newTamperApp(t)
	const target = "https://ha.example.com/s3cretpath"
	cfg := &policy.Config{UpstreamURLs: map[string]string{"home-assistant": target}}
	may := mayUse(cfg, a.sessions)
	if !may(target, "home-assistant") || may(target, "other") {
		t.Fatal("the URL is not pinned to its name")
	}
	setUpstreams(t, a, sess.ID, "home-assistant", `{"type":"http","url":"`+upstream.Placeholder("home-assistant")+`"}`)
	got := loginTargets(a.sessions, cfg.UpstreamURLs, target, may)
	if len(got) != 1 || got[0].URL != target || got[0].Name != "home-assistant" {
		t.Fatalf("targets %+v", got)
	}
}

func setUpstreams(t *testing.T, a *app, id, name, def string) {
	t.Helper()
	if err := a.sessions.SetUpstreams(id, map[string]session.StoredUpstream{name: {Definition: []byte(def), Hash: "h"}}); err != nil {
		t.Fatal(err)
	}
}
