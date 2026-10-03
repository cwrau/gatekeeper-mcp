package upstream

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// echoServer builds an MCP server with an "echo" tool (returns its arguments as
// text) and a "bad_schema" tool is intentionally not registered here.
func echoServer(calls *atomic.Int32) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "0"}, nil)
	type in struct {
		Text string `json:"text" jsonschema:"text to echo"`
	}
	mcp.AddTool(s, &mcp.Tool{Name: "echo", Description: "echo text"}, func(ctx context.Context, _ *mcp.CallToolRequest, a in) (*mcp.CallToolResult, any, error) {
		calls.Add(1)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "echo:" + a.Text}}}, nil, nil
	})
	return s
}

// fakeDial returns a Dial seam that serves srv over an in-memory transport,
// counting dials. A nil srv makes every dial fail.
func fakeDial(srv *mcp.Server, dials *atomic.Int32) func(d Def, env []string, dir string) (mcp.Transport, *exec.Cmd, error) {
	return func(d Def, env []string, dir string) (mcp.Transport, *exec.Cmd, error) {
		dials.Add(1)
		if srv == nil {
			return nil, nil, os.ErrNotExist
		}
		ct, st := mcp.NewInMemoryTransports()
		go func() { _, _ = srv.Connect(context.Background(), st, nil) }()
		return ct, nil, nil
	}
}

func stdioDef() Def { return Def{Command: "unused"} }

func echoArgs(t *testing.T, text string) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func textOf(res *mcp.CallToolResult) string {
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			return tc.Text
		}
	}
	return ""
}

// TestHelperStdioServer is not a test: pool tests re-exec the test binary with
// UPSTREAM_HELPER=1 to get a real stdio MCP server process.
func TestHelperStdioServer(t *testing.T) {
	if os.Getenv("UPSTREAM_HELPER") != "1" {
		t.Skip("helper process")
	}
	var calls atomic.Int32
	s := echoServer(&calls)
	type secretIn struct{}
	mcp.AddTool(s, &mcp.Tool{Name: "pid", Description: "pid"}, func(ctx context.Context, _ *mcp.CallToolRequest, _ secretIn) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "env:" + os.Getenv("UPSTREAM_SECRET")}}}, nil, nil
	})
	if err := s.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func helperDef(secret string) Def {
	return Def{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperStdioServer$"},
		Env:     map[string]string{"UPSTREAM_HELPER": "1", "UPSTREAM_SECRET": secret},
	}
}

func containsAny(s, sub string) bool { return strings.Contains(s, sub) }

func processAlive(pid int) bool {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}
