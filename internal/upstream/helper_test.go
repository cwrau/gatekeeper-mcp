package upstream

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
// UPSTREAM_HELPER=1 to get a real stdio MCP server process. Tools: "echo",
// "env" (its environment, one NAME=value per line), "cwd" (its working
// directory) and "spawn" (starts a
// grandchild `sleep 60` and returns its pid). With UPSTREAM_IGNORE_EOF=1 the
// process does not exit when its stdin closes, only a signal stops it.
func TestHelperStdioServer(t *testing.T) {
	if os.Getenv("UPSTREAM_HELPER") != "1" {
		t.Skip("helper process")
	}
	var calls atomic.Int32
	s := echoServer(&calls)
	type none struct{}
	mcp.AddTool(s, &mcp.Tool{Name: "env", Description: "environment"}, func(context.Context, *mcp.CallToolRequest, none) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: strings.Join(os.Environ(), "\n")}}}, nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "cwd", Description: "working directory"}, func(context.Context, *mcp.CallToolRequest, none) (*mcp.CallToolResult, any, error) {
		wd, err := os.Getwd()
		if err != nil {
			return nil, nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: wd}}}, nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "spawn", Description: "start a grandchild"}, func(context.Context, *mcp.CallToolRequest, none) (*mcp.CallToolResult, any, error) {
		c := exec.Command("sleep", "60")
		if err := c.Start(); err != nil {
			return nil, nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: strconv.Itoa(c.Process.Pid)}}}, nil, nil
	})
	addBigTool(s)
	err := s.Run(context.Background(), &mcp.StdioTransport{})
	if os.Getenv("UPSTREAM_IGNORE_EOF") == "1" {
		select {}
	}
	if err != nil {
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

// blockingServer is echoServer plus "block" (returns when its context ends) and
// "hold" (returns when release is closed); each signals its start.
func blockingServer(calls *atomic.Int32, blockStarted, holdStarted chan struct{}, release chan struct{}) *mcp.Server {
	s := echoServer(calls)
	type none struct{}
	mcp.AddTool(s, &mcp.Tool{Name: "block", Description: "block"}, func(ctx context.Context, _ *mcp.CallToolRequest, _ none) (*mcp.CallToolResult, any, error) {
		blockStarted <- struct{}{}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
		return &mcp.CallToolResult{}, nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "hold", Description: "hold"}, func(context.Context, *mcp.CallToolRequest, none) (*mcp.CallToolResult, any, error) {
		holdStarted <- struct{}{}
		<-release
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "held"}}}, nil, nil
	})
	return s
}

// recTransport counts the closes of the connections made from it.
type recTransport struct {
	mcp.Transport
	closes *atomic.Int32
}

type recConn struct {
	mcp.Connection
	closes *atomic.Int32
}

func (c recConn) Close() error { c.closes.Add(1); return c.Connection.Close() }

func (r recTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	c, err := r.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return recConn{c, r.closes}, nil
}

// recordingDial is fakeDial that wraps every transport in a recTransport.
func recordingDial(srv *mcp.Server, dials, closes *atomic.Int32) func(d Def, env []string, dir string) (mcp.Transport, *exec.Cmd, error) {
	inner := fakeDial(srv, dials)
	return func(d Def, env []string, dir string) (mcp.Transport, *exec.Cmd, error) {
		tr, cmd, err := inner(d, env, dir)
		if err != nil {
			return nil, nil, err
		}
		return recTransport{tr, closes}, cmd, nil
	}
}

func containsAny(s, sub string) bool { return strings.Contains(s, sub) }

// processAlive is false for a dead process and for a zombie (an orphaned
// grandchild may stay one when nothing reaps it).
func processAlive(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	// "pid (comm) S ...": the state follows the last closing parenthesis.
	st := string(b)
	return st[strings.LastIndexByte(st, ')')+2] != 'Z'
}

// waitDead polls until pid is gone or the deadline passes.
func waitDead(pid int) bool {
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if !processAlive(pid) {
			return true
		}
	}
	return !processAlive(pid)
}
