package heartbeat

import (
	"context"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func connect(t *testing.T, every time.Duration, got chan *mcp.ProgressNotificationParams, release chan struct{}) *mcp.ClientSession {
	t.Helper()
	s := mcp.NewServer(&mcp.Implementation{Name: "s", Version: "0"}, nil)
	s.AddReceivingMiddleware(Middleware(every))
	s.AddTool(&mcp.Tool{Name: "wait", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		<-release
		return &mcp.CallToolResult{}, nil
	})
	ct, st := mcp.NewInMemoryTransports()
	if _, err := s.Connect(context.Background(), st, nil); err != nil {
		t.Fatal(err)
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, &mcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, r *mcp.ProgressNotificationClientRequest) { got <- r.Params },
	})
	cs, err := c.Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func TestALongCallReportsProgress(t *testing.T) {
	got, release := make(chan *mcp.ProgressNotificationParams, 1000), make(chan struct{})
	cs := connect(t, 5*time.Millisecond, got, release)
	done := make(chan error, 1)
	go func() {
		p := &mcp.CallToolParams{Name: "wait"}
		p.SetProgressToken("tok")
		_, err := cs.CallTool(context.Background(), p)
		done <- err
	}()
	last := 0.0
	for range 3 {
		select {
		case p := <-got:
			if p.ProgressToken != "tok" || p.Progress <= last || p.Message == "" {
				t.Fatalf("progress %+v after %v", p, last)
			}
			last = p.Progress
		case <-time.After(5 * time.Second):
			t.Fatal("no progress")
		}
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestNoProgressWithoutAToken(t *testing.T) {
	got, release := make(chan *mcp.ProgressNotificationParams, 1000), make(chan struct{})
	cs := connect(t, time.Millisecond, got, release)
	time.AfterFunc(50*time.Millisecond, func() { close(release) })
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "wait"}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("%d progress notifications", len(got))
	}
}
