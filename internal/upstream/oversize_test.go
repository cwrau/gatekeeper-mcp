package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func addBigTool(s *mcp.Server) {
	type in struct {
		Bytes int `json:"bytes"`
	}
	mcp.AddTool(s, &mcp.Tool{Name: "big", Description: "returns a text of the given size"}, func(_ context.Context, _ *mcp.CallToolRequest, a in) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: strings.Repeat("x", a.Bytes)}}}, nil, nil
	})
}

func bigArgs(t *testing.T, n int) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(map[string]int{"bytes": n})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sizeTransports returns one definition per transport kind, each serving the
// echo and big tools.
func sizeTransports(t *testing.T) map[string]Def {
	t.Helper()
	newSrv := func() *mcp.Server {
		var calls atomic.Int32
		s := echoServer(&calls)
		addBigTool(s)
		return s
	}
	serve := func(h http.Handler) string {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		return srv.URL
	}
	return map[string]Def{
		"http":      {Type: "http", URL: serve(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return newSrv() }, nil))},
		"http-json": {Type: "http", URL: serve(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return newSrv() }, &mcp.StreamableHTTPOptions{JSONResponse: true}))},
		"sse":       {Type: "sse", URL: serve(mcp.NewSSEHandler(func(*http.Request) *mcp.Server { return newSrv() }, nil))},
		"stdio":     helperDef("x"),
	}
}

func TestOversizedResultIsTooLargeNotUnavailable(t *testing.T) {
	for name, d := range sizeTransports(t) {
		for _, size := range []int{5 << 20, 17 << 20} {
			t.Run(fmt.Sprintf("%s/%dMiB", name, size>>20), func(t *testing.T) {
				clk := &clock{t: time.Unix(1000, 0)}
				p := newTestPool(t, Options{Now: clk.Now})
				_, err := p.Call(context.Background(), "a1", "up", d, "big", bigArgs(t, size))
				if !errors.Is(err, ErrResultTooLarge) || errors.Is(err, ErrUnavailable) {
					t.Fatalf("err = %v, want ErrResultTooLarge", err)
				}
				if e := p.find("a1", "up"); e == nil || e.fails != 0 || !e.nextTry.IsZero() {
					t.Fatal("an oversized result put the upstream into its reconnect backoff")
				}
				// The clock did not move: a backoff would refuse this call.
				res, err := p.Call(context.Background(), "a1", "up", d, "echo", echoArgs(t, "after"))
				if err != nil || textOf(res) != "echo:after" {
					t.Fatalf("call after the oversized result: %q, %v", textOf(res), err)
				}
			})
		}
	}
}

func TestResultUnderTheCapPassesOnEveryTransport(t *testing.T) {
	for name, d := range sizeTransports(t) {
		t.Run(name, func(t *testing.T) {
			p := newTestPool(t, Options{})
			res, err := p.Call(context.Background(), "a1", "up", d, "big", bigArgs(t, MaxResultBytes-4<<10))
			if err != nil || len(textOf(res)) != MaxResultBytes-4<<10 {
				t.Fatalf("len = %d, err = %v", len(textOf(res)), err)
			}
		})
	}
}

// The SSE transport answers every call on one long-lived stream: the limit is
// per message, not per stream.
func TestTheLimitIsPerMessageNotPerStream(t *testing.T) {
	d := sizeTransports(t)["sse"]
	p := newTestPool(t, Options{})
	for i := range 3 {
		if _, err := p.Call(context.Background(), "a1", "up", d, "big", bigArgs(t, 3<<20)); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
}

func TestLimitReaderCountsEveryLineOfAChunk(t *testing.T) {
	cases := map[string]struct {
		in    string
		whole bool
		over  bool
	}{
		"short lines":            {in: "aaaa\nbbbb\ncccc\n", over: false},
		"long line mid-chunk":    {in: "a\nbbbbbbb\nc\n", over: true},
		"long unterminated tail": {in: "a\nbbbbbbb", over: true},
		"whole body ignores \\n": {in: "aa\nbb\ncc", whole: true, over: true},
		"whole body under limit": {in: "aa\nbb", whole: true, over: false},
		"exactly the limit":      {in: "aaaaa\naaaaa", over: false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			g := &sizeGuard{}
			_, err := io.ReadAll(&limitReader{r: strings.NewReader(c.in), g: g, limit: 5, whole: c.whole})
			if c.over != errors.Is(err, errMessageTooLarge) || c.over != g.tripped.Load() {
				t.Fatalf("err = %v, tripped = %v, want over = %v", err, g.tripped.Load(), c.over)
			}
		})
	}
}

func hugeToolList(n int) *mcp.Server {
	var calls atomic.Int32
	s := echoServer(&calls)
	s.AddTool(&mcp.Tool{Name: "huge", Description: strings.Repeat("x", n), InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{}, nil
	})
	return s
}

func TestOversizedToolListIsTooLargeNotUnavailable(t *testing.T) {
	srv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return hugeToolList(5 << 20) }, nil))
	t.Cleanup(srv.Close)
	clk := &clock{t: time.Unix(1000, 0)}
	p := newTestPool(t, Options{Now: clk.Now})
	d := Def{Type: "http", URL: srv.URL}
	if _, err := p.Tools(context.Background(), "a1", "up", d); !errors.Is(err, ErrResultTooLarge) {
		t.Fatalf("err = %v, want ErrResultTooLarge", err)
	}
	if e := p.find("a1", "up"); e == nil || e.fails != 0 || !e.nextTry.IsZero() {
		t.Fatal("an oversized tool list put the upstream into its reconnect backoff")
	}
	if res, err := p.Call(context.Background(), "a1", "up", d, "echo", echoArgs(t, "after")); err != nil || textOf(res) != "echo:after" {
		t.Fatalf("call after the oversized tool list: %q, %v", textOf(res), err)
	}
}
