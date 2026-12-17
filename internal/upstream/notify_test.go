package upstream

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type recWatcher struct {
	mu       sync.Mutex
	upstream []string
	urls     []string
	ch       chan struct{}
}

func newRecWatcher() *recWatcher { return &recWatcher{ch: make(chan struct{}, 16)} }

func (w *recWatcher) UpstreamChanged(sessionID, name string) {
	w.mu.Lock()
	w.upstream = append(w.upstream, sessionID+"/"+name)
	w.mu.Unlock()
	select {
	case w.ch <- struct{}{}:
	default:
	}
}

func (w *recWatcher) UpstreamURLChanged(url string) {
	w.mu.Lock()
	w.urls = append(w.urls, url)
	w.mu.Unlock()
}

func (w *recWatcher) snapshot() ([]string, []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.upstream...), append([]string(nil), w.urls...)
}

func TestCachedToolListChangeNotifies(t *testing.T) {
	srv := bearerServer(t, "good")
	o := &fakeOAuth{}
	o.set("good", "", false)
	cache := &memToolCache{}
	w := newRecWatcher()
	d := Def{Type: "http", URL: srv.URL + "/mcp"}
	newPool := func() *Pool {
		p := newTestPool(t, Options{Transport: srv.Client().Transport, OAuth: o, ToolCache: cache, ToolWatcher: w})
		return p
	}
	if _, err := newPool().Tools(context.Background(), "a1", "up", d); err != nil {
		t.Fatal(err)
	}
	if _, urls := w.snapshot(); len(urls) != 1 || urls[0] != d.URL {
		t.Fatalf("first tool list not reported: %v", urls)
	}
	if _, err := newPool().Tools(context.Background(), "a1", "up", d); err != nil {
		t.Fatal(err)
	}
	if _, urls := w.snapshot(); len(urls) != 1 {
		t.Fatalf("unchanged tool list reported again: %v", urls)
	}
	if err := cache.PutUpstreamTools(d.URL, []byte(`[{"name":"old","inputSchema":{"type":"object"}}]`)); err != nil {
		t.Fatal(err)
	}
	if _, err := newPool().Tools(context.Background(), "a1", "up", d); err != nil {
		t.Fatal(err)
	}
	if _, urls := w.snapshot(); len(urls) != 2 {
		t.Fatalf("changed tool list not reported: %v", urls)
	}
}

func TestUpstreamListChangedIsForwarded(t *testing.T) {
	var calls atomic.Int32
	srv := echoServer(&calls)
	var dials atomic.Int32
	w := newRecWatcher()
	p := newTestPool(t, Options{Dial: fakeDial(srv, &dials), ToolWatcher: w})
	if _, err := p.Tools(context.Background(), "a1", "up", stdioDef()); err != nil {
		t.Fatal(err)
	}
	srv.AddTool(&mcp.Tool{Name: "later", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{}, nil
	})
	select {
	case <-w.ch:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream tools/list_changed not forwarded")
	}
	if ups, _ := w.snapshot(); len(ups) == 0 || ups[0] != "a1/up" {
		t.Fatalf("forwarded for %v", ups)
	}
}
