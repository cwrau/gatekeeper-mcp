package mcpserver

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (p *proxyEnv) listenPath(t *testing.T, path, token string) (*mcp.ClientSession, <-chan struct{}) {
	t.Helper()
	changed := make(chan struct{}, 16)
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {
			select {
			case changed <- struct{}{}:
			default:
			}
		},
	})
	tr := &mcp.StreamableClientTransport{Endpoint: p.srv.URL + path, HTTPClient: &http.Client{Transport: bearer{token}}}
	cs, err := client.Connect(context.Background(), tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs, changed
}

func waitChanged(t *testing.T, changed <-chan struct{}, notify func()) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		notify()
		select {
		case <-changed:
			return
		case <-deadline:
			t.Fatal("no notifications/tools/list_changed reached the client")
		case <-tick.C:
		}
	}
}

func TestUpstreamToolsAdvertiseListChangedWithoutTools(t *testing.T) {
	p := setupProxy(t, "version: 2\n")
	p.failDial.Store(true)
	cs := p.connectPath(t, "/mcp/fake", p.tokA)
	caps := cs.InitializeResult().Capabilities
	if caps == nil || caps.Tools == nil || !caps.Tools.ListChanged {
		t.Fatalf("capabilities %+v", caps)
	}
}

func TestUpstreamChangeNotifiesListeningClient(t *testing.T) {
	p := setupProxy(t, "version: 2\n")
	_, changed := p.listenPath(t, "/mcp/fake", p.tokA)
	waitChanged(t, changed, func() { p.notify.UpstreamChanged(p.sessA.ID, "fake") })
}

func TestUpstreamURLChangeNotifiesListeningClient(t *testing.T) {
	p := setupProxyWith(t, "version: 2\n", true)
	_, changed := p.listenPath(t, "/mcp/fake", p.tokA)
	def, ok := p.upstreams().lookup(p.sessA.ID, "fake")
	if !ok {
		t.Fatal("no upstream")
	}
	waitChanged(t, changed, func() { p.notify.UpstreamURLChanged(def.URL) })
}

func TestUpstreamChangeOfAnotherUpstreamIsNotSent(t *testing.T) {
	p := setupProxy(t, "version: 2\n")
	_, changed := p.listenPath(t, "/mcp/fake", p.tokA)
	waitChanged(t, changed, func() { p.notify.UpstreamChanged(p.sessA.ID, "fake") })
	for range 10 {
		p.notify.UpstreamChanged(p.sessA.ID, "other")
		p.notify.UpstreamChanged(p.sessB.ID, "fake")
		p.notify.UpstreamURLChanged("https://elsewhere.example.com/mcp")
	}
	select {
	case <-changed:
		t.Fatal("notified for another upstream")
	case <-time.After(300 * time.Millisecond):
	}
}
