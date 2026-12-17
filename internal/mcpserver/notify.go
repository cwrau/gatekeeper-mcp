package mcpserver

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const notifyTimeout = 5 * time.Second

type ToolNotifier struct {
	mu   sync.Mutex
	subs map[*toolListener]struct{}
}

type toolListener struct {
	session, name, url string
	srv                *mcp.Server
}

func NewToolNotifier() *ToolNotifier {
	return &ToolNotifier{subs: map[*toolListener]struct{}{}}
}

func WithToolNotifier(n *ToolNotifier) Option { return func(o *options) { o.notify = n } }

func (n *ToolNotifier) watch(ctx context.Context, sessionID string, ref upstreamRef, s *mcp.Server) {
	l := &toolListener{session: sessionID, name: ref.name, url: ref.def.URL, srv: s}
	n.mu.Lock()
	n.subs[l] = struct{}{}
	n.mu.Unlock()
	context.AfterFunc(ctx, func() {
		n.mu.Lock()
		delete(n.subs, l)
		n.mu.Unlock()
	})
}

func (n *ToolNotifier) UpstreamChanged(sessionID, name string) {
	n.notify(func(l *toolListener) bool { return l.session == sessionID && l.name == name })
}

func (n *ToolNotifier) UpstreamURLChanged(url string) {
	if url == "" {
		return
	}
	n.notify(func(l *toolListener) bool { return l.url == url })
}

func (n *ToolNotifier) notify(match func(*toolListener) bool) {
	n.mu.Lock()
	var srvs []*mcp.Server
	for l := range n.subs {
		if match(l) {
			srvs = append(srvs, l.srv)
		}
	}
	n.mu.Unlock()
	if len(srvs) == 0 {
		return
	}
	go func() {
		for _, s := range srvs {
			for ss := range s.Sessions() {
				ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
				if err := ss.NotifyToolListChanged(ctx, nil); err != nil {
					slog.Debug("tool list change notification failed", "error", err)
				}
				cancel()
			}
		}
	}()
}
