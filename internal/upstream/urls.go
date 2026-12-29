package upstream

import (
	"context"
	"errors"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func Placeholder(name string) string { return "https://" + name + ".gatekeeper.invalid/mcp" }

func ResolveURL(urls map[string]string, name string, d Def) Def {
	if target := urls[name]; target != "" && d.Kind() != KindStdio && d.URL == Placeholder(name) {
		d.URL = target
	}
	return d
}

func (p *Pool) Resolve(sessionID, name string, d Def) Def {
	if p.o.Group != nil {
		if host, ok := p.o.Group(sessionID); !ok || host != "" {
			return d
		}
	}
	return ResolveURL(p.o.URLs, name, d)
}

func (p *Pool) ListTools(ctx context.Context, name string, d Def) ([]*mcp.Tool, error) {
	if d.Kind() == KindStdio {
		return nil, errors.New("a command server is not listed without a session")
	}
	resolved := ResolveURL(p.o.URLs, name, d)
	if err := p.checkLoginName(name, resolved); err != nil {
		return nil, err
	}
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return nil, ErrUnavailable
	}
	e := &entry{p: p, k: key{name: name, hash: d.Hash()}, def: resolved, sessionless: true}
	defer e.retire()
	list, err := e.listTools(ctx)
	return slices.Clone(list), err
}
