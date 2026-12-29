package app

import (
	"context"
	"encoding/json"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/mcpname"
	"github.com/cwrau/gatekeeper-mcp/internal/mcpserver"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

func (a *app) listAoETools(ctx context.Context, cfg *policy.Config, name, kind, url string) ([]admin.AoETool, error) {
	if !mcpname.Valid(name) || kind != string(upstream.KindHTTP) && kind != string(upstream.KindSSE) {
		return nil, admin.ErrBadServer
	}
	raw, err := json.Marshal(upstream.Def{Type: kind, URL: url})
	if err != nil {
		return nil, admin.ErrBadServer
	}
	d, err := upstream.ParseDef(raw)
	if err != nil {
		return nil, admin.ErrBadServer
	}
	tools, err := a.pool.ListTools(ctx, name, d)
	if err != nil {
		return nil, err
	}
	out := []admin.AoETool{}
	for _, t := range tools {
		if !mcpserver.ValidToolName(t.Name) || cfg.MCPHidden(name, t.Name) {
			continue
		}
		out = append(out, admin.AoETool{Name: t.Name, ReadOnly: t.Annotations != nil && t.Annotations.ReadOnlyHint})
	}
	return out, nil
}
