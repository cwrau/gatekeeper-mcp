package app

import (
	"log/slog"

	"github.com/cwrau/gatekeeper-mcp/internal/aoe"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
)

func (a *app) aoeSessions(cfg *policy.Config) *aoe.Sessions {
	return &aoe.Sessions{Origin: cfg.AoE.Origin, Title: func(id string) string {
		title, err := a.sessions.AoETitle(id)
		if err != nil {
			slog.Warn("aoe session title unavailable", "error", err)
		}
		return title
	}}
}
