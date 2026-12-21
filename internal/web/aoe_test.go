package web

import (
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/aoe"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
)

func TestApprovalPageLinksTheAoESession(t *testing.T) {
	const id = "0f826efecdbc4eb4"
	e := newEnv(t, func(c *Config) {
		c.AoE = &aoe.Sessions{Origin: "https://aoe.example.com", Title: func(string) string { return "Fix <b>it</b>" }}
	})
	b, _ := loggedIn(t, e, "yubikey")
	h := e.m.ReserveMeta("s1", 2, approval.Desc{Tool: "git_push"}, approval.Meta{SessionLabel: "aoe:" + id})
	want := `<a href="https://aoe.example.com/session/` + id + `" rel="noreferrer noopener">Fix &lt;b&gt;it&lt;/b&gt;</a>`
	if r := b.get("/p/" + h.ID); !strings.Contains(r.body, want) {
		t.Errorf("page lacks the link: %q", r.body)
	}
	if r := b.get("/"); !strings.Contains(r.body, "session Fix &lt;b&gt;it&lt;/b&gt;,") {
		t.Errorf("inbox lacks the title: %q", r.body)
	}
	other := e.m.ReserveMeta("s2", 2, approval.Desc{Tool: "git_push"}, approval.Meta{SessionLabel: "demo"})
	if r := b.get("/p/" + other.ID); strings.Contains(r.body, "Agent session") {
		t.Errorf("link for another session: %q", r.body)
	}
}
