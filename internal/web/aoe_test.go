package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
	want := `<a href="https://aoe.example.com/session/` + id + `" rel="noreferrer noopener"><bdi>Fix &lt;b&gt;it&lt;/b&gt;</bdi> (` + id + `)</a>`
	if r := b.get("/p/" + h.ID); !strings.Contains(r.body, want) {
		t.Errorf("page lacks the link: %q", r.body)
	}
	if r := b.get("/"); !strings.Contains(r.body, "session <bdi>Fix &lt;b&gt;it&lt;/b&gt;</bdi> ("+id+"),") {
		t.Errorf("inbox lacks the title: %q", r.body)
	}
	other := e.m.ReserveMeta("s2", 2, approval.Desc{Tool: "git_push"}, approval.Meta{SessionLabel: "demo"})
	if r := b.get("/p/" + other.ID); strings.Contains(r.body, "Agent session") {
		t.Errorf("link for another session: %q", r.body)
	}
}

func TestSecretPageNamesTheAoESession(t *testing.T) {
	const id = "0f826efecdbc4eb4"
	sent := make(notifications, 1)
	m := approval.NewManager(time.Minute, "https://gate.example.com", sent)
	t.Cleanup(func() { _ = m.Close() })
	sessions := &aoe.Sessions{Title: func(string) string { return "Fix <b>it</b>" }}
	h := m.PageHandler(approval.NewRateLimiter(10, time.Hour), "", sessions.TitleAndID)
	m.ReserveMeta("s1", 2, approval.Desc{Tool: "git_push"}, approval.Meta{SessionLabel: "aoe:" + id}).Announce()
	n := <-sent
	_, secret, ok := strings.Cut(n.URL, "/a/")
	if !ok {
		t.Fatal("no page URL")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/a/"+secret, nil))
	if want := "Agent session <bdi>Fix &lt;b&gt;it&lt;/b&gt;</bdi> (" + id + ")"; !strings.Contains(w.Body.String(), want) {
		t.Fatalf("page %q", w.Body.String())
	}
}

type notifications chan approval.Notification

func (n notifications) Notify(_ context.Context, v approval.Notification) error {
	n <- v
	return nil
}
