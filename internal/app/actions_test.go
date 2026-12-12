package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/web"
)

func TestHumanActionsReachNotifierAdminAndWeb(t *testing.T) {
	dir := privateDir(t)
	store, err := session.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	n := &recNotifier{}
	a := &app{sessions: store, notifier: n}
	a.mgr = approval.NewManager(time.Minute, "https://g", nil)
	t.Cleanup(func() { _ = a.mgr.Close() })
	a.actions = actions.New(a.mgr, a.notifier, a.actionURL)
	t.Cleanup(func() { _ = a.actions.Stop() })
	a.web, err = web.New(web.Config{Origin: "https://gate.example.com", SessionIdle: time.Minute, SessionMax: time.Hour, RateLimit: 10}, a.mgr, store)
	if err != nil {
		t.Fatal(err)
	}

	act, _, err := a.actions.Raise(actions.Request{Kind: actions.CardMissing, DedupKey: "card"})
	if err != nil {
		t.Fatal(err)
	}
	got := n.wait(t, 1)[0]
	if got.Kind != "action" || got.Action != "card_missing" || got.ID != act.ID || got.URL != "https://gate.example.com/act/"+act.ID {
		t.Fatalf("notification %+v", got)
	}

	rec := httptest.NewRecorder()
	a.adminAPI(nil, nil).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/actions", nil))
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list) != 1 || list[0]["url"] != got.URL {
		t.Fatalf("admin /actions: %d %s", rec.Code, rec.Body.String())
	}
}
