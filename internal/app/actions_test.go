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

	if _, _, ok := a.actionClosed(act.ID); ok {
		t.Fatal("an open action reported as closed")
	}
	a.actions.Close(act.ID, actions.Exited)
	next, _, err := a.actions.Raise(actions.Request{Kind: actions.CardMissing, DedupKey: "card"})
	if err != nil {
		t.Fatal(err)
	}
	if outcome, nid, ok := a.actionClosed(act.ID); !ok || outcome != "exited" || nid != next.ID {
		t.Fatalf("closed: %q %q %v", outcome, nid, ok)
	}
}

type stubRaiser struct {
	a       actions.Action
	created bool
}

func (s stubRaiser) Raise(actions.Request) (actions.Action, bool, error) { return s.a, s.created, nil }

func (stubRaiser) Close(string, actions.Outcome) bool { return true }

func TestWakeRaiserPushesOnlyForNotifiedActions(t *testing.T) {
	for _, c := range []struct {
		name    string
		a       actions.Action
		created bool
		want    []bool
	}{
		{"new", actions.Action{ID: "a"}, true, []bool{true}},
		{"quiet follow-up", actions.Action{ID: "a", Quiet: true}, true, []bool{false}},
		{"deduplicated", actions.Action{ID: "a"}, false, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			woke := make(chan bool, 4)
			w := wakeRaiser{Raiser: stubRaiser{a: c.a, created: c.created}, wake: func(push bool) { woke <- push }}
			if _, _, err := w.Raise(actions.Request{}); err != nil {
				t.Fatal(err)
			}
			for _, want := range c.want {
				select {
				case got := <-woke:
					if got != want {
						t.Fatalf("push %v, want %v", got, want)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("no wake")
				}
			}
			select {
			case got := <-woke:
				t.Fatalf("extra wake %v", got)
			case <-time.After(20 * time.Millisecond):
			}
		})
	}
}
