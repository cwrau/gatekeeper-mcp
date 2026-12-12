package approval

import (
	"testing"
	"time"
)

func actionView(id string, clk *fakeClock) ActionView {
	return ActionView{ID: id, Kind: "card_missing", Summary: "s " + id, CreatedAt: clk.Now(), ExpiresAt: clk.Now().Add(time.Minute)}
}

func TestActionEventsAndSnapshot(t *testing.T) {
	clk := newFakeClock()
	m := NewManager(time.Minute, "https://g", nil)
	m.now = clk.Now
	m.PutAction(actionView("a0", clk))

	s, err := m.Subscribe(0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if len(s.Actions) != 1 || s.Actions[0].ID != "a0" || s.Actions[0].Summary != "s a0" {
		t.Fatalf("snapshot actions %+v", s.Actions)
	}

	m.PutAction(actionView("a1", clk))
	e := recvEvent(t, s)
	if e.Kind != "action" || e.Action.ID != "a1" || e.ID != s.LastID+1 {
		t.Fatalf("action event %+v", e)
	}
	m.DoneAction("a1", "done")
	d := recvEvent(t, s)
	if d.Kind != "action_done" || d.ActionDone.ID != "a1" || d.ActionDone.Kind != "card_missing" || d.ActionDone.Outcome != "done" {
		t.Fatalf("action_done event %+v", d)
	}
	m.DoneAction("a1", "done")
	m.DoneAction("nope", "done")
	m.PutAction(actionView("a2", clk))
	if e := recvEvent(t, s); e.Kind != "action" || e.Action.ID != "a2" {
		t.Fatalf("a repeated or unknown done must emit nothing, got %+v", e)
	}

	views := m.ActionViews()
	if len(views) != 2 || views[0].ID != "a0" || views[1].ID != "a2" {
		t.Fatalf("views %+v", views)
	}
	if v, ok := m.LookupAction("a2"); !ok || v.Summary != "s a2" {
		t.Fatalf("lookup %+v %v", v, ok)
	}
	if _, ok := m.LookupAction("a1"); ok {
		t.Fatal("a done action is still found")
	}

	s2, err := m.Subscribe(s.LastID, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if s2.Reset || s2.Actions != nil || len(s2.Replay) != 3 || s2.Replay[1].Kind != "action_done" {
		t.Fatalf("resume %+v", s2)
	}
}

func TestExpiredActionsAreHidden(t *testing.T) {
	clk := newFakeClock()
	m := NewManager(time.Minute, "https://g", nil)
	m.now = clk.Now
	m.PutAction(actionView("a0", clk))
	clk.Advance(time.Minute)
	if len(m.ActionViews()) != 0 {
		t.Fatal("expired action listed")
	}
	if _, ok := m.LookupAction("a0"); ok {
		t.Fatal("expired action found")
	}
	s, err := m.Subscribe(0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if len(s.Actions) != 0 {
		t.Fatalf("expired action in snapshot: %+v", s.Actions)
	}
}

func TestPutActionReplacesSameID(t *testing.T) {
	clk := newFakeClock()
	m := NewManager(time.Minute, "https://g", nil)
	m.now = clk.Now
	m.PutAction(actionView("a0", clk))
	v := actionView("a0", clk)
	v.Summary = "changed"
	m.PutAction(v)
	if views := m.ActionViews(); len(views) != 1 || views[0].Summary != "changed" {
		t.Fatalf("views %+v", views)
	}
}
