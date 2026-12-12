package approval

import (
	"sort"
	"time"
)

type ActionView struct {
	ID        string
	Kind      string
	Summary   string
	CreatedAt time.Time
	ExpiresAt time.Time
}

type ActionDone struct {
	ID      string
	Kind    string
	Outcome string
}

func (m *Manager) PutAction(v ActionView) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for id, a := range m.actions {
		if !now.Before(a.ExpiresAt) {
			delete(m.actions, id)
		}
	}
	m.actions[v.ID] = v
	m.emitLocked(Event{Kind: "action", Action: v})
}

func (m *Manager) DoneAction(id, outcome string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.actions[id]
	if !ok {
		return
	}
	delete(m.actions, id)
	m.emitLocked(Event{Kind: "action_done", ActionDone: ActionDone{ID: id, Kind: a.Kind, Outcome: outcome}})
}

func (m *Manager) ActionViews() []ActionView {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.actionsLocked()
}

func (m *Manager) LookupAction(id string) (ActionView, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.actions[id]
	if !ok || !m.now().Before(a.ExpiresAt) {
		return ActionView{}, false
	}
	return a, true
}

func (m *Manager) actionsLocked() []ActionView {
	now := m.now()
	var out []ActionView
	for _, a := range m.actions {
		if now.Before(a.ExpiresAt) {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}
