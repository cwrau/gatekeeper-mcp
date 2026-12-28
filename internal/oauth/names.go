package oauth

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/cwrau/gatekeeper-mcp/internal/urlkey"
)

var errOtherName = errors.New("the login for this URL is only for another upstream name")

func (m *Manager) mayUse(up Upstream) error {
	if m.cfg.MayUse == nil || m.cfg.MayUse(up.URL, up.Name) {
		return nil
	}
	return fmt.Errorf("upstream %s: %w", up.Name, errOtherName)
}

func (m *Manager) boundName(resource string) string {
	names, err := m.cfg.Store.OAuthNames()
	if err != nil {
		slog.Warn("reading the names of the stored logins failed", "error", err)
		return ""
	}
	return names[resource]
}

func (m *Manager) dropPending(resource string) {
	key := urlkey.Of(resource)
	var actionIDs []string
	m.mu.Lock()
	m.revoked[key]++
	for id, p := range m.pending {
		if urlkey.Of(p.up.URL) == key {
			actionIDs = append(actionIDs, id)
		}
	}
	for state, f := range m.flows {
		if urlkey.Of(f.up.URL) == key {
			delete(m.flows, state)
		}
	}
	m.mu.Unlock()
	for _, id := range actionIDs {
		m.Deny(id)
	}
}

func (m *Manager) revocations(resource string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.revoked[urlkey.Of(resource)]
}

type unnamedLogin struct{}

func (unnamedLogin) Error() string {
	return "this login has no upstream name that may use it: name it in upstream_names, or revoke it and log in again"
}

func (unnamedLogin) Unwrap() error { return ErrNoDefinition }
