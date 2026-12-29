package oauth

import "github.com/cwrau/gatekeeper-mcp/internal/urlkey"

func (m *Manager) alias(resource string) (string, bool) {
	key := urlkey.Of(resource)
	for target, alias := range m.cfg.Aliases {
		if urlkey.Of(target) == key {
			return alias, true
		}
	}
	return "", false
}

func (m *Manager) shown(resource string) string {
	if a, ok := m.alias(resource); ok {
		return a
	}
	return resource
}

func (m *Manager) actual(resource string) string {
	for target, alias := range m.cfg.Aliases {
		if alias == resource {
			return target
		}
	}
	return resource
}

func (m *Manager) display(resource string) string {
	if a, ok := m.alias(resource); ok {
		return a
	}
	return displayURL(resource)
}
