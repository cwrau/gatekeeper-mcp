// Package mcpname validates the names under which upstream MCP servers are
// registered: they become URL path segments (/mcp/<name>) and policy keys.
package mcpname

// Valid reports whether name matches [a-z0-9][a-z0-9_-]{0,63}.
func Valid(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '_' || c == '-') && i > 0:
		default:
			return false
		}
	}
	return true
}
