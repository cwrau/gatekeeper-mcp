package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/mcpname"
)

// MCPRule maps a tool-name glob plus optional top-level argument globs to a
// tier for one proxied MCP server. Tier is a pointer so a missing tier is
// detectable (the zero Tier is the permissive Tier0).
type MCPRule struct {
	Tool string              `yaml:"tool"`
	Args map[string][]string `yaml:"args"`
	Tier *Tier               `yaml:"tier"`
}

// MCPServer holds the rules of one proxied server. Default is the tier of a
// call no rule matches; nil means tier 2.
type MCPServer struct {
	Default *Tier     `yaml:"default"`
	Rules   []MCPRule `yaml:"rules"`
}

// globMatch matches s against pattern where * matches any run of characters
// (including / and none) and ? matches exactly one rune.
func globMatch(pattern, s string) bool {
	p, t := []rune(pattern), []rune(s)
	pi, ti, star, mark := 0, 0, -1, 0
	for ti < len(t) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, ti
			pi++
		case pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]):
			pi++
			ti++
		case star >= 0:
			pi = star + 1
			mark++
			ti = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func (r MCPRule) matches(a Action) bool {
	if !globMatch(r.Tool, a.Tool) {
		return false
	}
	for name, pats := range r.Args {
		v, ok := a.Args[name]
		if !ok {
			return false
		}
		if !slices.ContainsFunc(pats, func(p string) bool { return globMatch(p, v) }) {
			return false
		}
	}
	return true
}

func (c *Config) evaluateMCP(a Action) Decision {
	srv := c.MCP[a.Server]
	for i, r := range srv.Rules {
		if r.matches(a) {
			if r.Tier == nil {
				return Decision{Tier: Deny, Reason: fmt.Sprintf("mcp rule %d for %s has no tier", i, a.Server)}
			}
			return Decision{Tier: *r.Tier, Reason: fmt.Sprintf("matched mcp rule %d for %s", i, a.Server)}
		}
	}
	if srv.Default != nil {
		return Decision{Tier: *srv.Default, Reason: "mcp server default for " + a.Server}
	}
	return Decision{Tier: Tier2, Reason: "no mcp rule matches; default tier 2"}
}

// MCPHidden reports whether a tool is left out of tools/list: the first rule
// that matches the tool name and has no argument conditions decides (deny
// hides); argument-conditional rules are skipped because their outcome depends
// on a call. With no such rule the server default decides.
func (c *Config) MCPHidden(server, tool string) bool {
	srv := c.MCP[server]
	for _, r := range srv.Rules {
		if len(r.Args) == 0 && globMatch(r.Tool, tool) && r.Tier != nil {
			return *r.Tier == Deny
		}
	}
	return srv.Default != nil && *srv.Default == Deny
}

// ScalarArgs returns the top-level scalar members of a JSON object as strings:
// strings unquoted, numbers and booleans as their JSON text. Objects, arrays
// and null are omitted. Empty input is an empty object; any other non-object is
// an error.
func ScalarArgs(raw []byte) (map[string]string, error) {
	raw = bytes.TrimSpace(raw)
	out := map[string]string{}
	if len(raw) == 0 {
		return out, nil
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, errors.New("arguments must be a JSON object")
	}
	for k, v := range members {
		v = bytes.TrimSpace(v)
		if len(v) == 0 {
			continue
		}
		switch {
		case v[0] == '"':
			var s string
			if err := json.Unmarshal(v, &s); err != nil {
				return nil, errors.New("arguments contain an invalid string")
			}
			out[k] = s
		case string(v) == "true", string(v) == "false", v[0] == '-', v[0] >= '0' && v[0] <= '9':
			out[k] = string(v)
		}
	}
	return out, nil
}

// validGlob allows printable ASCII except the characters path.Match would
// treat specially besides * and ?.
func validGlob(g string) bool {
	if g == "" {
		return false
	}
	for i := 0; i < len(g); i++ {
		if g[i] < 0x20 || g[i] >= 0x7f || strings.IndexByte("[]\\", g[i]) >= 0 {
			return false
		}
	}
	return true
}

func (c *Config) validateMCP() error {
	for name, srv := range c.MCP {
		if !mcpname.Valid(name) {
			return fmt.Errorf("mcp: server name %q must match [a-z0-9][a-z0-9_-]{0,63}", name)
		}
		for i, r := range srv.Rules {
			where := fmt.Sprintf("mcp %s rule %d", name, i)
			if r.Tool == "" {
				return fmt.Errorf("%s: tool is required", where)
			}
			if !validGlob(r.Tool) {
				return fmt.Errorf("%s: tool pattern %q must be printable ASCII without [, ] or \\", where, r.Tool)
			}
			if r.Tier == nil {
				return fmt.Errorf("%s (%s): tier is required", where, r.Tool)
			}
			for arg, pats := range r.Args {
				if arg == "" {
					return fmt.Errorf("%s (%s): argument name must not be empty", where, r.Tool)
				}
				if len(pats) == 0 {
					return fmt.Errorf("%s (%s): args.%s needs at least one pattern", where, r.Tool, arg)
				}
				for _, p := range pats {
					if !validGlob(p) {
						return fmt.Errorf("%s (%s): args.%s pattern %q must be printable ASCII without [, ] or \\", where, r.Tool, arg, p)
					}
				}
			}
		}
	}
	return nil
}
