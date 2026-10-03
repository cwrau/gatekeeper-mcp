package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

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
// (including / and none) and ? matches exactly one rune. Empty pattern never matches.
func globMatch(pattern, s string) bool {
	if pattern == "" {
		return false
	}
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

// MCPHidden reports whether a tool is left out of tools/list. It only
// decides what tools/list shows: the first unconditional rule (no argument
// conditions) that matches the tool name decides (deny hides); argument-conditional
// rules are skipped because their outcome depends on the call's arguments.
// With no such rule the server default decides. MCPHidden and Evaluate may
// disagree (e.g., a tool can be hidden but still allowed with certain arguments):
// Evaluate is the authority on what is allowed for any given call.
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
// strings unquoted, numbers canonicalized (1e3 and 1000.0 both become 1000),
// booleans as "true" or "false". Objects, arrays and null are omitted.
// Empty input is an empty object; null or any other non-object is an error.
// Errors if input contains invalid UTF-8, duplicate keys, or keys that differ
// only in case.
func ScalarArgs(raw []byte) (map[string]string, error) {
	raw = bytes.TrimSpace(raw)
	out := map[string]string{}
	if len(raw) == 0 {
		return out, nil
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("arguments contain invalid UTF-8")
	}
	if bytes.Equal(raw, []byte("null")) {
		return nil, errors.New("arguments must be a JSON object")
	}

	// First pass: check for duplicate/case-fold keys using UseNumber for literals
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("arguments must be a JSON object")
	}
	if tok != json.Delim('{') {
		return nil, errors.New("arguments must be a JSON object")
	}

	seenLower := map[string]string{}
	numLiterals := map[string]json.Number{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, errors.New("arguments must be a JSON object")
		}
		if tok == json.Delim('}') {
			break
		}
		k := tok.(string)
		kLower := strings.ToLower(k)
		if orig, seen := seenLower[kLower]; seen {
			return nil, fmt.Errorf("duplicate argument key %q", orig)
		}
		seenLower[kLower] = k

		// For the value, we need to consume it properly
		// If it's a number, capture it; otherwise just skip it
		v, err := dec.Token()
		if err != nil {
			return nil, errors.New("arguments contain an invalid value")
		}

		// If the value is a complex type (Delim), we need to skip its contents
		if d, ok := v.(json.Delim); ok {
			// For arrays '[' or objects '{', we need to skip to the matching closing delimiter
			if d == '[' || d == '{' {
				depth := 1
				for depth > 0 && dec.More() {
					t, err := dec.Token()
					if err != nil {
						return nil, errors.New("arguments contain an invalid value")
					}
					if t == '[' || t == '{' {
						depth++
					} else if t == ']' || t == '}' {
						depth--
					}
				}
			}
		} else if num, ok := v.(json.Number); ok {
			// Record number literals for length check
			numLiterals[k] = num
		}
	}

	// Check number literal lengths
	for k, num := range numLiterals {
		if len(num.String()) > 64 {
			return nil, fmt.Errorf("argument %q has a number literal longer than 64 bytes", k)
		}
	}

	// Second pass: process values with standard decoding
	var members map[string]interface{}
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, errors.New("arguments must be a JSON object")
	}

	for k, v := range members {
		switch val := v.(type) {
		case string:
			out[k] = val
		case float64:
			canonical, err := canonicalizeNumber(json.Number(strconv.FormatFloat(val, 'f', -1, 64)).String())
			if err != nil {
				return nil, err
			}
			out[k] = canonical
		case bool:
			if val {
				out[k] = "true"
			} else {
				out[k] = "false"
			}
		case nil, map[string]interface{}, []interface{}:
			// objects, arrays, null are omitted
		}
	}

	return out, nil
}

func canonicalizeNumber(s string) (string, error) {
	r := new(big.Rat)
	if _, ok := r.SetString(s); !ok {
		return "", fmt.Errorf("invalid number %q", s)
	}

	if r.IsInt() {
		return r.Num().String(), nil
	}

	f, _ := r.Float64()
	return strconv.FormatFloat(f, 'f', -1, 64), nil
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
	names := make([]string, 0, len(c.MCP))
	for name := range c.MCP {
		names = append(names, name)
	}
	slices.Sort(names)

	for _, name := range names {
		srv := c.MCP[name]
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
			argNames := make([]string, 0, len(r.Args))
			for arg := range r.Args {
				argNames = append(argNames, arg)
			}
			slices.Sort(argNames)
			for _, arg := range argNames {
				pats := r.Args[arg]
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
