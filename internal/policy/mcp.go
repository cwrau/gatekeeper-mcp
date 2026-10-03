package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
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
		// Fold-aware lookup: find the key in a.Args that matches name under EqualFold
		var v string
		var found bool
		for k, val := range a.Args {
			if strings.EqualFold(k, name) {
				v = val
				found = true
				break
			}
		}
		if !found {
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
	// Trim only JSON whitespace (space, tab, CR, LF), not Unicode whitespace
	for len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t' || raw[0] == '\r' || raw[0] == '\n') {
		raw = raw[1:]
	}
	for len(raw) > 0 && (raw[len(raw)-1] == ' ' || raw[len(raw)-1] == '\t' || raw[len(raw)-1] == '\r' || raw[len(raw)-1] == '\n') {
		raw = raw[:len(raw)-1]
	}
	if len(raw) == 0 {
		return map[string]string{}, nil
	}
	if len(raw) > 1024*1024 {
		return nil, errors.New("arguments too large")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("arguments contain invalid UTF-8")
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("arguments must be a JSON object")
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '{' {
		return nil, errors.New("arguments must be a JSON object")
	}

	out := make(map[string]string)
	var seenKeys []string
	keyCount := 0

	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, errors.New("arguments contain an invalid key")
		}

		d, ok := tok.(json.Delim)
		if ok && d == '}' {
			break
		}

		k, ok := tok.(string)
		if !ok {
			return nil, errors.New("arguments must have string keys")
		}

		// Check key for control characters and U+FFFD
		if err := validateKeyOrString(k); err != nil {
			return nil, err
		}

		keyCount++
		if keyCount > 256 {
			return nil, errors.New("arguments has more than 256 keys")
		}

		// Check for case-fold duplicates: compare against all seen keys
		for _, prev := range seenKeys {
			if strings.EqualFold(prev, k) {
				return nil, errors.New("arguments contain duplicate keys")
			}
		}
		seenKeys = append(seenKeys, k)

		// Read the value
		valTok, err := dec.Token()
		if err != nil {
			return nil, errors.New("arguments contain an invalid value")
		}

		// Handle the value based on type
		switch v := valTok.(type) {
		case string:
			if err := validateKeyOrString(v); err != nil {
				return nil, err
			}
			out[k] = v
		case json.Number:
			canonical, err := canonicalNumberFrom(v.String())
			if err != nil {
				return nil, err
			}
			out[k] = canonical
		case bool:
			if v {
				out[k] = "true"
			} else {
				out[k] = "false"
			}
		case nil:
			// Omit null values
		default:
			// Handle arrays and objects by skipping them
			if d, ok := valTok.(json.Delim); ok {
				if d == '[' || d == '{' {
					if err := skipValue(dec, d); err != nil {
						return nil, err
					}
				}
			}
		}
	}

	// Read the closing '}'
	tok, err = dec.Token()
	if err != nil {
		return nil, errors.New("arguments must be a JSON object")
	}
	d, ok = tok.(json.Delim)
	if !ok || d != '}' {
		return nil, errors.New("arguments must be a JSON object")
	}

	// Ensure no trailing tokens
	if _, err := dec.Token(); err == nil {
		return nil, errors.New("arguments must be a JSON object")
	} else if err.Error() != "EOF" {
		return nil, errors.New("arguments must be a JSON object")
	}

	return out, nil
}

func validateKeyOrString(s string) error {
	for _, r := range s {
		if (r >= '\u0000' && r <= '\u001F') || r == '\u007F' || r == '�' {
			return errors.New("arguments contain invalid characters")
		}
	}
	return nil
}

func skipValue(dec *json.Decoder, start json.Delim) error {
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return errors.New("invalid nested structure")
		}
		d, ok := tok.(json.Delim)
		if !ok {
			continue
		}
		if (start == '[' && d == '[') || (start == '{' && d == '{') {
			depth++
		} else if (start == '[' && d == ']') || (start == '{' && d == '}') {
			depth--
		}
	}
	return nil
}

func canonicalNumberFrom(lit string) (string, error) {
	if len(lit) > 64 {
		return "", errors.New("number literal too long")
	}

	// Check exponent magnitude
	if idx := strings.IndexAny(lit, "eE"); idx >= 0 {
		expStr := lit[idx+1:]
		if len(expStr) > 0 {
			if expStr[0] == '+' || expStr[0] == '-' {
				expStr = expStr[1:]
			}
			expVal := 0
			for _, ch := range expStr {
				if ch < '0' || ch > '9' {
					break
				}
				expVal = expVal*10 + int(ch-'0')
				if expVal > 400 {
					return "", errors.New("exponent too large")
				}
			}
		}
	}

	r := new(big.Rat)
	if _, ok := r.SetString(lit); !ok {
		return "", errors.New("invalid number")
	}

	if r.IsInt() {
		return r.Num().String(), nil
	}

	// For fractions, use exact decimal expansion then trim trailing zeros
	s := r.FloatString(500)
	// Trim trailing zeros after the decimal point
	if idx := strings.Index(s, "."); idx >= 0 {
		s = strings.TrimRight(s, "0")
		s = strings.TrimRight(s, ".")
	}
	return s, nil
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
