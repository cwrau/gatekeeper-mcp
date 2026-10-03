package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
		// Exact-case lookup: a case-sensitive upstream does not see "MODE" as
		// "mode", so a case variant must never satisfy a rule's argument.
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

// hasCaseVariantArg reports whether any key of args is equal under
// strings.EqualFold to an argument name used by one of rules without being
// byte-equal to it.
func hasCaseVariantArg(rules []MCPRule, args map[string]string) bool {
	for k := range args {
		for _, r := range rules {
			for name := range r.Args {
				if k != name && strings.EqualFold(k, name) {
					return true
				}
			}
		}
	}
	return false
}

func (c *Config) evaluateMCP(a Action) Decision {
	srv := c.MCP[a.Server]
	// Upstreams may compare argument names case-sensitively or not; a key that
	// only differs in case from a policy argument name is ambiguous, so it is
	// denied before any rule can match or fall through.
	if hasCaseVariantArg(srv.Rules, a.Args) {
		return Decision{Tier: Deny, Reason: "argument key differs in case from a policy argument name"}
	}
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

// Errors returned by ScalarArgs. They carry fixed texts and never echo any
// part of the input.
var (
	errArgsTooLarge      = errors.New("arguments too large")
	errArgsInvalidUTF8   = errors.New("arguments contain invalid UTF-8")
	errArgsNotObject     = errors.New("arguments must be a JSON object")
	errArgsSyntax        = errors.New("arguments are not valid JSON")
	errArgsTrailingData  = errors.New("arguments contain data after the JSON object")
	errArgsTooManyKeys   = errors.New("arguments have more than 256 keys")
	errArgsDuplicateKey  = errors.New("arguments contain duplicate keys (compared case-insensitively)")
	errArgsKeyChar       = errors.New("an argument key contains a control character or U+FFFD")
	errArgsValueChar     = errors.New("an argument value contains a control character other than tab, LF or CR, or U+FFFD")
	errArgsNumberTooLong = errors.New("an argument number literal is longer than 64 bytes")
	errArgsExponent      = errors.New("an argument number exponent exceeds 400")
	errArgsNumber        = errors.New("an argument number is invalid")
)

// isJSONSpace reports whether b is JSON insignificant whitespace.
func isJSONSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

// ScalarArgs returns the top-level scalar members of a JSON object as strings:
// strings unquoted, numbers canonicalized exactly (1e3 and 1000.0 both become
// 1000), booleans as "true" or "false". Objects, arrays and null are omitted.
// Empty input is an empty object; null or any other non-object is an error.
//
// It errors on: input over 1 MiB, invalid UTF-8, anything after the object,
// more than 256 top-level keys, duplicate top-level keys (compared with
// strings.EqualFold, so keys differing only in case or by Unicode simple
// folding such as "s" and U+017F are duplicates), number literals longer than
// 64 bytes or with an exponent above 400 in magnitude.
//
// Keys reject every C0 control character (U+0000 to U+001F, including tab,
// LF and CR), U+007F and U+FFFD. String values allow tab (U+0009), LF (U+000A)
// and CR (U+000D) and reject every other C0 control character, U+007F and
// U+FFFD. U+FFFD is rejected because the decoder substitutes it for invalid
// escapes such as lone surrogates, which other parsers handle differently.
func ScalarArgs(raw []byte) (map[string]string, error) {
	// Trim only JSON whitespace, not Unicode whitespace or a BOM.
	for len(raw) > 0 && isJSONSpace(raw[0]) {
		raw = raw[1:]
	}
	for len(raw) > 0 && isJSONSpace(raw[len(raw)-1]) {
		raw = raw[:len(raw)-1]
	}
	if len(raw) == 0 {
		return map[string]string{}, nil
	}
	if len(raw) > 1024*1024 {
		return nil, errArgsTooLarge
	}
	if !utf8.Valid(raw) {
		return nil, errArgsInvalidUTF8
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return nil, errArgsSyntax
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errArgsNotObject
	}

	out := make(map[string]string)
	var seenKeys []string

	// More reports false at '}' and on a syntax error; the closing Token
	// below tells the two apart.
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, errArgsSyntax
		}
		k, ok := tok.(string)
		if !ok {
			return nil, errArgsSyntax
		}
		if err := validateKey(k); err != nil {
			return nil, err
		}
		if len(seenKeys) == 256 {
			return nil, errArgsTooManyKeys
		}
		for _, prev := range seenKeys {
			if strings.EqualFold(prev, k) {
				return nil, errArgsDuplicateKey
			}
		}
		seenKeys = append(seenKeys, k)

		valTok, err := dec.Token()
		if err != nil {
			return nil, errArgsSyntax
		}
		switch v := valTok.(type) {
		case string:
			if err := validateValue(v); err != nil {
				return nil, err
			}
			out[k] = v
		case json.Number:
			canonical, err := canonicalNumber(v.String())
			if err != nil {
				return nil, err
			}
			out[k] = canonical
		case bool:
			out[k] = strconv.FormatBool(v)
		case nil:
			// null is omitted.
		case json.Delim:
			if v != '[' && v != '{' {
				return nil, errArgsSyntax
			}
			if err := skipValue(dec); err != nil {
				return nil, err
			}
		default:
			return nil, errArgsSyntax
		}
	}

	tok, err = dec.Token()
	if err != nil {
		return nil, errArgsSyntax
	}
	if d, ok := tok.(json.Delim); !ok || d != '}' {
		return nil, errArgsSyntax
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errArgsTrailingData
	}
	return out, nil
}

// validateKey rejects every C0 control character, U+007F and U+FFFD.
func validateKey(s string) error {
	for _, r := range s {
		if r <= 0x1F || r == 0x7F || r == utf8.RuneError {
			return errArgsKeyChar
		}
	}
	return nil
}

// validateValue rejects C0 control characters other than tab, LF and CR,
// U+007F and U+FFFD.
func validateValue(s string) error {
	for _, r := range s {
		if r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		if r <= 0x1F || r == 0x7F || r == utf8.RuneError {
			return errArgsValueChar
		}
	}
	return nil
}

// skipValue consumes the rest of an array or object whose opening delimiter
// the caller already read. The decoder guarantees balanced delimiters, so one
// depth counter over both kinds suffices.
func skipValue(dec *json.Decoder) error {
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return errArgsSyntax
		}
		switch tok {
		case json.Delim('['), json.Delim('{'):
			depth++
		case json.Delim(']'), json.Delim('}'):
			depth--
		}
	}
	return nil
}

// canonicalNumber renders a JSON number literal exactly: integers without
// exponent or fraction, other values as the shortest exact decimal. Literals
// are at most 64 bytes with an exponent of at most 400 in magnitude, so a
// fraction has at most 64+400 decimal places and FloatString(500) is exact.
func canonicalNumber(lit string) (string, error) {
	if len(lit) > 64 {
		return "", errArgsNumberTooLong
	}
	if idx := strings.IndexAny(lit, "eE"); idx >= 0 {
		exp := strings.TrimLeft(lit[idx+1:], "+-")
		n := 0
		for _, ch := range exp {
			if ch < '0' || ch > '9' {
				return "", errArgsNumber
			}
			n = n*10 + int(ch-'0')
			if n > 400 {
				return "", errArgsExponent
			}
		}
	}

	r, ok := new(big.Rat).SetString(lit)
	if !ok {
		return "", errArgsNumber
	}
	if r.IsInt() {
		return r.Num().String(), nil
	}
	s := r.FloatString(500)
	s = strings.TrimRight(s, "0")
	return strings.TrimSuffix(s, "."), nil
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

// maxArgNameLen bounds a policy argument name. Call arguments are bounded too
// (the proxy refuses long keys), so a longer name could never match.
const maxArgNameLen = 128

// validArgName allows printable ASCII only: the policy compares names with the
// call's top-level keys, and a name with a control or non-ASCII character is
// either a typo or an attempt to hide a rule behind an invisible difference.
func validArgName(n string) bool {
	if n == "" || len(n) > maxArgNameLen {
		return false
	}
	for i := 0; i < len(n); i++ {
		if n[i] < 0x20 || n[i] >= 0x7f {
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
		// Argument names of this server's rules by folded spelling. The proxy
		// denies a call that spells a policy argument in another case, so two
		// rules that differ only in case would make one of them dead or the
		// choice between them depend on the caller.
		spelled := map[string]string{}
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
				if !validArgName(arg) {
					return fmt.Errorf("%s (%s): an argument name must be 1 to %d bytes of printable ASCII", where, r.Tool, maxArgNameLen)
				}
				if prev, ok := spelled[strings.ToLower(arg)]; ok && prev != arg {
					return fmt.Errorf("%s (%s): two argument names of this server's rules differ only in case", where, r.Tool)
				}
				spelled[strings.ToLower(arg)] = arg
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
