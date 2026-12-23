package policy

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
)

// factNames is the catalogue of facts a rule may reference. profile, session_host and sandboxed
// come from the session, the others are gathered from the forge by the tools package.
var factNames = map[string]bool{
	"host": true, "repo": true, "owner": true, "forge": true, "is_fork": true, "parent": true,
	"own_fork": true, "has_own_fork": true, "protected": true, "default_branch": true,
	"archived": true, "profile": true, "session_host": true, "sandboxed": true,
}

// FactFunc returns a gathered fact. ok=false means unknown: a rule that needs
// the fact does not match.
type FactFunc func(name string) (value string, ok bool)

// Action is what a rule is matched against. Tool is "git_push" and so on, or
// "mcp:<server>/<tool>" for a proxied call.
type Action struct {
	Tool        string
	Profile     string
	SessionHost string
	Unsandboxed bool
	Args        map[string]string
	Facts       FactFunc

	SessionID    string
	SessionLabel string
	// ArgNames, ArgsHash and ServerHash describe a proxied call: every top-level
	// argument name, the hash of its canonical arguments and of the server definition.
	ArgNames   []string
	ArgsHash   string
	ServerHash string
}

// Decision is the outcome of Evaluate. Its zero value is Tier0, the most
// permissive tier: callers must never construct a bare Decision as a default.
type Decision struct {
	Tier     Tier
	Reason   string
	Rule     string
	FourEyes bool
	Facts    map[string]string
	// Unknown lists, sorted and once each, the facts that a candidate rule
	// (tool name and args matched) consulted and that could not be gathered.
	Unknown []string
	// AskedBy identifies the config rule or default that decided; Rememberable
	// says a remembered rule may answer it. Remembered is the id of the
	// remembered rule that decided, if one did.
	AskedBy      string
	Rememberable bool
	Remembered   string
}

// ToolMatch is the condition of one tool entry: every arg and every fact must
// match (AND).
type ToolMatch struct {
	Args  map[string]PatternSet `yaml:"args"`
	Facts map[string]PatternSet `yaml:"facts"`
}

// Match lists tool-name patterns; a rule matches when any entry matches.
type Match struct {
	Tools map[string]ToolMatch `yaml:"tools"`
}

// Rule maps a match to a tier. Tier is a pointer because the zero Tier is the
// permissive Tier0: a missing tier must be detectable. Load rejects rules
// without one; build values in Go with ToolRule.
type Rule struct {
	Name     string `yaml:"name"`
	Tier     *Tier  `yaml:"tier"`
	Match    Match  `yaml:"match"`
	FourEyes *bool  `yaml:"four_eyes"`
	// Remember false keeps remembered approvals from answering this rule.
	Remember *bool `yaml:"remember"`

	tools []compiledTool
}

type namedSet struct {
	name string
	set  PatternSet
}

type compiledTool struct {
	name        Pattern
	args, facts []namedSet
}

// ToolRule builds a compiled rule that matches a tool name and nothing else.
// It panics on an invalid regular expression and is meant for tests and
// embedding, not for configuration files.
func ToolRule(toolRegex string, tier Tier) Rule {
	r := Rule{Tier: new(tier), Match: Match{Tools: map[string]ToolMatch{toolRegex: {}}}}
	if err := r.compile("rule"); err != nil {
		panic(err)
	}
	return r
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func compileSets(where string, in map[string]PatternSet, checkName func(string) error) ([]namedSet, error) {
	var out []namedSet
	for _, name := range sortedKeys(in) {
		if err := checkName(name); err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		// yaml.v3 never calls UnmarshalYAML for a null value, so `branch: ~`
		// arrives here as an empty set.
		if len(in[name]) == 0 {
			return nil, fmt.Errorf("%s: %s needs at least one pattern", where, name)
		}
		out = append(out, namedSet{name, in[name]})
	}
	return out, nil
}

func (r *Rule) compile(where string) error {
	if r.Tier == nil {
		return fmt.Errorf("%s: tier is required", where)
	}
	if len(r.Match.Tools) == 0 {
		return fmt.Errorf("%s: match.tools needs at least one entry", where)
	}
	r.tools = nil
	for _, tn := range sortedKeys(r.Match.Tools) {
		p, err := CompilePattern(tn)
		if err != nil {
			return fmt.Errorf("%s: tool pattern: %w", where, err)
		}
		tm := r.Match.Tools[tn]
		ct := compiledTool{name: p}
		at := fmt.Sprintf("%s (%s)", where, tn)
		if ct.args, err = compileSets(at, tm.Args, func(n string) error {
			if !validArgName(n) {
				return fmt.Errorf("an argument name must be 1 to %d bytes of printable ASCII", maxArgNameLen)
			}
			return nil
		}); err != nil {
			return err
		}
		if ct.facts, err = compileSets(at, tm.Facts, func(n string) error {
			if !factNames[n] {
				return fmt.Errorf("unknown fact %q (known: %s)", n, strings.Join(sortedKeys(factNames), ", "))
			}
			return nil
		}); err != nil {
			return err
		}
		r.tools = append(r.tools, ct)
	}
	if r.FourEyes != nil && !slices.ContainsFunc(r.tools, func(t compiledTool) bool { return t.name.Match("pr_merge") }) {
		return fmt.Errorf("%s: four_eyes only applies to pr_merge, but no tool pattern matches it", where)
	}
	return nil
}

// checkArgCase rejects argument names that differ only in case. Evaluate denies
// a proxied call whose argument name is a case variant of any rule's argument
// name, so of two such names one would make the other's rules unreachable.
func checkArgCase(rules []Rule) error {
	spelled := map[string]string{}
	for i, r := range rules {
		for _, t := range r.tools {
			for _, s := range t.args {
				low := strings.ToLower(s.name)
				if prev, ok := spelled[low]; ok && prev != s.name {
					return fmt.Errorf("rule %d (%s): argument names %q and %q differ only in case", i, t.name, prev, s.name)
				}
				spelled[low] = s.name
			}
		}
	}
	return nil
}

func (r Rule) label(i int) string {
	if r.Name != "" {
		return r.Name
	}
	return fmt.Sprintf("rule %d", i)
}

// fact returns a fact of a. profile, session_host and sandboxed are always known; a proxied MCP
// call has no repository, so every gathered fact is unknown for it.
func (a Action) fact(name string) (string, bool) {
	switch name {
	case "profile":
		return a.Profile, true
	case "session_host":
		return a.SessionHost, true
	case "sandboxed":
		return strconv.FormatBool(!a.Unsandboxed), true
	}
	if a.Facts == nil || IsMCPTool(a.Tool) {
		return "", false
	}
	return a.Facts(name)
}

// matches checks the tool name, then the args, then the facts, so a fact is
// only gathered when everything cheaper already matched. It returns the facts
// it consulted; an unknown fact it consulted is passed to unknown.
func (t compiledTool) matches(a Action, unknown func(string)) (map[string]string, bool) {
	if !t.name.Match(a.Tool) {
		return nil, false
	}
	for _, s := range t.args {
		// Exact-case lookup: a case-sensitive upstream does not see "MODE" as "mode".
		if v, ok := a.Args[s.name]; !ok || !s.set.Match(v) {
			return nil, false
		}
	}
	var used map[string]string
	for _, s := range t.facts {
		v, ok := a.fact(s.name)
		if !ok {
			unknown(s.name)
			return nil, false
		}
		if !s.set.Match(v) {
			return nil, false
		}
		if used == nil {
			used = map[string]string{}
		}
		used[s.name] = v
	}
	return used, true
}

// IsMCPTool reports whether tool names a proxied MCP tool.
func IsMCPTool(tool string) bool { return strings.HasPrefix(tool, "mcp:") }

// hasCaseVariantArg reports whether a call argument equals, under
// strings.EqualFold but not byte for byte, an argument name used by a rule.
func hasCaseVariantArg(rules []Rule, args map[string]string) bool {
	for k := range args {
		for _, r := range rules {
			for _, t := range r.tools {
				for _, s := range t.args {
					if k != s.name && strings.EqualFold(k, s.name) {
						return true
					}
				}
			}
		}
	}
	return false
}

func (c *Config) gitDefault() Tier {
	if c.Default == nil {
		return Deny
	}
	return *c.Default
}

func (c *Config) mcpDefault() Tier {
	if c.MCPDefault == nil {
		return Tier2
	}
	return *c.MCPDefault
}

func (c *Config) fourEyesDefault() bool { return c.FourEyes == nil || *c.FourEyes }

// ProtectedByName is the fallback for the protected fact when the forge cannot
// answer: the branch matches one of protected_fallback (default main, master).
// A malformed pattern fails closed: the branch is protected.
func (c *Config) ProtectedByName(branch string) bool {
	pats := c.ProtectedFallback
	if len(pats) == 0 {
		pats = []string{"main", "master"}
	}
	for _, p := range pats {
		if ok, err := path.Match(p, branch); err != nil || ok {
			return true
		}
	}
	return false
}

// Evaluate returns the decision of the first matching rule. No match is the
// default tier of the tool family. A call to a proxied MCP tool whose argument
// name differs only in case from a policy argument name is denied before any
// rule can match.
func (c *Config) Evaluate(a Action) Decision {
	var unknown []string
	note := func(name string) {
		if !slices.Contains(unknown, name) {
			unknown = append(unknown, name)
		}
	}
	d := c.applyRemembered(a, c.evaluate(a, note))
	slices.Sort(unknown)
	d.Unknown = unknown
	return d
}

func (c *Config) evaluate(a Action, unknown func(string)) Decision {
	mcp := IsMCPTool(a.Tool)
	if mcp && hasCaseVariantArg(c.Rules, a.Args) {
		return Decision{Tier: Deny, Rule: "case-variant argument", Reason: "argument key differs in case from a policy argument name"}
	}
	for i, r := range c.Rules {
		for _, t := range r.tools {
			used, ok := t.matches(a, unknown)
			if !ok {
				continue
			}
			label := r.label(i)
			if r.Tier == nil {
				return Decision{Tier: Deny, Rule: label, Reason: label + " has no tier"}
			}
			four := c.fourEyesDefault()
			if r.FourEyes != nil {
				four = *r.FourEyes
			}
			return Decision{Tier: *r.Tier, Rule: label, Reason: "matched " + label, FourEyes: four, Facts: used, AskedBy: r.Fingerprint(), Rememberable: r.Remember == nil || *r.Remember}
		}
	}
	if mcp {
		return Decision{Tier: c.mcpDefault(), Rule: "mcp_default", Reason: "no rule matches " + a.Tool + "; mcp_default", FourEyes: c.fourEyesDefault(), AskedBy: "mcp_default", Rememberable: true}
	}
	return Decision{Tier: c.gitDefault(), Rule: "default", Reason: "no policy rule matches " + a.Tool + "; default", FourEyes: c.fourEyesDefault(), AskedBy: "default", Rememberable: true}
}

// MCPHidden reports whether a tool is left out of tools/list. It only decides
// what tools/list shows: the first rule with a tool entry that matches the name
// and has no args and no facts decides (deny hides). Entries with conditions
// are skipped because their outcome depends on the call. With no such rule
// mcp_default decides. Evaluate stays the authority for any call.
func (c *Config) MCPHidden(server, tool string) bool {
	name := "mcp:" + server + "/" + tool
	for _, r := range c.Rules {
		for _, t := range r.tools {
			if len(t.args) == 0 && len(t.facts) == 0 && t.name.Match(name) && r.Tier != nil {
				return *r.Tier == Deny
			}
		}
	}
	return c.mcpDefault() == Deny
}

// ToolPatterns returns the rule's tool-name patterns in a stable order.
func (r Rule) ToolPatterns() []Pattern {
	out := make([]Pattern, len(r.tools))
	for i, t := range r.tools {
		out[i] = t.name
	}
	return out
}
