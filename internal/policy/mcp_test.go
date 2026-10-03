package policy

import (
	"testing"
)

func tp(t Tier) *Tier { return &t }

func cfgWith(srv string, s MCPServer) *Config {
	return &Config{MCP: map[string]MCPServer{srv: s}}
}

func TestEvaluateMCP(t *testing.T) {
	ha := MCPServer{
		Default: nil,
		Rules: []MCPRule{
			{Tool: "ha_get_*", Tier: tp(Tier0)},
			{Tool: "ha_call_service", Args: map[string][]string{"domain": {"light", "switch"}}, Tier: tp(Tier1)},
			{Tool: "ha_restart", Tier: tp(Deny)},
		},
	}
	c := cfgWith("home-assistant", ha)
	cases := []struct {
		name string
		a    Action
		want Tier
	}{
		{"glob tool", Action{Server: "home-assistant", Tool: "ha_get_state"}, Tier0},
		{"arg match", Action{Server: "home-assistant", Tool: "ha_call_service", Args: map[string]string{"domain": "light"}}, Tier1},
		{"arg other value", Action{Server: "home-assistant", Tool: "ha_call_service", Args: map[string]string{"domain": "lock"}}, Tier2},
		{"arg missing", Action{Server: "home-assistant", Tool: "ha_call_service"}, Tier2},
		{"deny", Action{Server: "home-assistant", Tool: "ha_restart"}, Deny},
		{"unmatched tool defaults to 2", Action{Server: "home-assistant", Tool: "ha_unknown"}, Tier2},
		{"server without policy defaults to 2", Action{Server: "other", Tool: "x"}, Tier2},
	}
	for _, tc := range cases {
		if got := c.Evaluate(tc.a).Tier; got != tc.want {
			t.Errorf("%s: tier = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestEvaluateMCPServerDefault(t *testing.T) {
	c := cfgWith("m", MCPServer{Default: tp(Tier1), Rules: []MCPRule{{Tool: "danger", Tier: tp(Tier2)}}})
	if got := c.Evaluate(Action{Server: "m", Tool: "anything"}).Tier; got != Tier1 {
		t.Fatalf("default tier = %v", got)
	}
	if got := c.Evaluate(Action{Server: "m", Tool: "danger"}).Tier; got != Tier2 {
		t.Fatalf("rule tier = %v", got)
	}
}

func TestMCPRuleArgFallThroughNeverLowers(t *testing.T) {
	// A rule that names an argument must not match when the argument is absent
	// from the scalar set (missing, object, array or null), so the call falls
	// through to the default instead of a lower tier.
	c := cfgWith("m", MCPServer{Rules: []MCPRule{
		{Tool: "t", Args: map[string][]string{"mode": {"safe"}}, Tier: tp(Tier0)},
	}})
	args, err := ScalarArgs([]byte(`{"mode":{"x":1},"other":"safe"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Evaluate(Action{Server: "m", Tool: "t", Args: args}).Tier; got != Tier2 {
		t.Fatalf("object-valued arg lowered the tier to %v", got)
	}
}

func TestScalarArgs(t *testing.T) {
	got, err := ScalarArgs([]byte(`{"s":"a b","n":12,"f":1.5,"b":true,"z":null,"o":{"k":1},"a":[1]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"s": "a b", "n": "12", "f": "1.5", "b": "true"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s = %q, want %q", k, got[k], v)
		}
	}
	if got, err := ScalarArgs(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty input = %v, %v", got, err)
	}
	for _, bad := range []string{`[1]`, `"x"`, `{`} {
		if _, err := ScalarArgs([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestGlobMatch(t *testing.T) {
	cases := []struct {
		p, s string
		want bool
	}{
		{"*", "", true}, {"*", "anything/with/slash", true}, {"a*", "abc", true}, {"a*", "b", false},
		{"*c", "abc", true}, {"a*c", "abbbc", true}, {"a?c", "abc", true}, {"a?c", "ac", false},
		{"light", "light", true}, {"light", "lights", false}, {"*.turn_on", "light.turn_on", true},
		{"a*b*c", "aXbYc", true}, {"a*b*c", "aXbY", false}, {"é?", "éx", true},
	}
	for _, c := range cases {
		if got := globMatch(c.p, c.s); got != c.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", c.p, c.s, got, c.want)
		}
	}
}

func TestMCPHidden(t *testing.T) {
	c := cfgWith("m", MCPServer{Rules: []MCPRule{
		{Tool: "secret_*", Tier: tp(Deny)},
		{Tool: "mixed", Args: map[string][]string{"a": {"x"}}, Tier: tp(Deny)},
		{Tool: "open", Tier: tp(Tier0)},
	}})
	for tool, want := range map[string]bool{
		"secret_a": true,  // unconditional deny
		"mixed":    false, // only an argument-conditional deny: stay visible
		"open":     false,
		"other":    false, // default tier 2
	} {
		if got := c.MCPHidden("m", tool); got != want {
			t.Errorf("MCPHidden(%q) = %v, want %v", tool, got, want)
		}
	}
	d := cfgWith("m", MCPServer{Default: tp(Deny)})
	if !d.MCPHidden("m", "anything") {
		t.Error("default deny must hide unmatched tools")
	}
}

func TestMCPConfigLoadValidation(t *testing.T) {
	ok := "mcp:\n  home-assistant:\n    default: 2\n    rules:\n      - tool: ha_get_*\n        tier: 0\n      - tool: ha_call_service\n        args:\n          domain: [light, switch]\n        tier: 1\n"
	cfg := load(t, header+goodRemotes+ok)
	ha := cfg.MCP["home-assistant"]
	if len(ha.Rules) != 2 || ha.Default == nil || *ha.Default != Tier2 || len(ha.Rules[1].Args["domain"]) != 2 {
		t.Fatalf("parsed mcp section = %+v", ha)
	}
	for _, tc := range []struct{ name, yaml, want string }{
		{"invalid server name", "mcp:\n  Bad Name:\n    rules: []\n", "server name"},
		{"missing tier", "mcp:\n  a:\n    rules:\n      - tool: x\n", "tier is required"},
		{"missing tool", "mcp:\n  a:\n    rules:\n      - tier: 0\n", "tool is required"},
		{"bad glob char", "mcp:\n  a:\n    rules:\n      - tool: 'x[1]'\n        tier: 0\n", "tool pattern"},
		{"empty arg globs", "mcp:\n  a:\n    rules:\n      - tool: x\n        args:\n          k: []\n        tier: 0\n", "at least one pattern"},
		{"bad arg glob", "mcp:\n  a:\n    rules:\n      - tool: x\n        args:\n          k: ['a\\b']\n        tier: 0\n", "pattern"},
		{"empty arg name", "mcp:\n  a:\n    rules:\n      - tool: x\n        args:\n          '': [a]\n        tier: 0\n", "argument name"},
		{"quoted tier", "mcp:\n  a:\n    rules:\n      - tool: x\n        tier: '0'\n", "tier must be"},
		{"unknown key in rule", "mcp:\n  a:\n    rules:\n      - tool: x\n        tier: 0\n        match: {}\n", "match"},
		{"quoted default", "mcp:\n  a:\n    default: '1'\n", "tier must be"},
	} {
		t.Run(tc.name, func(t *testing.T) { loadErr(t, header+goodRemotes+tc.yaml, tc.want) })
	}
}
