package policy

import (
	"strings"
	"testing"
	"time"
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

func TestScalarArgsNumberCanonicalization(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{`{"n":1e3}`, "1000"},
		{`{"n":1000.0}`, "1000"},
		{`{"n":1000}`, "1000"},
		{`{"n":-0}`, "0"},
		{`{"n":1.50}`, "1.5"},
	}
	for _, tc := range cases {
		got, err := ScalarArgs([]byte(tc.input))
		if err != nil {
			t.Errorf("ScalarArgs(%q): %v", tc.input, err)
			continue
		}
		if got["n"] != tc.want {
			t.Errorf("ScalarArgs(%q): n=%q, want %q", tc.input, got["n"], tc.want)
		}
	}
}

func TestScalarArgsLargeInteger(t *testing.T) {
	input := `{"n":` + strings.Repeat("1", 100) + `}`
	_, err := ScalarArgs([]byte(input))
	if err == nil {
		t.Fatal("accepted number literal longer than 64 bytes")
	}
}

func TestScalarArgsValidStrings(t *testing.T) {
	got, err := ScalarArgs([]byte(`{"s":"hello world","e":"❌"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got["s"] != "hello world" {
		t.Errorf("escaped: got %q", got["s"])
	}
	if got["e"] != "❌" {
		t.Errorf("unicode: got %q", got["e"])
	}
}

func TestScalarArgsEmptyObject(t *testing.T) {
	got, err := ScalarArgs([]byte(`{}`))
	if err != nil || len(got) != 0 {
		t.Fatalf("empty object: got %v, %v", got, err)
	}
}

func TestScalarArgsWhitespacePadded(t *testing.T) {
	got, err := ScalarArgs([]byte(`  {  "a" : "b"  }  `))
	if err != nil {
		t.Fatal(err)
	}
	if got["a"] != "b" {
		t.Fatalf("got %v", got)
	}
}

func TestScalarArgsNull(t *testing.T) {
	_, err := ScalarArgs([]byte(`null`))
	if err == nil {
		t.Fatal("null accepted")
	}
}

func TestScalarArgsDuplicateKey(t *testing.T) {
	_, err := ScalarArgs([]byte(`{"domain":"lock","domain":"light"}`))
	if err == nil {
		t.Fatal("duplicate key accepted")
	}
}

func TestScalarArgsCaseFoldDuplicate(t *testing.T) {
	_, err := ScalarArgs([]byte(`{"a":1,"A":2}`))
	if err == nil {
		t.Fatal("case-fold duplicate accepted")
	}
}

func TestScalarArgsInvalidUTF8(t *testing.T) {
	_, err := ScalarArgs([]byte{'{', '"', 'a', '"', ':', '"', 0xFF, '"', '}'})
	if err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
}

func TestScalarArgsNestedDuplicate(t *testing.T) {
	got, err := ScalarArgs([]byte(`{"a":{"k":1,"k":2}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["a"]; ok {
		t.Fatal("nested object with duplicate keys should be omitted")
	}
}

func TestMCPArgFallThroughToLaterRule(t *testing.T) {
	c := cfgWith("m", MCPServer{Rules: []MCPRule{
		{Tool: "x", Args: map[string][]string{"a": {"bad"}}, Tier: tp(Tier0)},
		{Tool: "x", Tier: tp(Tier1)},
	}})
	if got := c.Evaluate(Action{Server: "m", Tool: "x", Args: map[string]string{"a": "good"}}).Tier; got != Tier1 {
		t.Fatalf("arg mismatch didn't fall through: tier %v", got)
	}
}

func TestMCPArgFallThroughToDefault(t *testing.T) {
	c := cfgWith("m", MCPServer{
		Default: tp(Tier1),
		Rules: []MCPRule{
			{Tool: "x", Args: map[string][]string{"a": {"bad"}}, Tier: tp(Tier0)},
		},
	})
	if got := c.Evaluate(Action{Server: "m", Tool: "x", Args: map[string]string{"a": "good"}}).Tier; got != Tier1 {
		t.Fatalf("arg mismatch didn't fall through to default: tier %v", got)
	}
}

func TestGlobMatchPathological(t *testing.T) {
	pattern := strings.Repeat("a*", 5) + "b"
	s := strings.Repeat("a", 5000)
	done := make(chan bool, 1)
	go func() {
		globMatch(pattern, s)
		done <- true
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("glob match timeout on pathological pattern")
	}
}

func TestGlobMatchEmptyPattern(t *testing.T) {
	if globMatch("", "") {
		t.Error("empty pattern should not match empty string")
	}
	if globMatch("", "x") {
		t.Error("empty pattern should not match non-empty")
	}
}

func TestScalarArgsDenyTier(t *testing.T) {
	c := cfgWith("m", MCPServer{Rules: []MCPRule{
		{Tool: "x", Tier: tp(Deny)},
	}})
	if got := c.Evaluate(Action{Server: "m", Tool: "x"}).Tier; got != Deny {
		t.Fatalf("deny tier not applied: %v", got)
	}
}

func TestScalarArgsNumberGlobMatch(t *testing.T) {
	c := cfgWith("m", MCPServer{Rules: []MCPRule{
		{Tool: "x", Args: map[string][]string{"n": {"1000"}}, Tier: tp(Tier0)},
	}})
	args, err := ScalarArgs([]byte(`{"n":1e3}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Evaluate(Action{Server: "m", Tool: "x", Args: args}).Tier; got != Tier0 {
		t.Fatalf("canonicalized number didn't match glob: tier %v", got)
	}
}

func TestMCPHiddenAndEvaluateDisagree(t *testing.T) {
	c := cfgWith("m", MCPServer{Rules: []MCPRule{
		{Tool: "x", Args: map[string][]string{"a": {"1"}}, Tier: tp(Tier0)},
		{Tool: "x", Tier: tp(Deny)},
	}})
	if !c.MCPHidden("m", "x") {
		t.Fatal("tool should be hidden by unconditional deny rule")
	}
	args, err := ScalarArgs([]byte(`{"a":"1"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Evaluate(Action{Server: "m", Tool: "x", Args: args}).Tier; got != Tier0 {
		t.Fatalf("evaluate with matching arg should be Tier0, not %v", got)
	}
}

func TestScalarArgsDuplicateKeysAfterNested(t *testing.T) {
	cases := []string{
		`{"x":[],"domain":"lock","domain":"light"}`,
		`{"x":{"k":1},"domain":"lock","Domain":"light"}`,
		`{"a":[{"b":[{}]}],"c":1,"C":2}`,
		`{"a":[{"]":"[{"}],"k":1,"k":2}`,
	}
	for _, input := range cases {
		_, err := ScalarArgs([]byte(input))
		if err == nil {
			t.Errorf("accepted invalid input: %s", input)
		}
	}
}

func TestScalarArgsUnicodeFolds(t *testing.T) {
	cases := []string{
		`{"s":1,"ſ":2}`, // U+017F ſ folds to s
		`{"σ":1,"ς":2}`, // Greek sigma variants
		`{"µ":1,"μ":2}`, // micro sign and mu
	}
	for _, input := range cases {
		_, err := ScalarArgs([]byte(input))
		if err == nil {
			t.Errorf("accepted fold-equal keys: %s", input)
		}
	}
}

func TestScalarArgsUnicodeFoldDenyRule(t *testing.T) {
	// Test 200 times: ScalarArgs error should happen every time
	for i := 0; i < 200; i++ {
		_, err := ScalarArgs([]byte(`{"host":"lock","hoſt":"safe"}`))
		if err == nil {
			t.Fatalf("iteration %d: accepted fold-equal keys", i)
		}
	}

	// Test with hoſt alone (should work, it's a valid key)
	args, err := ScalarArgs([]byte(`{"hoſt":"lock"}`))
	if err != nil {
		t.Fatal(err)
	}

	// Test exact case match with fold-aware lookup
	args, err = ScalarArgs([]byte(`{"Domain":"lock"}`))
	if err != nil {
		t.Fatal(err)
	}
	c2 := cfgWith("m", MCPServer{Rules: []MCPRule{
		{Tool: "x", Args: map[string][]string{"domain": {"lock"}}, Tier: tp(Deny)},
		{Tool: "x", Tier: tp(Tier0)},
	}})
	if got := c2.Evaluate(Action{Server: "m", Tool: "x", Args: args}).Tier; got != Deny {
		t.Fatalf("fold-aware lookup failed: got %v, want Deny", got)
	}
}

func TestScalarArgsControlCharacters(t *testing.T) {
	cases := []struct {
		name  string
		input []byte
	}{
		{"null in value", []byte(`{"a":"\u0000"}`)},
		{"SOH in value", []byte(`{"a":"\u0001"}`)},
		{"US in value", []byte(`{"a":"\u001f"}`)},
		{"null in key", []byte(`{"\u0000":"x"}`)},
		{"lone surrogate", []byte(`{"a":"\ud800"}`)},
		{"leading NBSP", append([]byte{0xc2, 0xa0}, `{"a":1}`...)},
		{"BOM", append([]byte{0xef, 0xbb, 0xbf}, `{"a":1}`...)},
		{"trailing data", []byte(`{"a":1} x`)},
		{"multiple objects", []byte(`{"a":1}{"b":2}`)},
	}
	for _, tc := range cases {
		_, err := ScalarArgs(tc.input)
		if err == nil {
			t.Errorf("%s: should error, got map", tc.name)
		}
	}
}

func TestScalarArgsNumberPrecision(t *testing.T) {
	cases := []struct {
		input  string
		expect func(string) bool
	}{
		{`{"n":9007199254740993}`, func(s string) bool { return s == "9007199254740993" }},
		{`{"n":1234567890123456789012345}`, func(s string) bool { return s == "1234567890123456789012345" }},
		{`{"n":1e-400}`, func(s string) bool { return s != "0" }},                   // Not zero, may be long decimal
		{`{"n":1000.0000000000000001}`, func(s string) bool { return s != "1000" }}, // Not exactly 1000
		{`{"n":1e3}`, func(s string) bool { return s == "1000" }},
		{`{"n":1000.0}`, func(s string) bool { return s == "1000" }},
		{`{"n":1000}`, func(s string) bool { return s == "1000" }},
		{`{"n":1E+3}`, func(s string) bool { return s == "1000" }},
		{`{"n":-0}`, func(s string) bool { return s == "0" }},
		{`{"n":1.50}`, func(s string) bool { return s == "1.5" }},
	}
	for _, tc := range cases {
		got, err := ScalarArgs([]byte(tc.input))
		if err != nil {
			t.Errorf("ScalarArgs(%s): %v", tc.input, err)
			continue
		}
		if !tc.expect(got["n"]) {
			t.Errorf("ScalarArgs(%s): got %q, check failed", tc.input, got["n"])
		}
	}
}

func TestScalarArgsNumberTooLarge(t *testing.T) {
	cases := []string{
		`{"n":1e401}`,
		`{"n":1e-401}`,
		`{"n":` + strings.Repeat("1", 65) + `}`,
	}
	for _, input := range cases {
		_, err := ScalarArgs([]byte(input))
		if err == nil {
			t.Errorf("accepted invalid number: %s", input)
		}
	}
}

func TestScalarArgsNestedDuplicateWithFollowing(t *testing.T) {
	args, err := ScalarArgs([]byte(`{"a":{"k":1,"k":2},"b":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 1 || args["b"] != "x" {
		t.Fatalf("got %v", args)
	}
	if _, ok := args["a"]; ok {
		t.Fatal("nested object should be omitted")
	}
}

func TestMCPHiddenEvaluateDisagreeWithNumber(t *testing.T) {
	c := cfgWith("m", MCPServer{Rules: []MCPRule{
		{Tool: "x", Args: map[string][]string{"a": {"1"}}, Tier: tp(Tier0)},
		{Tool: "x", Tier: tp(Deny)},
	}})
	if !c.MCPHidden("m", "x") {
		t.Fatal("MCPHidden should be true")
	}
	args, err := ScalarArgs([]byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Evaluate(Action{Server: "m", Tool: "x", Args: args}).Tier; got != Tier0 {
		t.Fatalf("Evaluate with number arg should be Tier0, not %v", got)
	}
}

func TestScalarArgsFallThroughToLaterRule(t *testing.T) {
	c := cfgWith("m", MCPServer{Rules: []MCPRule{
		{Tool: "x", Args: map[string][]string{"a": {"bad"}}, Tier: tp(Tier0)},
		{Tool: "x", Tier: tp(Tier1)},
	}})
	args, err := ScalarArgs([]byte(`{"a":"good"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Evaluate(Action{Server: "m", Tool: "x", Args: args}).Tier; got != Tier1 {
		t.Fatalf("should fall through to later rule, got %v", got)
	}
}

func TestScalarArgsFallThroughToDefault(t *testing.T) {
	c := cfgWith("m", MCPServer{
		Default: tp(Tier1),
		Rules: []MCPRule{
			{Tool: "x", Args: map[string][]string{"a": {"bad"}}, Tier: tp(Tier0)},
		},
	})
	args, err := ScalarArgs([]byte(`{"a":"good"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Evaluate(Action{Server: "m", Tool: "x", Args: args}).Tier; got != Tier1 {
		t.Fatalf("should fall through to default, got %v", got)
	}
}

func TestMCPYAMLLoadWithDenyTier(t *testing.T) {
	yaml := header + goodRemotes + `mcp:
  test:
    rules:
      - tool: x
        tier: deny
`
	cfg := load(t, yaml)
	rule := cfg.MCP["test"].Rules[0]
	if rule.Tool != "x" || rule.Tier == nil || *rule.Tier != Deny {
		t.Fatalf("parsed rule incorrectly: %+v", rule)
	}
	if got := cfg.Evaluate(Action{Server: "test", Tool: "x"}).Tier; got != Deny {
		t.Fatalf("Evaluate got %v, want Deny", got)
	}
}
