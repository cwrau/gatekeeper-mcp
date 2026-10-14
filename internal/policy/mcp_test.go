package policy

import (
	"errors"
	"maps"
	"strings"
	"testing"
)

// mcpCfg loads a config whose rules section is rules (v2 YAML list items);
// extra is top-level YAML placed before it (e.g. "mcp_default: deny\n").
func mcpCfg(t *testing.T, extra, rules string) *Config {
	t.Helper()
	return load(t, header+v2+extra+"rules:\n"+rules)
}

// mcpRule is one rule for a single proxied tool pattern; args is a YAML flow
// mapping of argument patterns or "".
func mcpRule(tool, tier, args string) string {
	r := "  - tier: " + tier + "\n    match:\n      tools:\n        '" + tool + "':"
	if args == "" {
		return r + " {}\n"
	}
	return r + "\n          args: " + args + "\n"
}

// mustScalarArgs parses raw and fails the test on an error.
func mustScalarArgs(t *testing.T, raw string) map[string]string {
	t.Helper()
	got, err := ScalarArgs([]byte(raw))
	if err != nil {
		t.Fatalf("ScalarArgs(%q): %v", raw, err)
	}
	return got
}

// wantArgs asserts ScalarArgs(raw) succeeds with exactly want.
func wantArgs(t *testing.T, raw string, want map[string]string) {
	t.Helper()
	got, err := ScalarArgs([]byte(raw))
	if err != nil {
		t.Errorf("ScalarArgs(%q): unexpected error %v", raw, err)
		return
	}
	if !maps.Equal(got, want) {
		t.Errorf("ScalarArgs(%q) = %v, want %v", raw, got, want)
	}
}

// wantArgsErr asserts ScalarArgs(raw) fails with the sentinel want.
func wantArgsErr(t *testing.T, raw []byte, want error) {
	t.Helper()
	got, err := ScalarArgs(raw)
	if !errors.Is(err, want) {
		t.Errorf("ScalarArgs(%q) = %v, %v; want error %q", raw, got, err, want)
	}
}

func TestEvaluateMCP(t *testing.T) {
	c := mcpCfg(t, "",
		mcpRule("mcp:home-assistant/ha_get_.*", "0", "")+
			mcpRule("mcp:home-assistant/ha_call_service", "1", "{domain: [light, switch]}")+
			mcpRule("mcp:home-assistant/ha_restart", "deny", ""))
	cases := []struct {
		name string
		a    Action
		want Tier
	}{
		{"regex tool", Action{Tool: "mcp:home-assistant/ha_get_state"}, Tier0},
		{"arg match", Action{Tool: "mcp:home-assistant/ha_call_service", Args: map[string]string{"domain": "light"}}, Tier1},
		{"arg other value", Action{Tool: "mcp:home-assistant/ha_call_service", Args: map[string]string{"domain": "lock"}}, Tier2},
		{"arg missing", Action{Tool: "mcp:home-assistant/ha_call_service"}, Tier2},
		{"deny", Action{Tool: "mcp:home-assistant/ha_restart"}, Deny},
		{"unmatched tool defaults to 2", Action{Tool: "mcp:home-assistant/ha_unknown"}, Tier2},
		{"server without policy defaults to 2", Action{Tool: "mcp:other/x"}, Tier2},
	}
	for _, tc := range cases {
		if got := c.Evaluate(tc.a).Tier; got != tc.want {
			t.Errorf("%s: tier = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The per-server default of the old mcp section is a trailing catch-all rule
// for the server in v2.
func TestEvaluateMCPServerDefault(t *testing.T) {
	c := mcpCfg(t, "", mcpRule("mcp:m/danger", "2", "")+mcpRule("mcp:m/.*", "1", ""))
	if got := c.Evaluate(Action{Tool: "mcp:m/anything"}).Tier; got != Tier1 {
		t.Fatalf("default tier = %v", got)
	}
	if got := c.Evaluate(Action{Tool: "mcp:m/danger"}).Tier; got != Tier2 {
		t.Fatalf("rule tier = %v", got)
	}
	if got := c.Evaluate(Action{Tool: "mcp:n/anything"}).Tier; got != Tier2 {
		t.Fatalf("another server = %v, want mcp_default 2", got)
	}
}

// A rule naming an argument must not match when the argument is not a scalar
// (object, array, null) or is missing or has another value: the call falls
// through to the next rule, or to the default, never to the rule's tier.
func TestMCPArgFallThrough(t *testing.T) {
	inputs := []string{
		`{"mode":{"x":1},"other":"safe"}`,
		`{"mode":["safe"]}`,
		`{"mode":null}`,
		`{"other":"safe"}`,
		`{"mode":"unsafe"}`,
	}
	conditional := mcpRule("mcp:m/t", "0", "{mode: safe}")
	laterRule := mcpCfg(t, "", conditional+mcpRule("mcp:m/t", "1", ""))
	defaultOnly := mcpCfg(t, "", conditional)
	serverDefault := mcpCfg(t, "mcp_default: deny\n", conditional)
	for _, in := range inputs {
		args := mustScalarArgs(t, in)
		if got := laterRule.Evaluate(Action{Tool: "mcp:m/t", Args: args}).Tier; got != Tier1 {
			t.Errorf("%s: later rule: tier %v, want 1", in, got)
		}
		if got := defaultOnly.Evaluate(Action{Tool: "mcp:m/t", Args: args}).Tier; got != Tier2 {
			t.Errorf("%s: unset default: tier %v, want 2", in, got)
		}
		if got := serverDefault.Evaluate(Action{Tool: "mcp:m/t", Args: args}).Tier; got != Deny {
			t.Errorf("%s: mcp_default deny: tier %v, want deny", in, got)
		}
	}
	// The matching scalar still reaches the conditional rule.
	if got := laterRule.Evaluate(Action{Tool: "mcp:m/t", Args: mustScalarArgs(t, `{"mode":"safe"}`)}).Tier; got != Tier0 {
		t.Errorf("matching scalar: tier %v, want 0", got)
	}
}

func TestMCPHiddenByRules(t *testing.T) {
	c := mcpCfg(t, "",
		mcpRule("mcp:m/secret_.*", "deny", "")+
			mcpRule("mcp:m/mixed", "deny", "{a: x}")+
			mcpRule("mcp:m/open", "0", ""))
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
	d := mcpCfg(t, "mcp_default: deny\n", mcpRule("mcp:other/x", "0", ""))
	if !d.MCPHidden("m", "anything") {
		t.Error("mcp_default deny must hide unmatched tools")
	}
	// A rule with a fact condition depends on the call as well.
	f := mcpCfg(t, "", "  - tier: deny\n    match:\n      tools:\n        'mcp:m/x':\n          facts: {profile: strict}\n")
	if f.MCPHidden("m", "x") {
		t.Error("a fact-conditional deny must not hide the tool")
	}
}

// MCPHidden only looks at unconditional rules; Evaluate stays the authority
// for a concrete call.
func TestMCPHiddenPinned(t *testing.T) {
	c := mcpCfg(t, "", mcpRule("mcp:m/x", "0", "{a: 1}")+mcpRule("mcp:m/x", "deny", ""))
	if !c.MCPHidden("m", "x") {
		t.Fatal("MCPHidden(x) = false, want true")
	}
	for _, in := range []string{`{"a":1}`, `{"a":"1"}`, `{"a":1.0}`, `{"a":1e0}`} {
		args := mustScalarArgs(t, in)
		if got := c.Evaluate(Action{Tool: "mcp:m/x", Args: args}).Tier; got != Tier0 {
			t.Errorf("Evaluate(%s) = %v, want 0", in, got)
		}
	}
	if got := c.Evaluate(Action{Tool: "mcp:m/x"}).Tier; got != Deny {
		t.Errorf("Evaluate without args = %v, want deny", got)
	}
}

func TestMCPConfigLoadValidation(t *testing.T) {
	cfg := mcpCfg(t, "mcp_default: 2\n",
		mcpRule("mcp:home-assistant/ha_get_.*", "0", "")+mcpRule("mcp:home-assistant/ha_call_service", "1", "{domain: [light, switch]}"))
	if len(cfg.Rules) != 2 || cfg.MCPDefault == nil || *cfg.MCPDefault != Tier2 ||
		len(cfg.Rules[1].Match.Tools["mcp:home-assistant/ha_call_service"].Args["domain"]) != 2 {
		t.Fatalf("parsed rules = %+v", cfg.Rules)
	}
	for _, tc := range []struct{ name, yaml, want string }{
		{"missing tier", "  - match:\n      tools:\n        'mcp:a/x': {}\n", "tier is required"},
		{"missing tools", "  - tier: 0\n", "match.tools"},
		{"bad tool pattern", mcpRule("mcp:a/x[1", "0", ""), "tool pattern"},
		{"empty arg patterns", mcpRule("mcp:a/x", "0", "{k: []}"), "at least one pattern"},
		{"null arg pattern", mcpRule("mcp:a/x", "0", "{k: ~}"), "at least one pattern"},
		{"bad arg pattern", mcpRule("mcp:a/x", "0", "{k: ['a(']}"), "invalid pattern"},
		{"empty arg name", mcpRule("mcp:a/x", "0", "{'': [a]}"), "argument name"},
		{"arg name with a control character", mcpRule("mcp:a/x", "0", "{\"k\\tx\": [a]}"), "printable ASCII"},
		{"arg name with DEL", mcpRule("mcp:a/x", "0", "{\"k\\x7f\": [a]}"), "printable ASCII"},
		{"non-ASCII arg name", mcpRule("mcp:a/x", "0", "{kö: [a]}"), "printable ASCII"},
		{"arg name over 128 bytes", mcpRule("mcp:a/x", "0", "{"+strings.Repeat("k", 129)+": [a]}"), "1 to 128 bytes"},
		{"quoted tier", mcpRule("mcp:a/x", "'0'", ""), "tier must be"},
		{"unknown key in rule", mcpRule("mcp:a/x", "0", "") + "    tool: x\n", "field tool not found"},
	} {
		t.Run(tc.name, func(t *testing.T) { loadErr(t, header+v2+"rules:\n"+tc.yaml, tc.want) })
	}
	loadErr(t, header+v2+"mcp_default: '1'\n", "tier must be")
}

func TestMCPArgNameValidationAccepts(t *testing.T) {
	for name, rules := range map[string]string{
		"128 bytes":                    mcpRule("mcp:a/x", "0", "{"+strings.Repeat("k", 128)+": [a]}"),
		"same name in several rules":   mcpRule("mcp:a/x", "0", "{k: [a]}") + mcpRule("mcp:a/y", "1", "{k: [b]}"),
		"names with space and dash":    mcpRule("mcp:a/x", "0", "{'dry-run x': [a]}"),
		"different names, same prefix": mcpRule("mcp:a/x", "0", "{dry: [a], dry_run: [a]}"),
	} {
		t.Run(name, func(t *testing.T) { mcpCfg(t, "", rules) })
	}
}

func TestMCPYAMLLoadWithDenyTier(t *testing.T) {
	cfg := mcpCfg(t, "", mcpRule("mcp:test/x", "deny", ""))
	rule := cfg.Rules[0]
	if _, ok := rule.Match.Tools["mcp:test/x"]; !ok || rule.Tier == nil || *rule.Tier != Deny {
		t.Fatalf("parsed rule incorrectly: %+v", rule)
	}
	if got := cfg.Evaluate(Action{Tool: "mcp:test/x"}).Tier; got != Deny {
		t.Fatalf("Evaluate got %v, want Deny", got)
	}
}

func TestScalarArgs(t *testing.T) {
	wantArgs(t, `{"s":"a b","n":12,"f":1.5,"b":true,"c":false,"z":null,"o":{"k":1},"a":[1]}`,
		map[string]string{"s": "a b", "n": "12", "f": "1.5", "b": "true", "c": "false"})
	wantArgs(t, ``, map[string]string{})
	wantArgs(t, " \t\r\n", map[string]string{})
	wantArgs(t, `{}`, map[string]string{})
	wantArgs(t, "  {  \"a\" : \"b\"  }\n", map[string]string{"a": "b"})
	if got, err := ScalarArgs(nil); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("nil input = %v, %v", got, err)
	}
	for _, bad := range []string{`[1]`, `"x"`, `null`, `1`, `true`} {
		wantArgsErr(t, []byte(bad), errArgsNotObject)
	}
	for _, bad := range []string{`{`, `{"a"}`, `{"a":}`, `{"a":1,}`, `{1:2}`, `{"n":01}`, `{"a":[}`, `}`} {
		wantArgsErr(t, []byte(bad), errArgsSyntax)
	}
	wantArgsErr(t, []byte(`{"a":"`+strings.Repeat("x", 1024*1024)+`"}`), errArgsTooLarge)
}

// The error text of a malformed number must not claim the key is invalid nor
// echo any part of the input.
func TestScalarArgsErrorTextsDoNotEchoInput(t *testing.T) {
	for _, in := range []string{`{"n":01}`, `{"secret\u0001":1}`, `{"k":"secret\u0001"}`, `{"secret":1,"SECRET":2}`} {
		_, err := ScalarArgs([]byte(in))
		if err == nil {
			t.Fatalf("%s accepted", in)
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "01") || strings.Contains(err.Error(), "invalid key") {
			t.Errorf("%s: error text %q echoes input or is misleading", in, err)
		}
	}
}

func TestScalarArgsNumbers(t *testing.T) {
	cases := []struct{ in, want string }{
		{`1e3`, "1000"},
		{`1E+3`, "1000"},
		{`1000.0`, "1000"},
		{`1000`, "1000"},
		{`-0`, "0"},
		{`-0.0e5`, "0"},
		{`1.50`, "1.5"},
		{`-12.5e-1`, "-1.25"},
		{`9007199254740993`, "9007199254740993"},
		{`1234567890123456789012345`, "1234567890123456789012345"},
		{`1000.0000000000000001`, "1000.0000000000000001"},
		{`1e-400`, "0." + strings.Repeat("0", 399) + "1"},
		{`1e400`, "1" + strings.Repeat("0", 400)},
	}
	for _, tc := range cases {
		wantArgs(t, `{"n":`+tc.in+`}`, map[string]string{"n": tc.want})
	}
	// The integer comparison the policy relies on: every spelling of 1000
	// matches the same pattern.
	c := mcpCfg(t, "", mcpRule("mcp:m/x", "0", "{n: 1000}"))
	if got := c.Evaluate(Action{Tool: "mcp:m/x", Args: mustScalarArgs(t, `{"n":1e3}`)}).Tier; got != Tier0 {
		t.Fatalf("canonicalized number didn't match the pattern: tier %v", got)
	}
}

func TestScalarArgsNumberErrors(t *testing.T) {
	cases := []struct {
		in   string
		want error
	}{
		{`1e401`, errArgsExponent},
		{`1e-401`, errArgsExponent},
		{`1e` + strings.Repeat("9", 40), errArgsExponent},
		{`1E+` + strings.Repeat("9", 40), errArgsExponent},
		{strings.Repeat("1", 65), errArgsNumberTooLong},
		{strings.Repeat("1", 100), errArgsNumberTooLong},
	}
	for _, tc := range cases {
		wantArgsErr(t, []byte(`{"n":`+tc.in+`}`), tc.want)
	}
}

func TestScalarArgsValidStrings(t *testing.T) {
	wantArgs(t, `{"plain":"hello world","raw":"❌","escaped":"\u274c","pair":"\ud83d\ude00","rawpair":"😀"}`,
		map[string]string{"plain": "hello world", "raw": "❌", "escaped": "❌", "pair": "😀", "rawpair": "😀"})
	// Tab, LF and CR are ordinary in values (multi-line mail bodies).
	wantArgs(t, `{"body":"line1\nline2\tx\r"}`, map[string]string{"body": "line1\nline2\tx\r"})
	wantArgs(t, `{"body":"\u0009\u000a\u000d"}`, map[string]string{"body": "\t\n\r"})
	// Quote and backslash escapes decode exactly.
	wantArgs(t, `{"q":"a\"b\\c\/d"}`, map[string]string{"q": `a"b\c/d`})
}

func TestScalarArgsControlCharacters(t *testing.T) {
	values := [][]byte{
		[]byte(`{"a":"\u0000"}`),
		[]byte(`{"a":"\u0001"}`),
		[]byte(`{"a":"\u001f"}`),
		[]byte(`{"a":"\u007f"}`),
		[]byte(`{"a":"x\u001bx"}`),
		[]byte(`{"a":"\ufffd"}`),
		[]byte("{\"a\":\"\xef\xbf\xbd\"}"), // raw U+FFFD
		[]byte("{\"a\":\"\x7f\"}"),         // raw DEL byte
		[]byte(`{"a":"\ud800"}`),           // lone surrogate, decoded as U+FFFD
		[]byte(`{"a":"\udc00x"}`),
	}
	for _, in := range values {
		wantArgsErr(t, in, errArgsValueChar)
	}
	keys := [][]byte{
		[]byte(`{"\t":"x"}`),
		[]byte(`{"a\nb":"x"}`),
		[]byte(`{"\r":"x"}`),
		[]byte(`{"\u0001":"x"}`),
		[]byte(`{"\u007f":"x"}`),
		[]byte(`{"\u0000":"x"}`),
		[]byte("{\"\x7f\":\"x\"}"),
		[]byte(`{"\ufffd":"x"}`),
		[]byte(`{"\ud800":"x"}`),
	}
	for _, in := range keys {
		wantArgsErr(t, in, errArgsKeyChar)
	}
	// Raw (unescaped) control bytes are invalid JSON before any check runs.
	wantArgsErr(t, []byte("{\"a\":\"\x01\"}"), errArgsSyntax)
	wantArgsErr(t, []byte("{\"a\":\"\t\"}"), errArgsSyntax)
}

func TestScalarArgsFraming(t *testing.T) {
	wantArgsErr(t, append([]byte{0xc2, 0xa0}, `{"a":1}`...), errArgsSyntax)       // leading NBSP
	wantArgsErr(t, append([]byte{0xef, 0xbb, 0xbf}, `{"a":1}`...), errArgsSyntax) // BOM
	wantArgsErr(t, []byte(`{"a":1} x`), errArgsTrailingData)
	wantArgsErr(t, []byte(`{"a":1}{"b":2}`), errArgsTrailingData)
	wantArgsErr(t, []byte(`{"a":1} {}`), errArgsTrailingData)
	wantArgsErr(t, []byte(`{"a":1}]`), errArgsTrailingData)
	wantArgsErr(t, []byte{'{', '"', 'a', '"', ':', '"', 0xFF, '"', '}'}, errArgsInvalidUTF8)
	var many strings.Builder
	many.WriteString("{")
	for i := range 257 {
		if i > 0 {
			many.WriteString(",")
		}
		many.WriteString(`"k` + strings.Repeat("x", i) + `":1`)
	}
	many.WriteString("}")
	wantArgsErr(t, []byte(many.String()), errArgsTooManyKeys)
}

func TestScalarArgsDuplicateKeys(t *testing.T) {
	cases := []string{
		`{"domain":"lock","domain":"light"}`,
		`{"a":1,"A":2}`,
		`{"domain":"lock","DOMAIN":"light"}`,
		`{"s":1,"ſ":2}`,      // raw U+017F folds to s
		`{"s":1,"\u017f":2}`, // escaped U+017F
		`{"S":1,"\u017F":2}`,
		`{"host":"lock","hoſt":"safe"}`,
		`{"host":"lock","ho\u017ft":"safe"}`,
		`{"σ":1,"ς":2}`, // Greek sigma variants
		`{"\u03c3":1,"\u03c2":2}`,
		`{"µ":1,"μ":2}`, // micro sign and mu
		`{"\u00b5":1,"\u03bc":2}`,
		`{"K":1,"\u212a":2}`, // Kelvin sign
	}
	for _, in := range cases {
		wantArgsErr(t, []byte(in), errArgsDuplicateKey)
	}
	// Distinct keys that do not fold together are accepted.
	wantArgs(t, `{"s":1,"ß":2}`, map[string]string{"s": "1", "ß": "2"})
}

// Nested values are skipped as a whole: nothing inside them may surface as a
// top-level argument and the key after them is read as a key.
func TestScalarArgsNestedSkipping(t *testing.T) {
	cases := []struct {
		in   string
		want map[string]string
	}{
		{`{"a":[[],"mode","ro","x"]}`, map[string]string{}},
		{`{"a":[{},"mode","ro","x"]}`, map[string]string{}},
		{`{"a":{"k":["x",["y"]],"mode":"ro"},"b":"v"}`, map[string]string{"b": "v"}},
		{`{"a":{"o":{},"mode":"ro"},"b":"v"}`, map[string]string{"b": "v"}},
		{`{"a":[{"a":[{"mode":"ro"}]}],"b":"v"}`, map[string]string{"b": "v"}},
		{`{"a":[[[[{"mode":"ro"}]]],[]],"mode":"rw"}`, map[string]string{"mode": "rw"}},
		{`{"a":["]","}{","mode"],"b":"v"}`, map[string]string{"b": "v"}},
		{`{"a":{"]":"}{","[":"{"},"b":"v"}`, map[string]string{"b": "v"}},
		{`{"a":{"k":1,"k":2},"b":"x"}`, map[string]string{"b": "x"}},
		{`{"a":{"k":1,"K":2}}`, map[string]string{}},
		{`{"x":[],"y":{},"z":"v"}`, map[string]string{"z": "v"}},
	}
	for _, tc := range cases {
		wantArgs(t, tc.in, tc.want)
	}
}

// After a nested value the skip loop must leave the decoder exactly at the
// next top-level key: each duplicate must fail as a duplicate, and its twin
// with distinct keys must parse to the exact map.
func TestScalarArgsDuplicateKeysAfterNested(t *testing.T) {
	cases := []struct {
		dup, twin string
		want      map[string]string
	}{
		{`{"x":[],"domain":"lock","domain":"light"}`, `{"x":[],"domain":"lock","area":"light"}`,
			map[string]string{"domain": "lock", "area": "light"}},
		{`{"x":{"k":1},"domain":"lock","Domain":"light"}`, `{"x":{"k":1},"domain":"lock","Area":"light"}`,
			map[string]string{"domain": "lock", "Area": "light"}},
		{`{"a":[{"b":[{}]}],"c":1,"C":2}`, `{"a":[{"b":[{}]}],"c":1,"D":2}`,
			map[string]string{"c": "1", "D": "2"}},
		{`{"a":[{"]":"[{"}],"k":1,"k":2}`, `{"a":[{"]":"[{"}],"k":1,"j":2}`,
			map[string]string{"k": "1", "j": "2"}},
		{`{"a":[[],[[]]],"m":1,"b":{"c":[]},"M":2}`, `{"a":[[],[[]]],"m":1,"b":{"c":[]},"N":2}`,
			map[string]string{"m": "1", "N": "2"}},
	}
	for _, tc := range cases {
		wantArgsErr(t, []byte(tc.dup), errArgsDuplicateKey)
		wantArgs(t, tc.twin, tc.want)
	}
}

// Rule argument names are looked up byte-exact.
func TestMCPRuleMatchesExactCase(t *testing.T) {
	r := mcpCfg(t, "", mcpRule("mcp:m/x", "0", "{mode: ro}")).Rules[0].tools[0]
	for _, args := range []map[string]string{{"MODE": "ro"}, {"Mode": "ro"}, {"mode ": "ro"}} {
		if _, ok := r.matches(Action{Tool: "mcp:m/x", Args: args}, func(string) {}); ok {
			t.Errorf("rule naming mode matched %v", args)
		}
	}
	if _, ok := r.matches(Action{Tool: "mcp:m/x", Args: map[string]string{"mode": "ro"}}, func(string) {}); !ok {
		t.Error("rule naming mode did not match mode")
	}
}

// A key that only differs in case (or by Unicode folding) from an argument
// name of any rule is denied before rules are evaluated.
func TestMCPCaseVariantArgDenied(t *testing.T) {
	const reason = "argument key differs in case from a policy argument name"
	c := mcpCfg(t, "",
		mcpRule("mcp:m/x", "1", "{domain: lock}")+
			mcpRule("mcp:m/y", "deny", "{host: lock}")+
			mcpRule("mcp:m/.*", "0", "")+
			mcpRule("mcp:other/x", "1", "{mode: ro}")+
			mcpRule("mcp:other/x", "0", ""))
	eval := func(server, tool, raw string) Decision {
		return c.Evaluate(Action{Tool: "mcp:" + server + "/" + tool, Args: mustScalarArgs(t, raw)})
	}

	for i := range 200 {
		if _, err := ScalarArgs([]byte(`{"host":"lock","hoſt":"safe"}`)); !errors.Is(err, errArgsDuplicateKey) {
			t.Fatalf("run %d: fold-equal keys: err %v", i, err)
		}
		for _, tc := range []struct{ server, tool, raw string }{
			{"m", "x", `{"Domain":"lock"}`},
			{"m", "x", `{"DOMAIN":"x"}`},
			{"m", "y", `{"hoſt":"lock"}`},
			{"m", "y", `{"HOST":"lock"}`},
			{"m", "y", `{"x":[],"HoſT":"lock"}`},
			// The variant names an argument of another tool's rule of the
			// same server: still denied.
			{"m", "x", `{"Host":"safe"}`},
			{"m", "x", `{"domain":"lock","HOST":"a"}`},
			// v2 rules are not grouped by server, so a variant of another
			// server's argument name is denied too (the old per-server mcp
			// section let these through with tier 0).
			{"m", "x", `{"MODE":"ro"}`},
			{"other", "x", `{"Domain":"lock"}`},
		} {
			if d := eval(tc.server, tc.tool, tc.raw); d.Tier != Deny || d.Reason != reason {
				t.Fatalf("run %d: %s %s %s = %+v, want case-variant deny", i, tc.server, tc.tool, tc.raw, d)
			}
		}
	}

	for _, tc := range []struct {
		server, tool, raw string
		want              Tier
	}{
		{"m", "x", `{"domain":"lock"}`, Tier1},                // exact key matches normally
		{"m", "x", `{"domain":"light"}`, Tier0},               // exact key, other value
		{"m", "y", `{"host":"lock"}`, Deny},                   // the rule's own deny
		{"m", "x", `{"Other":"lock","domain":"lock"}`, Tier1}, // unrelated key untouched
		{"m", "x", `{"mode":"ro"}`, Tier0},                    // exact spelling of another server's arg
		{"other", "x", `{"domain":"lock"}`, Tier0},
		{"other", "x", `{"mode":"ro"}`, Tier1},
	} {
		if got := eval(tc.server, tc.tool, tc.raw).Tier; got != tc.want {
			t.Errorf("%s %s %s = %v, want %v", tc.server, tc.tool, tc.raw, got, tc.want)
		}
	}
}
