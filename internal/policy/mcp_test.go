package policy

import (
	"errors"
	"maps"
	"strings"
	"testing"
	"time"
)

func tp(t Tier) *Tier { return &t }

func cfgWith(srv string, s MCPServer) *Config {
	return &Config{MCP: map[string]MCPServer{srv: s}}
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
	laterRule := cfgWith("m", MCPServer{Rules: []MCPRule{
		{Tool: "t", Args: map[string][]string{"mode": {"safe"}}, Tier: tp(Tier0)},
		{Tool: "t", Tier: tp(Tier1)},
	}})
	defaultOnly := cfgWith("m", MCPServer{Rules: []MCPRule{
		{Tool: "t", Args: map[string][]string{"mode": {"safe"}}, Tier: tp(Tier0)},
	}})
	serverDefault := cfgWith("m", MCPServer{Default: tp(Deny), Rules: []MCPRule{
		{Tool: "t", Args: map[string][]string{"mode": {"safe"}}, Tier: tp(Tier0)},
	}})
	for _, in := range inputs {
		args := mustScalarArgs(t, in)
		if got := laterRule.Evaluate(Action{Server: "m", Tool: "t", Args: args}).Tier; got != Tier1 {
			t.Errorf("%s: later rule: tier %v, want 1", in, got)
		}
		if got := defaultOnly.Evaluate(Action{Server: "m", Tool: "t", Args: args}).Tier; got != Tier2 {
			t.Errorf("%s: unset default: tier %v, want 2", in, got)
		}
		if got := serverDefault.Evaluate(Action{Server: "m", Tool: "t", Args: args}).Tier; got != Deny {
			t.Errorf("%s: server default: tier %v, want deny", in, got)
		}
	}
	// The matching scalar still reaches the conditional rule.
	if got := laterRule.Evaluate(Action{Server: "m", Tool: "t", Args: mustScalarArgs(t, `{"mode":"safe"}`)}).Tier; got != Tier0 {
		t.Errorf("matching scalar: tier %v, want 0", got)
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

// MCPHidden only looks at unconditional rules; Evaluate stays the authority
// for a concrete call.
func TestMCPHiddenPinned(t *testing.T) {
	c := cfgWith("m", MCPServer{Rules: []MCPRule{
		{Tool: "x", Args: map[string][]string{"a": {"1"}}, Tier: tp(Tier0)},
		{Tool: "x", Tier: tp(Deny)},
	}})
	if !c.MCPHidden("m", "x") {
		t.Fatal("MCPHidden(x) = false, want true")
	}
	for _, in := range []string{`{"a":1}`, `{"a":"1"}`, `{"a":1.0}`, `{"a":1e0}`} {
		args := mustScalarArgs(t, in)
		if got := c.Evaluate(Action{Server: "m", Tool: "x", Args: args}).Tier; got != Tier0 {
			t.Errorf("Evaluate(%s) = %v, want 0", in, got)
		}
	}
	if got := c.Evaluate(Action{Server: "m", Tool: "x"}).Tier; got != Deny {
		t.Errorf("Evaluate without args = %v, want deny", got)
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
		{"arg names differing in case across rules", "mcp:\n  a:\n    rules:\n      - tool: x\n        args:\n          Dry_Run: [a]\n        tier: 0\n      - tool: y\n        args:\n          dry_run: [a]\n        tier: 0\n", "mcp a rule 1 (y): two argument names of this server's rules differ only in case"},
		{"arg names differing in case in one rule", "mcp:\n  a:\n    rules:\n      - tool: x\n        args:\n          k: [a]\n          K: [a]\n        tier: 0\n", "mcp a rule 0 (x): two argument names"},
		{"arg name with a control character", "mcp:\n  a:\n    rules:\n      - tool: x\n        args:\n          \"k\\tx\": [a]\n        tier: 0\n", "printable ASCII"},
		{"arg name with DEL", "mcp:\n  a:\n    rules:\n      - tool: x\n        args:\n          \"k\\x7f\": [a]\n        tier: 0\n", "printable ASCII"},
		{"non-ASCII arg name", "mcp:\n  a:\n    rules:\n      - tool: x\n        args:\n          kö: [a]\n        tier: 0\n", "printable ASCII"},
		{"arg name over 128 bytes", "mcp:\n  a:\n    rules:\n      - tool: x\n        args:\n          " + strings.Repeat("k", 129) + ": [a]\n        tier: 0\n", "1 to 128 bytes"},
		{"quoted tier", "mcp:\n  a:\n    rules:\n      - tool: x\n        tier: '0'\n", "tier must be"},
		{"unknown key in rule", "mcp:\n  a:\n    rules:\n      - tool: x\n        tier: 0\n        match: {}\n", "match"},
		{"quoted default", "mcp:\n  a:\n    default: '1'\n", "tier must be"},
	} {
		t.Run(tc.name, func(t *testing.T) { loadErr(t, header+goodRemotes+tc.yaml, tc.want) })
	}
}

func TestMCPArgNameValidationAccepts(t *testing.T) {
	for name, y := range map[string]string{
		"128 bytes":                    "mcp:\n  a:\n    rules:\n      - tool: x\n        args:\n          " + strings.Repeat("k", 128) + ": [a]\n        tier: 0\n",
		"same name in several rules":   "mcp:\n  a:\n    rules:\n      - tool: x\n        args:\n          k: [a]\n        tier: 0\n      - tool: y\n        args:\n          k: [b]\n        tier: 1\n",
		"names with space and dash":    "mcp:\n  a:\n    rules:\n      - tool: x\n        args:\n          'dry-run x': [a]\n        tier: 0\n",
		"case differs across servers":  "mcp:\n  a:\n    rules:\n      - tool: x\n        args:\n          K: [a]\n        tier: 0\n  b:\n    rules:\n      - tool: x\n        args:\n          k: [a]\n        tier: 0\n",
		"different names, same prefix": "mcp:\n  a:\n    rules:\n      - tool: x\n        args:\n          dry: [a]\n          dry_run: [a]\n        tier: 0\n",
	} {
		t.Run(name, func(t *testing.T) { load(t, header+goodRemotes+y) })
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
	// matches the same glob.
	c := cfgWith("m", MCPServer{Rules: []MCPRule{
		{Tool: "x", Args: map[string][]string{"n": {"1000"}}, Tier: tp(Tier0)},
	}})
	if got := c.Evaluate(Action{Server: "m", Tool: "x", Args: mustScalarArgs(t, `{"n":1e3}`)}).Tier; got != Tier0 {
		t.Fatalf("canonicalized number didn't match glob: tier %v", got)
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
	r := MCPRule{Tool: "x", Args: map[string][]string{"mode": {"ro"}}, Tier: tp(Tier0)}
	for _, args := range []map[string]string{{"MODE": "ro"}, {"Mode": "ro"}, {"mode ": "ro"}} {
		if r.matches(Action{Tool: "x", Args: args}) {
			t.Errorf("rule naming mode matched %v", args)
		}
	}
	if !r.matches(Action{Tool: "x", Args: map[string]string{"mode": "ro"}}) {
		t.Error("rule naming mode did not match mode")
	}
}

// A key that only differs in case (or by Unicode folding) from an argument
// name of any rule of the server is denied before rules are evaluated.
func TestMCPCaseVariantArgDenied(t *testing.T) {
	const reason = "argument key differs in case from a policy argument name"
	c := &Config{MCP: map[string]MCPServer{
		"m": {Rules: []MCPRule{
			{Tool: "x", Args: map[string][]string{"domain": {"lock"}}, Tier: tp(Tier1)},
			{Tool: "y", Args: map[string][]string{"host": {"lock"}}, Tier: tp(Deny)},
			{Tool: "*", Tier: tp(Tier0)},
		}},
		"other": {Rules: []MCPRule{
			{Tool: "x", Args: map[string][]string{"mode": {"ro"}}, Tier: tp(Tier1)},
			{Tool: "x", Tier: tp(Tier0)},
		}},
	}}
	eval := func(server, tool, raw string) Decision {
		return c.Evaluate(Action{Server: server, Tool: tool, Args: mustScalarArgs(t, raw)})
	}

	for i := range 200 {
		if _, err := ScalarArgs([]byte(`{"host":"lock","hoſt":"safe"}`)); !errors.Is(err, errArgsDuplicateKey) {
			t.Fatalf("run %d: fold-equal keys: err %v", i, err)
		}
		for _, tc := range []struct{ tool, raw string }{
			{"x", `{"Domain":"lock"}`},
			{"x", `{"DOMAIN":"x"}`},
			{"y", `{"hoſt":"lock"}`},
			{"y", `{"HOST":"lock"}`},
			{"y", `{"x":[],"HoſT":"lock"}`},
			// The variant names an argument of another tool's rule of the
			// same server: still denied.
			{"x", `{"Host":"safe"}`},
			{"x", `{"domain":"lock","HOST":"a"}`},
		} {
			if d := eval("m", tc.tool, tc.raw); d.Tier != Deny || d.Reason != reason {
				t.Fatalf("run %d: %s %s = %+v, want case-variant deny", i, tc.tool, tc.raw, d)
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
		{"m", "x", `{"MODE":"ro"}`, Tier0},                    // mode is another server's arg
		{"other", "x", `{"Domain":"lock"}`, Tier0},            // domain is another server's arg
		{"other", "x", `{"mode":"ro"}`, Tier1},
	} {
		if got := eval(tc.server, tc.tool, tc.raw).Tier; got != tc.want {
			t.Errorf("%s %s %s = %v, want %v", tc.server, tc.tool, tc.raw, got, tc.want)
		}
	}
}
