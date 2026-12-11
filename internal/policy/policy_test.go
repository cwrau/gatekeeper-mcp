package policy

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const sample = `
listen:
  mcp: 0.0.0.0:8787
  approval: 127.0.0.1:8788
  admin_socket: /tmp/g.sock
approval:
  base_url: https://gate.example.com
audit_path: /tmp/audit.jsonl
sessions_path: /tmp/sessions.json
version: 2
rules:
  - name: commits
    tier: 0
    match:
      tools:
        git_commit: {}
  - name: force pushes
    tier: 2
    match:
      tools:
        git_push:
          args: {force: true}
  - name: fork pushes
    tier: 1
    match:
      tools:
        git_push:
          facts: {own_fork: true, protected: false}
  - name: merges
    tier: 2
    match:
      tools:
        pr_merge: {}
`

const header = `
listen:
  mcp: 0.0.0.0:8787
  approval: 127.0.0.1:8788
  admin_socket: /tmp/g.sock
approval:
  base_url: https://gate.example.com
audit_path: /tmp/audit.jsonl
sessions_path: /tmp/sessions.json
`

// v2 is the smallest valid policy part of a config.
const v2 = "version: 2\n"

func writeCfg(t *testing.T, y string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func load(t *testing.T, y string) *Config {
	t.Helper()
	c, err := Load(writeCfg(t, y))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func loadErr(t *testing.T, y, wantSubstr string) {
	t.Helper()
	c, err := Load(writeCfg(t, y))
	if err == nil {
		t.Fatalf("accepted invalid config, got %+v", c)
	}
	if !strings.Contains(err.Error(), wantSubstr) {
		t.Fatalf("error %q does not contain %q", err, wantSubstr)
	}
}

// withListen builds a config with the given listen block lines.
func withListen(mcp, approval string) string {
	return "listen:\n  mcp: '" + mcp + "'\n  approval: '" + approval + "'\n  admin_socket: /x\n" +
		"approval:\n  base_url: https://x\naudit_path: /a\nsessions_path: /s\n" + v2
}

func withRules(rules string) string { return header + v2 + "rules:\n" + rules }

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.yaml")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("want not-exist error, got %v", err)
	}
}

func TestLoadDefaults(t *testing.T) {
	c := load(t, sample)
	if c.Approval.Timeout != 10*time.Minute || c.Approval.RateLimit != 30 {
		t.Fatalf("defaults wrong: %+v", c.Approval)
	}
}

func TestApprovalTimeoutAndRateLimit(t *testing.T) {
	base := "listen:\n  mcp: 0.0.0.0:1\n  approval: 127.0.0.1:2\n  admin_socket: /x\n"
	tail := "audit_path: /a\nsessions_path: /s\n" + v2
	mk := func(approval string) string {
		return base + "approval:\n  base_url: https://x\n" + approval + tail
	}
	c := load(t, mk("  timeout: 90s\n  rate_limit: 5\n"))
	if c.Approval.Timeout != 90*time.Second || c.Approval.RateLimit != 5 {
		t.Fatalf("explicit values lost: %+v", c.Approval)
	}
	c = load(t, mk("  timeout: 0s\n"))
	if c.Approval.Timeout != 10*time.Minute {
		t.Fatalf("zero timeout must default, got %v", c.Approval.Timeout)
	}
	loadErr(t, mk("  timeout: -5m\n"), "approval.timeout")
	loadErr(t, mk("  timeout: bogus\n"), "Duration")
	// A bare integer has no unit; yaml.v3 refuses it, and it must stay refused.
	loadErr(t, mk("  timeout: 600\n"), "Duration")
	loadErr(t, mk("  timeout: 500ms\n"), "approval.timeout")
	loadErr(t, mk("  rate_limit: -1\n"), "approval.rate_limit")
	loadErr(t, mk("  rate_limit: 2.5\n"), "must be an integer")
}

func TestEvaluate(t *testing.T) {
	c := load(t, sample)
	fork := facts(map[string]string{"own_fork": "true", "protected": "false"})
	cases := []struct {
		a    Action
		want Tier
	}{
		{Action{Tool: "git_commit"}, Tier0},
		{Action{Tool: "git_push", Args: map[string]string{"force": "true"}, Facts: fork}, Tier2},
		{Action{Tool: "git_push", Args: map[string]string{"force": "false"}, Facts: fork}, Tier1},
		{Action{Tool: "git_push", Facts: facts(map[string]string{"own_fork": "true", "protected": "true"})}, Deny},
		{Action{Tool: "pr_merge"}, Tier2},
		{Action{Tool: "pr_comment"}, Deny},
		{Action{Tool: ""}, Deny},
		{Action{Tool: "rm_rf"}, Deny},
		{Action{Tool: "git_push", Facts: facts(map[string]string{"own_fork": "false", "protected": "false"})}, Deny},
	}
	for _, tc := range cases {
		if got := c.Evaluate(tc.a).Tier; got != tc.want {
			t.Errorf("%+v: got %v, want %v", tc.a, got, tc.want)
		}
	}
}

func TestEvaluateDenyReasonNonEmpty(t *testing.T) {
	c := load(t, sample)
	d := c.Evaluate(Action{Tool: "pr_comment"})
	if d.Tier != Deny || d.Reason == "" {
		t.Fatalf("unmatched action: %+v", d)
	}
}

// ruleFor is a v2 rule for one tool without conditions.
func ruleFor(tool, tier string) string {
	return "  - tier: " + tier + "\n    match:\n      tools:\n        " + tool + ": {}\n"
}

func TestTierParsing(t *testing.T) {
	ok := map[string]Tier{"deny": Deny, "0": Tier0, "1": Tier1, "2": Tier2}
	for in, want := range ok {
		c := load(t, withRules(ruleFor("git_commit", in)))
		if got := c.Evaluate(Action{Tool: "git_commit"}).Tier; got != want {
			t.Errorf("tier %s: got %v, want %v", in, got, want)
		}
	}
	for _, in := range []string{"3", "-1", `"1"`, `'deny'`, `"0"`, "yes", "true", "1.0", "0x1", "DENY", "[1]", "{a: 1}", "null", "~", ""} {
		loadErr(t, withRules(ruleFor("git_commit", in)), "tier")
		// The same parser reads the defaults. (A null default is unset: yaml.v3
		// skips the unmarshaler for null, and unset is deny or tier 2.)
		if in != "null" && in != "~" && in != "" {
			loadErr(t, header+v2+"default: "+in+"\n", "tier")
			loadErr(t, header+v2+"mcp_default: "+in+"\n", "tier")
		}
	}
	// missing tier must not default to the permissive zero value Tier0
	loadErr(t, withRules("  - match:\n      tools:\n        git_commit: {}\n"), "tier")
}

func TestTierString(t *testing.T) {
	for tier, want := range map[Tier]string{Deny: "deny", Tier0: "0", Tier1: "1", Tier2: "2"} {
		if tier.String() != want {
			t.Errorf("%d: got %q, want %q", int(tier), tier.String(), want)
		}
	}
}

// protected_fallback replaces the per-remote protected_branches.
func TestProtectedFallbackGlobs(t *testing.T) {
	c := load(t, header+v2+"protected_fallback:\n  - release/*\n  - prod\n")
	for br, want := range map[string]bool{"release/1.0": true, "prod": true, "main": false, "release/a/b": false, "feat/x": false} {
		if got := c.ProtectedByName(br); got != want {
			t.Errorf("ProtectedByName(%q) = %v, want %v", br, got, want)
		}
	}
	// A malformed pattern in a hand-built Config must fail closed.
	if !(&Config{ProtectedFallback: []string{"["}}).ProtectedByName("anything") {
		t.Fatal("malformed protected pattern must fail closed (protected)")
	}
	loadErr(t, header+v2+"protected_fallback:\n  - \"[x\"\n", "protected_fallback")
}

func TestUnknownKeysRejected(t *testing.T) {
	cases := map[string]string{
		"top level":        sample + "bogus: 1\n",
		"listen":           strings.Replace(sample, "admin_socket: /tmp/g.sock", "admin_socket: /tmp/g.sock\n  extra: 1", 1),
		"approval":         strings.Replace(sample, "base_url: https://gate.example.com", "base_url: https://gate.example.com\n  extra: 1", 1),
		"rule":             withRules(ruleFor("git_commit", "0") + "    extra: 1\n"),
		"match typo":       withRules("  - tier: 0\n    mach:\n      tools:\n        git_push: {}\n"),
		"match key":        withRules("  - tier: 0\n    match:\n      tools:\n        git_push: {}\n      forced: true\n"),
		"tool entry key":   withRules("  - tier: 0\n    match:\n      tools:\n        git_push:\n          arg: {force: true}\n"),
		"old remotes":      sample + "remotes: []\n",
		"old profiles":     sample + "profiles: {}\n",
		"old mcp section":  sample + "mcp: {}\n",
		"old rule tool":    withRules(ruleFor("git_commit", "0") + "    tool: git_commit\n"),
		"old match fields": withRules("  - tier: 0\n    match:\n      role: fork\n      tools:\n        git_push: {}\n"),
	}
	for name, y := range cases {
		t.Run(name, func(t *testing.T) { loadErr(t, y, "field") })
	}
}

func TestMalformedYAMLRejected(t *testing.T) {
	loadErr(t, "listen: [unterminated\n", "parse")
	loadErr(t, "", "parse")
	loadErr(t, "# only a comment\n", "parse")
	loadErr(t, sample+"---\n"+sample, "document")
	// wrong types
	loadErr(t, strings.Replace(sample, "mcp: 0.0.0.0:8787", "mcp: [a]", 1), "parse")
}

func TestDuplicateAndMissingRequiredFields(t *testing.T) {
	// duplicate YAML keys are an error, not last-wins
	loadErr(t, sample+"audit_path: /other\n", "already defined")
	loadErr(t, strings.Replace(sample, "    tier: 1\n", "    tier: 1\n    tier: 2\n", 1), "already defined")
	loadErr(t, withRules(ruleFor("git_push", "0")+"    name: a\n    name: b\n"), "already defined")
	loadErr(t, withRules("  - tier: 0\n    match:\n      tools:\n        git_push:\n          args: {force: true, force: false}\n"), "already defined")
	for _, key := range []string{"audit_path", "sessions_path"} {
		y := ""
		for _, l := range strings.SplitAfter(sample, "\n") {
			if !strings.HasPrefix(l, key+":") {
				y += l
			}
		}
		loadErr(t, y, key)
	}
	for _, line := range []string{"  mcp: 0.0.0.0:8787\n", "  approval: 127.0.0.1:8788\n", "  admin_socket: /tmp/g.sock\n", "  base_url: https://gate.example.com\n"} {
		loadErr(t, strings.Replace(sample, line, "", 1), "required")
	}
}

func TestRuleValidation(t *testing.T) {
	loadErr(t, withRules("  - tier: 0\n"), "rule 0: match.tools needs at least one entry")
	loadErr(t, withRules(ruleFor("git_commit", "0")+"  - tier: 0\n    match:\n      tools: {}\n"), "rule 1: match.tools")
	loadErr(t, withRules("  - tier: 0\n    match:\n      tools:\n        git_push:\n          facts: {role: fork}\n"), `unknown fact "role"`)
	loadErr(t, withRules("  - tier: 0\n    match:\n      tools:\n        git_push:\n          facts: {fork_exists: true}\n"), `unknown fact "fork_exists"`)
	loadErr(t, withRules(ruleFor("git_push", "7")), "tier")
	loadErr(t, withRules("  - match:\n      tools:\n        git_push: {}\n"), "rule 0: tier is required")
	loadErr(t, withRules("  - tier: 0\n    match:\n      tools:\n        'git_(': {}\n"), "rule 0: tool pattern")
	loadErr(t, withRules("  - tier: 0\n    match:\n      tools:\n        git_push:\n          args: {branch: ~}\n"), "branch needs at least one pattern")
	loadErr(t, withRules("  - tier: 0\n    four_eyes: false\n    match:\n      tools:\n        git_push: {}\n"), "four_eyes only applies to pr_merge")
}

// The proxy denies a call whose argument name is a case variant of a policy
// argument name, so two policy names differing only in case would make one of
// them unreachable: Load rejects them, within one rule and across rules.
func TestArgNamesDifferingInCaseRejected(t *testing.T) {
	entry := func(tool, arg string) string {
		return "  - tier: 0\n    match:\n      tools:\n        '" + tool + "':\n          args: {" + arg + ": a}\n"
	}
	loadErr(t, withRules(entry("mcp:a/x", "Dry_Run")+entry("mcp:a/y", "dry_run")), `rule 1 (mcp:a/y): argument names "Dry_Run" and "dry_run" differ only in case`)
	loadErr(t, withRules("  - tier: 0\n    match:\n      tools:\n        'mcp:a/x':\n          args: {k: a, K: a}\n"), "differ only in case")
	// The deny of a case variant does not depend on the server, so neither
	// does this check (the old per-server mcp section allowed it across servers).
	loadErr(t, withRules(entry("mcp:a/x", "K")+entry("mcp:b/x", "k")), "differ only in case")
	// A git rule's argument names count too.
	loadErr(t, withRules(entry("git_push", "force")+entry("mcp:a/x", "Force")), "differ only in case")
	load(t, withRules(entry("mcp:a/x", "dry")+entry("mcp:a/y", "dry_run")+entry("mcp:a/z", "dry")))
}

func TestNotifyCommandValidation(t *testing.T) {
	ok := header + v2 + "notify_command:\n  - agent-notification\n  - --urgent\n"
	c := load(t, ok)
	if len(c.NotifyCommand) != 2 || c.NotifyCommand[0] != "agent-notification" {
		t.Fatalf("notify_command lost: %v", c.NotifyCommand)
	}
	loadErr(t, header+v2+"notify_command:\n  - ''\n", "notify_command")
	loadErr(t, header+v2+"notify_command:\n  - ok\n  - ''\n", "notify_command")
}

func TestBaseURLValidation(t *testing.T) {
	for _, u := range []string{"gate.example.com", "ftp://x", "https://", "javascript:alert(1)", "https://a b"} {
		y := strings.Replace(sample, "https://gate.example.com", "'"+u+"'", 1)
		loadErr(t, y, "base_url")
	}
	load(t, strings.Replace(sample, "https://gate.example.com", "http://127.0.0.1:8788", 1))
}

func TestApprovalListenerLoopbackOnly(t *testing.T) {
	good := []string{"127.0.0.1:8788", "[::1]:8788", "localhost:8788", "127.5.5.5:8788", "LocalHost:8788"}
	for _, a := range good {
		c := load(t, withListen("0.0.0.0:8787", a))
		if c.Listen.Approval != a {
			t.Errorf("listen.approval mangled: %q", c.Listen.Approval)
		}
	}
	bad := map[string]string{
		"0.0.0.0:8788":      "loopback",
		"[::]:8788":         "loopback",
		":8788":             "loopback",
		"example.com:8788":  "loopback",
		"192.168.1.5:8788":  "loopback",
		"172.17.0.1:8788":   "loopback",
		"localhost.evil:80": "loopback",
		"127.0.0.1":         "listen.approval",
		"":                  "required",
		"127.0.0.1:":        "listen.approval",
		"127.0.0.1:http":    "listen.approval",
		"127.0.0.1:0":       "listen.approval",
		"127.0.0.1:70000":   "listen.approval",
		"::1:8788":          "listen.approval",
		"[::1%lo]:8788":     "loopback",
	}
	for a, want := range bad {
		t.Run(a, func(t *testing.T) { loadErr(t, withListen("0.0.0.0:8787", a), want) })
	}
}

func TestMCPListenerValidation(t *testing.T) {
	load(t, withListen("172.17.0.1:8787", "127.0.0.1:8788"))
	load(t, withListen("172.17.0.1:8788", "127.0.0.1:8788"))
	loadErr(t, withListen("0.0.0.0", "127.0.0.1:8788"), "listen.mcp")
	loadErr(t, withListen("0.0.0.0:0", "127.0.0.1:8788"), "listen.mcp")
	// same address
	loadErr(t, withListen("127.0.0.1:8788", "127.0.0.1:8788"), "different")
	// wildcard mcp on the approval port collides
	loadErr(t, withListen("0.0.0.0:8788", "127.0.0.1:8788"), "different")
	loadErr(t, withListen(":8788", "127.0.0.1:8788"), "different")
	loadErr(t, withListen("[::]:8788", "127.0.0.1:8788"), "different")
	loadErr(t, withListen("localhost:8788", "127.0.0.1:8788"), "different")
}

func TestExampleConfigLoads(t *testing.T) {
	c, err := Load(filepath.Join("..", "..", "examples", "gatekeeper.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Limits.ToolCallsPerMinute != 120 || c.Limits.Tier2RequestsPerMinute != 6 {
		t.Fatalf("example limits = %+v", c.Limits)
	}
	push := func(protected string) Action {
		return Action{Tool: "git_push", Args: map[string]string{"branch": "feat/x", "force": "false"},
			Facts: facts(map[string]string{"repo": "github.com/cwrau/proj", "protected": protected, "has_own_fork": "false"})}
	}
	if got := c.Evaluate(push("false")).Tier; got != Tier1 {
		t.Fatalf("example fork push: got %v, want 1", got)
	}
	if got := c.Evaluate(push("true")).Tier; got != Tier2 {
		t.Fatalf("example protected push: got %v, want 2", got)
	}
}

func TestTierPtr(t *testing.T) {
	for _, tier := range []Tier{Deny, Tier0, Tier1, Tier2} {
		p := TierPtr(tier)
		if p == nil || *p != tier {
			t.Fatalf("TierPtr(%v) = %v", tier, p)
		}
	}
	if TierPtr(Tier1) == TierPtr(Tier1) {
		t.Fatal("TierPtr must return distinct pointers")
	}
	c := &Config{Rules: []Rule{ToolRule("git_commit", Tier1)}}
	if got := c.Evaluate(Action{Tool: "git_commit"}).Tier; got != Tier1 {
		t.Fatalf("hand-built rule: got %v, want 1", got)
	}
}

func TestListenPortsCompareNumerically(t *testing.T) {
	loadErr(t, withListen("0.0.0.0:8788", "127.0.0.1:08788"), "different")
	loadErr(t, withListen("0.0.0.0:08788", "127.0.0.1:8788"), "different")
	loadErr(t, withListen("127.0.0.1:008788", "127.0.0.1:8788"), "different")
	load(t, withListen("172.17.0.1:08787", "127.0.0.1:8788"))
}

func TestStatePathsMustBeAbsoluteAndClean(t *testing.T) {
	for _, tc := range []struct{ line, bad string }{
		{"audit_path: /tmp/audit.jsonl", "audit_path: audit.jsonl"},
		{"audit_path: /tmp/audit.jsonl", "audit_path: /tmp/../tmp/audit.jsonl"},
		{"audit_path: /tmp/audit.jsonl", "audit_path: /tmp/state/"},
		{"sessions_path: /tmp/sessions.json", "sessions_path: ./sessions.json"},
		{"sessions_path: /tmp/sessions.json", "sessions_path: /tmp//sessions.json"},
		{"admin_socket: /tmp/g.sock", "admin_socket: run/g.sock"},
		{"admin_socket: /tmp/g.sock", "admin_socket: /tmp/./g.sock"},
	} {
		y := strings.Replace(sample, tc.line, tc.bad, 1)
		if y == sample {
			t.Fatalf("replacement %q not applied", tc.line)
		}
		key, _, _ := strings.Cut(tc.bad, ":")
		loadErr(t, y, key+" must be an absolute, clean path")
	}
	for _, key := range []string{"audit_path", "sessions_path", "admin_socket"} {
		y := regexp.MustCompile(`(?m)^(\s*`+key+`): \S+$`).ReplaceAllString(sample, "$1: /")
		loadErr(t, y, key+" must be an absolute, clean path")
	}
}

func TestLimits(t *testing.T) {
	mk := func(limits string) string { return header + v2 + limits }
	c := load(t, mk(""))
	if c.Limits.ToolCallsPerMinute != 120 || c.Limits.Tier2RequestsPerMinute != 6 {
		t.Fatalf("defaults wrong: %+v", c.Limits)
	}
	c = load(t, mk("limits:\n  tool_calls_per_minute: 0\n  tier2_requests_per_minute: 0\n"))
	if c.Limits.ToolCallsPerMinute != 120 || c.Limits.Tier2RequestsPerMinute != 6 {
		t.Fatalf("zero must default: %+v", c.Limits)
	}
	for _, tc := range []struct{ calls, tier2 Int }{{1, 1}, {6000, 600}, {300, 10}} {
		c = load(t, mk(fmt.Sprintf("limits:\n  tool_calls_per_minute: %d\n  tier2_requests_per_minute: %d\n", tc.calls, tc.tier2)))
		if c.Limits.ToolCallsPerMinute != tc.calls || c.Limits.Tier2RequestsPerMinute != tc.tier2 {
			t.Fatalf("explicit values lost: %+v", c.Limits)
		}
	}
	for _, tc := range []struct{ y, want string }{
		{"  tool_calls_per_minute: -1\n", "limits.tool_calls_per_minute must be between 1 and 6000"},
		{"  tool_calls_per_minute: 6001\n", "limits.tool_calls_per_minute must be between 1 and 6000"},
		{"  tier2_requests_per_minute: -1\n", "limits.tier2_requests_per_minute must be between 1 and 600"},
		{"  tier2_requests_per_minute: 601\n", "limits.tier2_requests_per_minute must be between 1 and 600"},
		{"  tier2_requests_per_minute: 1.5\n", "must be an integer"},
		{"  tool_calls_per_minute: \"5\"\n", "must be an integer"},
		{"  tool_call_burst: 5\n", "field tool_call_burst not found"},
	} {
		loadErr(t, mk("limits:\n"+tc.y), tc.want)
	}
}

// baseWith is a valid config; extra top-level YAML is appended to it.
func baseWith(extra string) string { return header + v2 + extra }

func TestStateDBDefaultsNextToSessionsPath(t *testing.T) {
	cfg := load(t, baseWith(""))
	if want := "/tmp/gatekeeper.db"; cfg.StateDB != want {
		t.Fatalf("StateDB = %q, want %q", cfg.StateDB, want)
	}
	cfg = load(t, baseWith("state_db: /var/lib/gk/state.db\n"))
	if cfg.StateDB != "/var/lib/gk/state.db" {
		t.Fatalf("explicit StateDB = %q", cfg.StateDB)
	}
}

func TestStateDBMustBeAbsoluteAndClean(t *testing.T) {
	for _, bad := range []string{"relative.db", "/a/../b.db", "/"} {
		loadErr(t, baseWith("state_db: "+bad+"\n"), "state_db")
	}
}

func TestStateDBMustNotShareAFileWithTheOtherStores(t *testing.T) {
	for _, shared := range []string{"/tmp/sessions.json", "/tmp/audit.jsonl"} {
		loadErr(t, baseWith("state_db: "+shared+"\n"), "state_db must differ")
	}
}

func TestUpstreamSettingsDefaultsAndValidation(t *testing.T) {
	cfg := load(t, baseWith(""))
	if cfg.Upstreams.IdleTimeout == nil || *cfg.Upstreams.IdleTimeout != 30*time.Minute || cfg.Upstreams.MaxProcesses != 32 {
		t.Fatalf("defaults = %+v", cfg.Upstreams)
	}
	cfg = load(t, baseWith("upstreams:\n  idle_timeout: 0s\n  max_processes: 5\n  path: /usr/bin:/home/u/.local/bin\n"))
	if *cfg.Upstreams.IdleTimeout != 0 || cfg.Upstreams.MaxProcesses != 5 || cfg.Upstreams.Path != "/usr/bin:/home/u/.local/bin" {
		t.Fatalf("explicit = %+v", cfg.Upstreams)
	}
	if cfg = load(t, baseWith("upstreams:\n  max_processes: 0\n")); cfg.Upstreams.MaxProcesses != 32 {
		t.Fatalf("max_processes: 0 = %d, want the default 32", cfg.Upstreams.MaxProcesses)
	}
	for yaml, want := range map[string]string{
		"upstreams:\n  path: \"/usr/bin:\"\n":   "upstreams.path",
		"upstreams:\n  path: \":/usr/bin\"\n":   "upstreams.path",
		"upstreams:\n  path: /usr/bin:./bin\n":  "upstreams.path",
		"upstreams:\n  path: /usr/bin:../bin\n": "upstreams.path",
		"upstreams:\n  idle_timeout: -1s\n":     "upstreams.idle_timeout",
		"upstreams:\n  max_processes: 2000\n":   "upstreams.max_processes",
		"upstreams:\n  max_processes: -1\n":     "upstreams.max_processes",
		"upstreams:\n  path: relative/dir\n":    "upstreams.path",
		"upstreams:\n  path: /usr/bin::/bin\n":  "upstreams.path",
	} {
		loadErr(t, baseWith(yaml), want)
	}
}

func TestGitHooksDefaultsToNoneAndAcceptsOnlyHostOrNone(t *testing.T) {
	if got := load(t, header+v2).GitHooks; got != "none" {
		t.Fatalf("default git_hooks = %q, want none", got)
	}
	for _, v := range []string{"host", "none"} {
		if got := load(t, header+v2+"git_hooks: "+v+"\n").GitHooks; got != v {
			t.Errorf("git_hooks: %s loaded as %q", v, got)
		}
	}
	for _, v := range []string{"all", "repo", "Host", "true", "0"} {
		loadErr(t, header+v2+"git_hooks: "+v+"\n", "git_hooks must be host or none")
	}
}

func TestGitHTTPSIsASwitch(t *testing.T) {
	if load(t, header+v2).GitHTTPS {
		t.Fatal("git_https must default to false")
	}
	if !load(t, header+v2+"git_https: true\n").GitHTTPS {
		t.Fatal("git_https: true not loaded")
	}
	for _, yaml := range []string{"git_https:\n  github.com: gh\n", "git_https:\n  - github.com\n", "git_https: gh\n"} {
		loadErr(t, header+v2+yaml, "into bool")
	}
}

func TestNotifyURLTemplateValidation(t *testing.T) {
	withTpl := func(tpl string) string {
		return strings.Replace(sample, "base_url: https://gate.example.com", "base_url: https://gate.example.com\n  notify_url_template: '"+tpl+"'", 1)
	}
	if c := load(t, sample); c.Approval.NotifyURLTemplate != "" {
		t.Fatalf("unset template = %q", c.Approval.NotifyURLTemplate)
	}
	tpl := "https://agent.example.com/plugins/gatekeeper/approvals/{id}"
	if c := load(t, withTpl(tpl)); c.Approval.NotifyURLTemplate != tpl {
		t.Fatalf("template = %q", c.Approval.NotifyURLTemplate)
	}
	load(t, withTpl("{base}/a/{secret}"))
	for _, bad := range []string{
		"https://agent.example.com/{nope}", "https://agent.example.com/{id", "agent.example.com/{id}",
		"ftp://agent.example.com/{id}", "https://agent.example.com/a b", "https://{id}.example.com/",
	} {
		loadErr(t, withTpl(bad), "approval.notify_url_template")
	}
	loadErr(t, strings.Replace(sample, "base_url: https://gate.example.com", "base_url: https://gate.example.com\n  notify_url_template: \"https://a.example.com/\\x01{id}\"", 1), "approval.notify_url_template")
}
