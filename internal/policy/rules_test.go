package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func loadV2(t *testing.T, body string) *Config {
	t.Helper()
	cfg, err := loadV2Err(t, body)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return cfg
}

func loadV2Err(t *testing.T, body string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(header+body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func facts(m map[string]string) FactFunc {
	return func(n string) (string, bool) { v, ok := m[n]; return v, ok }
}

const sampleV2 = `
version: 2
default: deny
mcp_default: 2
rules:
  - name: own repo feature branches
    tier: 0
    match:
      tools:
        'git_(commit|push|fetch)':
          args:
            branch: ['feature/.*', 'fix/.*']
          facts:
            repo: 'github\.com/example-user/[^/]+'
  - name: force is manual
    tier: 2
    match:
      tools:
        git_push:
          args: {force: true}
  - name: protected is manual
    tier: 2
    match:
      tools:
        git_push:
          facts: {protected: true}
  - name: fork push is info
    tier: 1
    match:
      tools:
        git_push:
          facts: {own_fork: true}
  - name: merge without four eyes on own repo
    tier: 2
    four_eyes: false
    match:
      tools:
        pr_merge:
          facts: {repo: 'github\.com/example-user/[^/]+'}
  - name: ha reads
    tier: 0
    match:
      tools:
        'mcp:home-assistant/ha_(get|list)_.*': {}
  - name: ha lights
    tier: 1
    match:
      tools:
        'mcp:home-assistant/ha_call_service':
          args: {domain: [light, switch]}
  - name: ha restart
    tier: deny
    match:
      tools:
        'mcp:home-assistant/ha_restart': {}
  - name: either tool
    tier: 1
    match:
      tools:
        'pr_comment': {}
        'pr_create': {}
`

func TestEvaluateV2(t *testing.T) {
	cfg := loadV2(t, sampleV2)
	own := map[string]string{"repo": "github.com/example-user/x", "protected": "false", "own_fork": "false"}
	cases := []struct {
		name string
		a    Action
		tier Tier
		rule string
	}{
		{"own repo feature branch", Action{Tool: "git_push", Args: map[string]string{"branch": "feature/a", "force": "false"}, Facts: facts(own)}, Tier0, "own repo feature branches"},
		{"second list entry", Action{Tool: "git_fetch", Args: map[string]string{"branch": "fix/b"}, Facts: facts(own)}, Tier0, "own repo feature branches"},
		{"branch not in list falls through to default", Action{Tool: "git_push", Args: map[string]string{"branch": "chore/c", "force": "false"}, Facts: facts(own)}, Deny, "default"},
		{"force push", Action{Tool: "git_push", Args: map[string]string{"branch": "chore/c", "force": "true"}, Facts: facts(own)}, Tier2, "force is manual"},
		{"protected via fact", Action{Tool: "git_push", Args: map[string]string{"branch": "main", "force": "false"}, Facts: facts(map[string]string{"repo": "github.com/other/y", "protected": "true"})}, Tier2, "protected is manual"},
		{"fork push", Action{Tool: "git_push", Args: map[string]string{"branch": "main", "force": "false"}, Facts: facts(map[string]string{"repo": "github.com/other/y", "protected": "false", "own_fork": "true"})}, Tier1, "fork push is info"},
		{"unknown fact never matches, not even false", Action{Tool: "git_push", Args: map[string]string{"branch": "main", "force": "false"}, Facts: facts(map[string]string{"repo": "github.com/other/y"})}, Deny, "default"},
		{"nil fact source: profile only", Action{Tool: "git_push", Args: map[string]string{"branch": "main", "force": "false"}}, Deny, "default"},
		{"missing arg does not match", Action{Tool: "git_push", Args: map[string]string{"force": "false"}, Facts: facts(own)}, Deny, "default"},
		{"merge without four eyes", Action{Tool: "pr_merge", Facts: facts(own)}, Tier2, "merge without four eyes on own repo"},
		{"tool entries are OR", Action{Tool: "pr_create"}, Tier1, "either tool"},
		{"tool entries are OR (2)", Action{Tool: "pr_comment"}, Tier1, "either tool"},
		{"tool regex is anchored", Action{Tool: "xpr_comment"}, Deny, "default"},
		{"mcp read", Action{Tool: "mcp:home-assistant/ha_get_state"}, Tier0, "ha reads"},
		{"mcp args", Action{Tool: "mcp:home-assistant/ha_call_service", Args: map[string]string{"domain": "light"}}, Tier1, "ha lights"},
		{"mcp args mismatch -> mcp_default", Action{Tool: "mcp:home-assistant/ha_call_service", Args: map[string]string{"domain": "lock"}}, Tier2, "mcp_default"},
		{"mcp deny", Action{Tool: "mcp:home-assistant/ha_restart"}, Deny, "ha restart"},
		{"mcp unknown server", Action{Tool: "mcp:other/x"}, Tier2, "mcp_default"},
		{"mcp case variant of a policy arg is denied", Action{Tool: "mcp:home-assistant/ha_call_service", Args: map[string]string{"Domain": "light"}}, Deny, ""},
	}
	for _, c := range cases {
		d := cfg.Evaluate(c.a)
		if d.Tier != c.tier {
			t.Errorf("%s: tier %v (%s), want %v", c.name, d.Tier, d.Reason, c.tier)
		}
		if c.rule != "" && d.Rule != c.rule {
			t.Errorf("%s: rule %q, want %q", c.name, d.Rule, c.rule)
		}
		if d.Reason == "" {
			t.Errorf("%s: empty reason", c.name)
		}
	}
}

func TestEvaluateOnlyAsksForFactsOfCandidateRules(t *testing.T) {
	cfg := loadV2(t, sampleV2)
	asked := map[string]int{}
	f := func(n string) (string, bool) { asked[n]++; return "", false }
	cfg.Evaluate(Action{Tool: "git_commit", Args: map[string]string{"branch": "main"}, Facts: f}) // arg mismatch: no fact is asked
	if len(asked) != 0 {
		t.Errorf("asked for facts although the args did not match: %v", asked)
	}
	cfg.Evaluate(Action{Tool: "pr_comment", Facts: f}) // matches a rule without facts
	if len(asked) != 0 {
		t.Errorf("asked for facts for a rule without facts: %v", asked)
	}
}

func TestDecisionReportsConsultedFactsAndFourEyes(t *testing.T) {
	cfg := loadV2(t, sampleV2)
	d := cfg.Evaluate(Action{Tool: "git_push", Args: map[string]string{"branch": "feature/a", "force": "false"},
		Facts: facts(map[string]string{"repo": "github.com/example-user/x"})})
	if d.Facts["repo"] != "github.com/example-user/x" || len(d.Facts) != 1 {
		t.Errorf("Facts = %v", d.Facts)
	}
	if !loadV2(t, sampleV2).Evaluate(Action{Tool: "pr_comment"}).FourEyes {
		t.Error("four eyes defaults to true")
	}
	m := cfg.Evaluate(Action{Tool: "pr_merge", Facts: facts(map[string]string{"repo": "github.com/example-user/x"})})
	if m.FourEyes {
		t.Error("rule four_eyes: false must override the default")
	}
	_, rest, ok := strings.Cut(sampleV2, "\nversion")
	if !ok {
		t.Fatal("sampleV2 has no version line")
	}
	off := loadV2(t, "\nfour_eyes: false\nversion"+rest)
	if off.Evaluate(Action{Tool: "pr_comment"}).FourEyes {
		t.Error("top-level four_eyes: false must be the default")
	}
}

func TestProfileFactIsAlwaysKnown(t *testing.T) {
	cfg := loadV2(t, `
version: 2
rules:
  - tier: 1
    match:
      tools:
        'git_commit':
          facts: {profile: strict}
`)
	if d := cfg.Evaluate(Action{Tool: "git_commit", Profile: "strict"}); d.Tier != Tier1 {
		t.Errorf("profile strict: %v", d)
	}
	if d := cfg.Evaluate(Action{Tool: "git_commit", Profile: "other"}); d.Tier != Deny {
		t.Errorf("profile other: %v", d)
	}
}

func TestSandboxedFact(t *testing.T) {
	cfg := loadV2(t, `
version: 2
default: deny
mcp_default: 2
rules:
  - name: host sessions
    tier: 0
    four_eyes: false
    match:
      tools:
        '.*':
          facts:
            sandboxed: false
            session_host: '()'
`)
	cases := []struct {
		name string
		a    Action
		tier Tier
		rule string
	}{
		{"host session git", Action{Tool: "git_push", Unsandboxed: true}, Tier0, "host sessions"},
		{"host session mcp", Action{Tool: "mcp:srv/tool", Unsandboxed: true}, Tier0, "host sessions"},
		{"host session pr_merge", Action{Tool: "pr_merge", Unsandboxed: true}, Tier0, "host sessions"},
		{"zero value is sandboxed", Action{Tool: "git_push"}, Deny, "default"},
		{"zero value mcp is sandboxed", Action{Tool: "mcp:srv/tool"}, Tier2, "mcp_default"},
		{"remote host never matches", Action{Tool: "git_push", Unsandboxed: true, SessionHost: "example-host"}, Deny, "default"},
	}
	for _, c := range cases {
		d := cfg.Evaluate(c.a)
		if d.Tier != c.tier || d.Rule != c.rule {
			t.Errorf("%s: %+v", c.name, d)
		}
		if c.tier == Tier0 && (d.FourEyes || d.Facts["sandboxed"] != "false") {
			t.Errorf("%s: %+v", c.name, d)
		}
		if len(d.Unknown) != 0 {
			t.Errorf("%s: sandboxed must always be known: %v", c.name, d.Unknown)
		}
	}
	strict := loadV2(t, `
version: 2
rules:
  - tier: 1
    match:
      tools:
        'git_commit':
          facts: {sandboxed: true}
`)
	if d := strict.Evaluate(Action{Tool: "git_commit"}); d.Tier != Tier1 || d.Facts["sandboxed"] != "true" {
		t.Errorf("sandboxed true: %+v", d)
	}
	if d := strict.Evaluate(Action{Tool: "git_commit", Unsandboxed: true}); d.Tier != Deny {
		t.Errorf("unsandboxed against sandboxed: true: %+v", d)
	}
}

func TestMCPToolsHaveNoGitFacts(t *testing.T) {
	// A catch-all tool regex with a repo fact must not match an MCP call.
	cfg := loadV2(t, `
version: 2
rules:
  - tier: 0
    match:
      tools:
        '.*':
          facts: {repo: '.*'}
`)
	if d := cfg.Evaluate(Action{Tool: "mcp:x/y"}); d.Tier != Tier2 {
		t.Errorf("mcp call matched a repo-fact rule: %v", d)
	}
}

func TestMCPHidden(t *testing.T) {
	cfg := loadV2(t, sampleV2)
	if !cfg.MCPHidden("home-assistant", "ha_restart") {
		t.Error("an unconditional deny rule hides the tool")
	}
	if cfg.MCPHidden("home-assistant", "ha_get_state") {
		t.Error("an allowed tool is listed")
	}
	if cfg.MCPHidden("home-assistant", "ha_call_service") {
		t.Error("an argument-conditional rule must not hide the tool")
	}
	d := loadV2(t, "\nversion: 2\nmcp_default: deny\nrules:\n  - tier: 0\n    match:\n      tools:\n        'mcp:x/ok': {}\n")
	if !d.MCPHidden("x", "other") || d.MCPHidden("x", "ok") {
		t.Error("mcp_default: deny hides everything no unconditional rule allows")
	}
}

func TestProtectedByName(t *testing.T) {
	cfg := loadV2(t, "\nversion: 2\n")
	if !cfg.ProtectedByName("main") || !cfg.ProtectedByName("master") || cfg.ProtectedByName("feature/x") {
		t.Error("default fallback is main and master")
	}
	cfg = loadV2(t, "\nversion: 2\nprotected_fallback: [release/*, main]\n")
	if !cfg.ProtectedByName("release/1.0") || !cfg.ProtectedByName("main") || cfg.ProtectedByName("master") {
		t.Error("custom fallback globs")
	}
}

func TestLoadV2Rejects(t *testing.T) {
	cases := map[string]string{
		"no version":              "\nrules: []\n",
		"version 1":               "\nversion: 1\n",
		"old remotes":             "\nversion: 2\nremotes: []\n",
		"old profiles":            "\nversion: 2\nprofiles: {}\n",
		"old mcp":                 "\nversion: 2\nmcp: {}\n",
		"old tool key":            "\nversion: 2\nrules:\n  - tool: git_push\n    tier: 0\n",
		"no tier":                 "\nversion: 2\nrules:\n  - match: {tools: {git_push: {}}}\n",
		"quoted tier":             "\nversion: 2\nrules:\n  - tier: '0'\n    match: {tools: {git_push: {}}}\n",
		"no tools":                "\nversion: 2\nrules:\n  - tier: 0\n    match: {tools: {}}\n",
		"bad tool regex":          "\nversion: 2\nrules:\n  - tier: 0\n    match: {tools: {'git_(': {}}}\n",
		"unbalanced tool regex":   "\nversion: 2\nrules:\n  - tier: 0\n    match: {tools: {'a)|(b': {}}}\n",
		"unknown fact":            "\nversion: 2\nrules:\n  - tier: 0\n    match: {tools: {git_push: {facts: {rolee: x}}}}\n",
		"unknown key in entry":    "\nversion: 2\nrules:\n  - tier: 0\n    match: {tools: {git_push: {fact: {repo: x}}}}\n",
		"empty arg list":          "\nversion: 2\nrules:\n  - tier: 0\n    match: {tools: {git_push: {args: {branch: []}}}}\n",
		"null arg":                "\nversion: 2\nrules:\n  - tier: 0\n    match: {tools: {git_push: {args: {branch: ~}}}}\n",
		"float arg":               "\nversion: 2\nrules:\n  - tier: 0\n    match: {tools: {git_push: {args: {n: 1.5}}}}\n",
		"bad arg name":            "\nversion: 2\nrules:\n  - tier: 0\n    match: {tools: {git_push: {args: {\"a\\tb\": x}}}}\n",
		"four_eyes without merge": "\nversion: 2\nrules:\n  - tier: 0\n    four_eyes: false\n    match: {tools: {git_push: {}}}\n",
		"bad default":             "\nversion: 2\ndefault: maybe\n",
		"bad protected_fallback":  "\nversion: 2\nprotected_fallback: ['[']\n",
		"duplicate tool key":      "\nversion: 2\nrules:\n  - tier: 0\n    match:\n      tools:\n        git_push: {}\n        git_push: {}\n",
	}
	for name, body := range cases {
		if _, err := loadV2Err(t, body); err == nil {
			t.Errorf("%s: Load accepted it", name)
		}
	}
}

func TestLoadV2ExplainsTheOldFormat(t *testing.T) {
	_, err := loadV2Err(t, "\nremotes:\n  - host: github.com\n")
	if err == nil || !strings.Contains(err.Error(), "version: 2") || !strings.Contains(err.Error(), "remotes") {
		t.Fatalf("the error must point at version: 2 and the removed sections, got %v", err)
	}
}

func TestDefaultsWhenOmitted(t *testing.T) {
	cfg := loadV2(t, "\nversion: 2\n")
	if d := cfg.Evaluate(Action{Tool: "git_push"}); d.Tier != Deny {
		t.Errorf("git default: %v", d)
	}
	if d := cfg.Evaluate(Action{Tool: "mcp:x/y"}); d.Tier != Tier2 {
		t.Errorf("mcp default: %v", d)
	}
}

func TestToolRuleHelper(t *testing.T) {
	cfg := &Config{Rules: []Rule{ToolRule("t", Tier1)}}
	if d := cfg.Evaluate(Action{Tool: "t"}); d.Tier != Tier1 {
		t.Errorf("%v", d)
	}
	if d := cfg.Evaluate(Action{Tool: "u"}); d.Tier != Deny {
		t.Errorf("%v", d)
	}
}

func TestRuleWithoutTierDenies(t *testing.T) {
	r := ToolRule("t", Tier0)
	r.Tier = nil
	if d := (&Config{Rules: []Rule{r}}).Evaluate(Action{Tool: "t"}); d.Tier != Deny {
		t.Errorf("a Go-built rule without a tier must deny, got %v", d)
	}
}

func TestExampleConfigLoadsV2(t *testing.T) {
	cfg, err := Load("../../examples/gatekeeper.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_ = cfg
}

// Decision.Unknown names the facts a candidate rule (tool name and args
// matched) consulted that could not be gathered, sorted and deduplicated, for
// every decision including the defaults.
func TestDecisionReportsUnknownFacts(t *testing.T) {
	cfg := loadV2(t, sampleV2)
	none := facts(map[string]string{})
	d := cfg.Evaluate(Action{Tool: "git_push", Args: map[string]string{"branch": "feature/a", "force": "false"}, Facts: none})
	if d.Rule != "default" || !slices.Equal(d.Unknown, []string{"own_fork", "protected", "repo"}) {
		t.Errorf("forge down: rule %q unknown %q", d.Rule, d.Unknown)
	}
	// A rule whose args did not match is no candidate: its facts are not listed.
	d = cfg.Evaluate(Action{Tool: "git_push", Args: map[string]string{"branch": "chore/a", "force": "false"},
		Facts: facts(map[string]string{"protected": "false"})})
	if !slices.Equal(d.Unknown, []string{"own_fork"}) {
		t.Errorf("unknown %q, want [own_fork]", d.Unknown)
	}
	// The same fact asked by two rules is listed once; a matched decision
	// reports what was unknown on the way to it.
	d = cfg.Evaluate(Action{Tool: "git_push", Args: map[string]string{"branch": "main", "force": "false"},
		Facts: facts(map[string]string{"own_fork": "true"})})
	if d.Rule != "fork push is info" || !slices.Equal(d.Unknown, []string{"protected"}) {
		t.Errorf("rule %q unknown %q", d.Rule, d.Unknown)
	}
	if d := cfg.Evaluate(Action{Tool: "pr_comment"}); d.Unknown != nil {
		t.Errorf("no fact consulted, unknown %q", d.Unknown)
	}
}

func TestSessionHostFact(t *testing.T) {
	cfg := loadV2(t, `
version: 2
rules:
  - tier: 1
    match:
      tools:
        'git_commit':
          facts: {session_host: 'example-host'}
  - tier: 0
    match:
      tools:
        'git_commit':
          facts: {session_host: '()'}
`)
	cases := []struct {
		name string
		a    Action
		tier Tier
	}{
		{"remote session matches", Action{Tool: "git_commit", SessionHost: "example-host"}, Tier1},
		{"other host falls through", Action{Tool: "git_commit", SessionHost: "other-host"}, Deny},
		{"local session never matches the host rule", Action{Tool: "git_commit"}, Tier0},
		{"known with a gathered fact source", Action{Tool: "git_commit", SessionHost: "example-host", Facts: facts(map[string]string{"repo": "x"})}, Tier1},
		{"mcp call falls to mcp_default", Action{Tool: "mcp:m/x", SessionHost: "example-host"}, Tier2},
	}
	for _, c := range cases {
		if d := cfg.Evaluate(c.a); d.Tier != c.tier {
			t.Errorf("%s: tier %v (%s), want %v", c.name, d.Tier, d.Reason, c.tier)
		}
	}
}

func TestSessionHostFactForMCPTools(t *testing.T) {
	cfg := loadV2(t, `
version: 2
rules:
  - name: host reads
    tier: 0
    match:
      tools:
        'mcp:home-assistant/.*':
          facts: {session_host: 'example-host'}
  - name: local only
    tier: 1
    match:
      tools:
        'mcp:local-only/.*':
          facts: {session_host: '()'}
  - name: gathered fact stays unknown
    tier: 0
    match:
      tools:
        'mcp:forge/.*':
          facts: {repo: 'x'}
`)
	cases := []struct {
		name string
		a    Action
		tier Tier
		rule string
	}{
		{"matching host", Action{Tool: "mcp:home-assistant/ha_get_state", SessionHost: "example-host"}, Tier0, "host reads"},
		{"other host", Action{Tool: "mcp:home-assistant/ha_get_state", SessionHost: "other-host"}, Tier2, "mcp_default"},
		{"local session", Action{Tool: "mcp:home-assistant/ha_get_state"}, Tier2, "mcp_default"},
		{"local only rule, local", Action{Tool: "mcp:local-only/x"}, Tier1, "local only"},
		{"local only rule, remote", Action{Tool: "mcp:local-only/x", SessionHost: "example-host"}, Tier2, "mcp_default"},
		{"gathered fact is unknown with a source", Action{Tool: "mcp:forge/x", SessionHost: "example-host", Facts: facts(map[string]string{"repo": "x"})}, Tier2, "mcp_default"},
	}
	for _, c := range cases {
		d := cfg.Evaluate(c.a)
		if d.Tier != c.tier || d.Rule != c.rule {
			t.Errorf("%s: tier %v rule %q (%s), want %v %q", c.name, d.Tier, d.Rule, d.Reason, c.tier, c.rule)
		}
	}
}
