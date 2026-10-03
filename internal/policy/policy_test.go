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

	"github.com/cwrau/gatekeeper-mcp/internal/remote"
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
remotes:
  - host: github.com
    path: cwrau/*
    role: fork
    forge: github
  - host: github.com
    path: upstream/*
    role: upstream
    forge: github
    four_eyes: false
rules:
  - tool: git_commit
    tier: 0
  - tool: git_push
    match:
      force: true
    tier: 2
  - tool: git_push
    match:
      role: fork
      protected: false
    tier: 1
  - tool: pr_merge
    tier: 2
profiles:
  strict:
    rules:
      - tool: git_push
        tier: deny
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

const goodRemotes = `remotes:
  - host: github.com
    path: cwrau/*
    role: fork
    forge: github
`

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
		"approval:\n  base_url: https://x\naudit_path: /a\nsessions_path: /s\n" + goodRemotes
}

func withRules(rules string) string { return header + goodRemotes + "rules:\n" + rules }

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
	tail := "audit_path: /a\nsessions_path: /s\n" + goodRemotes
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
	cases := []struct {
		a    Action
		want Tier
	}{
		{Action{Tool: "git_commit"}, Tier0},
		{Action{Tool: "git_push", Role: "fork", Force: true}, Tier2},
		{Action{Tool: "git_push", Role: "fork"}, Tier1},
		{Action{Tool: "git_push", Role: "fork", Protected: true}, Deny},
		{Action{Tool: "pr_merge", Role: "upstream"}, Tier2},
		{Action{Tool: "pr_comment"}, Deny},
		{Action{Tool: "git_push", Role: "fork", Profile: "strict"}, Deny},
		{Action{Tool: "git_commit", Profile: "strict"}, Tier0},
		{Action{Tool: ""}, Deny},
		{Action{Tool: "rm_rf"}, Deny},
		{Action{Tool: "git_push", Role: "upstream"}, Deny},
		// Unknown non-empty profile must not silently fall back to global rules.
		{Action{Tool: "git_commit", Profile: "typo"}, Deny},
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

func TestEvaluateProfileBeforeGlobalFirstMatchWins(t *testing.T) {
	y := header + goodRemotes + `rules:
  - tool: git_push
    tier: 0
  - tool: git_push
    tier: deny
profiles:
  loose:
    rules:
      - tool: git_push
        match:
          force: true
        tier: 2
      - tool: git_push
        tier: 1
      - tool: git_push
        tier: deny
  tight:
    rules:
      - tool: git_commit
        tier: 0
`
	c := load(t, y)
	cases := []struct {
		a    Action
		want Tier
	}{
		// Global rule 1 says 0, profile must win.
		{Action{Tool: "git_push", Profile: "loose", Force: true}, Tier2},
		{Action{Tool: "git_push", Profile: "loose"}, Tier1},
		// Without profile: first global rule wins, not the later deny.
		{Action{Tool: "git_push"}, Tier0},
		// Profile with no matching rule falls through to global rules.
		{Action{Tool: "git_push", Profile: "tight"}, Tier0},
	}
	for _, tc := range cases {
		if got := c.Evaluate(tc.a).Tier; got != tc.want {
			t.Errorf("%+v: got %v, want %v", tc.a, got, tc.want)
		}
	}
}

func TestEvaluateMatchFields(t *testing.T) {
	y := withRules(`  - tool: git_push
    match:
      fork_exists: true
    tier: 2
  - tool: git_push
    match:
      role: upstream
      fork_exists: false
    tier: 1
`)
	c := load(t, y)
	cases := []struct {
		a    Action
		want Tier
	}{
		{Action{Tool: "git_push", ForkExists: true}, Tier2},
		{Action{Tool: "git_push", Role: "upstream"}, Tier1},
		{Action{Tool: "git_push", Role: "fork"}, Deny},
	}
	for _, tc := range cases {
		if got := c.Evaluate(tc.a).Tier; got != tc.want {
			t.Errorf("%+v: got %v, want %v", tc.a, got, tc.want)
		}
	}
}

func TestTierParsing(t *testing.T) {
	ok := map[string]Tier{"deny": Deny, "0": Tier0, "1": Tier1, "2": Tier2}
	for in, want := range ok {
		c := load(t, withRules("  - tool: git_commit\n    tier: "+in+"\n"))
		if got := c.Evaluate(Action{Tool: "git_commit"}).Tier; got != want {
			t.Errorf("tier %s: got %v, want %v", in, got, want)
		}
	}
	for _, in := range []string{"3", "-1", `"1"`, `'deny'`, `"0"`, "yes", "true", "1.0", "0x1", "DENY", "[1]", "{a: 1}", "null", "~", ""} {
		loadErr(t, withRules("  - tool: git_commit\n    tier: "+in+"\n"), "tier")
	}
	// missing tier must not default to the permissive zero value Tier0
	loadErr(t, withRules("  - tool: git_commit\n"), "tier")
}

func TestTierString(t *testing.T) {
	for tier, want := range map[Tier]string{Deny: "deny", Tier0: "0", Tier1: "1", Tier2: "2"} {
		if tier.String() != want {
			t.Errorf("%d: got %q, want %q", int(tier), tier.String(), want)
		}
	}
}

func TestMatchRemoteAndOptions(t *testing.T) {
	c := load(t, sample)
	r, ok := c.MatchRemote(remote.Info{Host: "github.com", Path: "cwrau/proj"})
	if !ok || r.Role != "fork" || !r.FourEyesRequired() {
		t.Fatalf("fork remote: %+v %v", r, ok)
	}
	r, ok = c.MatchRemote(remote.Info{Host: "github.com", Path: "upstream/x"})
	if !ok || r.FourEyesRequired() {
		t.Fatalf("upstream remote: %+v %v", r, ok)
	}
	if _, ok := c.MatchRemote(remote.Info{Host: "evil.example", Path: "cwrau/x"}); ok {
		t.Fatal("unlisted host matched")
	}
	if _, ok := c.MatchRemote(remote.Info{Host: "github.com", Path: "other/x"}); ok {
		t.Fatal("unlisted owner matched")
	}
	r, ok = c.MatchRemote(remote.Info{Host: "github.com", Path: "cwrau/proj"})
	if !ok {
		t.Fatal("fork remote vanished")
	}
	if !r.IsProtected("main") || !r.IsProtected("master") || r.IsProtected("feat/x") {
		t.Fatal("default protected branches wrong")
	}
}

func TestFourEyesDefaultsTrue(t *testing.T) {
	var r Remote
	if !r.FourEyesRequired() {
		t.Fatal("four_eyes must default to true")
	}
}

func TestMatchRemoteStarDoesNotCrossSegments(t *testing.T) {
	c := load(t, sample)
	for _, p := range []string{"cwrau/a/b", "cwrau/", "cwrau", "/cwrau/x", "cwrau/x/"} {
		if r, ok := c.MatchRemote(remote.Info{Host: "github.com", Path: p}); ok {
			t.Errorf("path %q matched %+v", p, r)
		}
	}
	// A bare `*` pattern also must not span segments.
	y := header + "remotes:\n  - host: github.com\n    path: '*'\n    role: fork\n    forge: github\n"
	c = load(t, y)
	if _, ok := c.MatchRemote(remote.Info{Host: "github.com", Path: "a/b"}); ok {
		t.Fatal("`*` crossed a path separator")
	}
	if _, ok := c.MatchRemote(remote.Info{Host: "github.com", Path: "a"}); !ok {
		t.Fatal("`*` should match a single segment")
	}
}

func TestMatchRemoteCaseInsensitivePolicySide(t *testing.T) {
	y := header + "remotes:\n  - host: GitHub.COM\n    path: CWrau/*\n    role: fork\n    forge: github\n"
	c := load(t, y)
	if _, ok := c.MatchRemote(remote.Info{Host: "github.com", Path: "cwrau/x"}); !ok {
		t.Fatal("mixed-case policy entry did not match lowercase remote")
	}
}

func TestMatchRemotePortIsPartOfHost(t *testing.T) {
	y := header + `remotes:
  - host: gitlab.example.com:2222
    path: '*/*'
    role: upstream
    forge: gitlab
  - host: github.com
    path: cwrau/*
    role: fork
    forge: github
`
	c := load(t, y)
	if _, ok := c.MatchRemote(remote.Info{Host: "gitlab.example.com:2222", Path: "a/b"}); !ok {
		t.Fatal("port-qualified host did not match")
	}
	for _, h := range []string{"gitlab.example.com", "gitlab.example.com:22", "gitlab.example.com:2222:1", "x.gitlab.example.com:2222", "github.com:443"} {
		if r, ok := c.MatchRemote(remote.Info{Host: h, Path: "cwrau/b"}); ok {
			t.Errorf("host %q matched %+v", h, r)
		}
	}
	// Portless entry must not match a ported host (no port stripping).
	if _, ok := c.MatchRemote(remote.Info{Host: "github.com:8443", Path: "cwrau/x"}); ok {
		t.Fatal("port was stripped during matching")
	}
}

func TestRemoteValidation(t *testing.T) {
	remoteYAML := func(body string) string { return header + "remotes:\n" + body }
	entry := func(host, path, role, forge string) string {
		var b strings.Builder
		b.WriteString("  - ")
		first := true
		add := func(k, v string) {
			if v == "-" {
				return
			}
			if !first {
				b.WriteString("    ")
			}
			first = false
			b.WriteString(k + ": " + v + "\n")
		}
		add("host", host)
		add("path", path)
		add("role", role)
		add("forge", forge)
		return b.String()
	}
	cases := map[string]struct{ y, want string }{
		"empty remotes list":    {header + "remotes: []\n", "remotes"},
		"missing remotes":       {header, "remotes"},
		"remotes null":          {header + "remotes:\n", "remotes"},
		"missing host":          {remoteYAML(entry("-", "a/*", "fork", "github")), "host"},
		"missing path":          {remoteYAML(entry("github.com", "-", "fork", "github")), "path"},
		"missing role":          {remoteYAML(entry("github.com", "a/*", "-", "github")), "role"},
		"bad role":              {remoteYAML(entry("github.com", "a/*", "origin", "github")), "role"},
		"missing forge":         {remoteYAML(entry("github.com", "a/*", "fork", "-")), "forge"},
		"bad forge":             {remoteYAML(entry("github.com", "a/*", "fork", "gitea")), "forge"},
		"bad glob":              {remoteYAML(entry("github.com", "'a/[x'", "fork", "github")), "pattern"},
		"bad glob escape":       {remoteYAML(entry("github.com", `'a/\'`, "fork", "github")), "pattern"},
		"host with path":        {remoteYAML(entry("github.com/x", "a/*", "fork", "github")), "host"},
		"host with wildcard":    {remoteYAML(entry("'*.github.com'", "a/*", "fork", "github")), "host"},
		"host with userinfo":    {remoteYAML(entry("x@github.com", "a/*", "fork", "github")), "host"},
		"host with space":       {remoteYAML(entry("'git hub.com'", "a/*", "fork", "github")), "host"},
		"host empty port":       {remoteYAML(entry("'github.com:'", "a/*", "fork", "github")), "host"},
		"host non-numeric port": {remoteYAML(entry("github.com:ssh", "a/*", "fork", "github")), "host"},
		"host port zero":        {remoteYAML(entry("github.com:0", "a/*", "fork", "github")), "host"},
		"host port too big":     {remoteYAML(entry("github.com:65536", "a/*", "fork", "github")), "host"},
		"host non-ascii":        {remoteYAML(entry("'gıthub.com'", "a/*", "fork", "github")), "host"},
		"path non-ascii":        {remoteYAML(entry("github.com", "'ä/*'", "fork", "github")), "path"},
		"duplicate remote":      {remoteYAML(entry("github.com", "a/*", "fork", "github") + entry("GitHub.com", "A/*", "upstream", "github")), "duplicate"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) { loadErr(t, tc.y, tc.want) })
	}
}

func TestProtectedBranches(t *testing.T) {
	y := header + `remotes:
  - host: github.com
    path: a/*
    role: fork
    forge: github
    protected_branches:
      - release/*
      - prod
`
	c := load(t, y)
	r, ok := c.MatchRemote(remote.Info{Host: "github.com", Path: "a/b"})
	if !ok {
		t.Fatal("no match")
	}
	for br, want := range map[string]bool{"release/1.0": true, "prod": true, "main": false, "release/a/b": false, "feat/x": false} {
		if got := r.IsProtected(br); got != want {
			t.Errorf("IsProtected(%q) = %v, want %v", br, got, want)
		}
	}
	// A malformed pattern in a hand-built Remote must fail closed.
	if !(Remote{ProtectedBranches: []string{"["}}).IsProtected("anything") {
		t.Fatal("malformed protected pattern must fail closed (protected)")
	}
	loadErr(t, header+`remotes:
  - host: github.com
    path: a/*
    role: fork
    forge: github
    protected_branches:
      - "[x"
`, "protected_branches")
}

func TestUnknownKeysRejected(t *testing.T) {
	cases := map[string]string{
		"top level":        sample + "bogus: 1\n",
		"listen":           strings.Replace(sample, "admin_socket: /tmp/g.sock", "admin_socket: /tmp/g.sock\n  extra: 1", 1),
		"approval":         strings.Replace(sample, "base_url: https://gate.example.com", "base_url: https://gate.example.com\n  extra: 1", 1),
		"remote":           strings.Replace(sample, "role: fork\n", "role: fork\n    extra: 1\n", 1),
		"rule":             withRules("  - tool: git_commit\n    tier: 0\n    extra: 1\n"),
		"match typo":       withRules("  - tool: git_push\n    mach:\n      force: true\n    tier: 0\n"),
		"match key":        withRules("  - tool: git_push\n    match:\n      forced: true\n    tier: 0\n"),
		"profile":          sample + "  extra:\n    bogus: 1\n",
		"profile rule key": sample + "  extra:\n    rules:\n      - tool: git_push\n        tier: 0\n        zzz: 1\n",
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
	loadErr(t, strings.Replace(sample, "role: fork\n", "role: fork\n    role: upstream\n", 1), "already defined")
	loadErr(t, withRules("  - tool: git_push\n    tool: git_commit\n    tier: 0\n"), "already defined")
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
	loadErr(t, withRules("  - tier: 0\n"), "tool")
	loadErr(t, withRules("  - tool: rm_rf\n    tier: 0\n"), "unknown tool")
	loadErr(t, withRules("  - tool: git_push\n    match:\n      role: origin\n    tier: 0\n"), "role")
	loadErr(t, sample+"  extra:\n    rules:\n      - tool: git_push\n        tier: 7\n", "tier")
	loadErr(t, sample+"  extra2:\n    rules:\n      - tool: rm_rf\n        tier: 0\n", "unknown tool")
	loadErr(t, sample+"  extra3:\n    rules:\n      - tool: git_push\n", "tier")
	loadErr(t, sample+"  '':\n    rules: []\n", "profile")
}

func TestNotifyCommandValidation(t *testing.T) {
	ok := header + goodRemotes + "notify_command:\n  - agent-notification\n  - --urgent\n"
	c := load(t, ok)
	if len(c.NotifyCommand) != 2 || c.NotifyCommand[0] != "agent-notification" {
		t.Fatalf("notify_command lost: %v", c.NotifyCommand)
	}
	loadErr(t, header+goodRemotes+"notify_command:\n  - ''\n", "notify_command")
	loadErr(t, header+goodRemotes+"notify_command:\n  - ok\n  - ''\n", "notify_command")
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
	if got := c.Evaluate(Action{Tool: "git_push", Role: "fork"}).Tier; got != Tier1 {
		t.Fatalf("example fork push: got %v, want 1", got)
	}
	if got := c.Evaluate(Action{Tool: "git_push", Role: "fork", Protected: true}).Tier; got != Tier2 {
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
	c := &Config{Rules: []Rule{{Tool: "git_commit", Tier: TierPtr(Tier1)}}}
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

func TestRemotePathGlobRejectsClassesAndEscapes(t *testing.T) {
	for _, p := range []string{`'cwrau[^a]*'`, `'[a-z]/x'`, `'a]'`, `'a\*'`, `'cwrau\/x'`} {
		y := header + "remotes:\n  - host: github.com\n    path: " + p + "\n    role: fork\n    forge: github\n"
		loadErr(t, y, "not allowed")
	}
	// * and ? still work and stay within one segment.
	y := header + "remotes:\n  - host: github.com\n    path: 'cwr?u/pro*'\n    role: fork\n    forge: github\n"
	c := load(t, y)
	if _, ok := c.MatchRemote(remote.Info{Host: "github.com", Path: "cwrau/project"}); !ok {
		t.Fatal("? and * pattern did not match")
	}
	if _, ok := c.MatchRemote(remote.Info{Host: "github.com", Path: "cwr/u/project"}); ok {
		t.Fatal("? crossed a separator")
	}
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
	mk := func(limits string) string { return header + goodRemotes + limits }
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
func baseWith(extra string) string { return header + goodRemotes + extra }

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
