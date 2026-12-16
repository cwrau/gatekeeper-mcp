package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

const policyHeader = `
listen:
  mcp: 0.0.0.0:8787
  approval: 127.0.0.1:8788
  admin_socket: /tmp/g.sock
approval:
  base_url: https://gate.example.com
audit_path: /tmp/audit.jsonl
sessions_path: /tmp/sessions.json
`

func writeConfig(t *testing.T, policyYAML string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(policyHeader+policyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

type fakeFacts struct {
	repo      forge.RepoFacts
	repoErr   error
	protected bool
	protErr   error
	asked     []string
}

func (f *fakeFacts) Forge(context.Context, string) (string, error) { return "github", nil }
func (f *fakeFacts) Repo(_ context.Context, info remote.Info) (forge.RepoFacts, error) {
	f.asked = append(f.asked, "repo "+info.Host+"/"+info.Path)
	return f.repo, f.repoErr
}
func (f *fakeFacts) Protected(_ context.Context, _ remote.Info, branch string) (bool, error) {
	f.asked = append(f.asked, "protected "+branch)
	return f.protected, f.protErr
}
func (f *fakeFacts) Forget(remote.Info) {}

// runCLI runs the CLI and returns stdout and the exit code; stderr is
// appended to the output so usage text can be asserted too.
func runCLI(t *testing.T, args ...string) (string, int) {
	t.Helper()
	return runCLIWith(t, nil, args...)
}

func runCLIWith(t *testing.T, facts func() forge.FactSource, args ...string) (string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Run(args, Env{
		Stdout: &out, Stderr: &errb,
		Getenv: func(string) string { return "" },
		Facts:  facts,
	})
	return out.String() + errb.String(), code
}

func TestPolicyTestOffline(t *testing.T) {
	cfg := writeConfig(t, `
version: 2
rules:
  - name: feature pushes
    tier: 1
    match:
      tools:
        git_push:
          args: {branch: 'feature/.*'}
          facts: {repo: 'github\.com/example-user/[^/]+', protected: false}
`)
	out, code := runCLI(t, "policy", "test", "-config", cfg, "-tool", "git_push",
		"-arg", "branch=feature/a", "-fact", "repo=github.com/example-user/x", "-fact", "protected=false")
	if code != ExitOK || !strings.Contains(out, "tier 1") || !strings.Contains(out, "feature pushes") {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	out, _ = runCLI(t, "policy", "test", "-config", cfg, "-tool", "git_push", "-arg", "branch=feature/a")
	if !strings.Contains(out, "deny") || !strings.Contains(out, "default") {
		t.Fatalf("unknown facts must fall through to the default:\n%s", out)
	}
}

func TestPolicyTestLive(t *testing.T) {
	cfg := writeConfig(t, `
version: 2
rules:
  - name: own repo feature pushes
    tier: 1
    match:
      tools:
        git_push:
          args: {branch: 'feature/.*'}
          facts: {repo: 'github\.com/example-user/x', archived: false, protected: false}
`)
	fake := &fakeFacts{repo: forge.RepoFacts{
		Host: "github.com", Repo: "github.com/example-user/x", Owner: "example-user", Forge: "github",
		DefaultBranch: "main",
	}}
	facts := func() forge.FactSource { return fake }
	out, code := runCLIWith(t, facts, "policy", "test", "-config", cfg, "-tool", "git_push",
		"-arg", "branch=feature/a", "-live", "https://github.com/example-user/x.git", "-branch", "feature/a")
	if code != ExitOK || !strings.Contains(out, "tier 1") || !strings.Contains(out, "own repo feature pushes") {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	for _, want := range []string{"fact repo = github.com/example-user/x", "fact protected = false", "fact archived = false"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if len(fake.asked) != 2 || fake.asked[0] != "repo github.com/example-user/x" || fake.asked[1] != "protected feature/a" {
		t.Errorf("fact source asked %v", fake.asked)
	}

	// A protected branch must not match the rule that requires protected: false.
	fake.protected = true
	out, _ = runCLIWith(t, facts, "policy", "test", "-config", cfg, "-tool", "git_push",
		"-arg", "branch=feature/a", "-live", "https://github.com/example-user/x.git", "-branch", "feature/a")
	if !strings.Contains(out, "deny") || strings.Contains(out, "own repo feature pushes") {
		t.Fatalf("protected branch must fall to the default:\n%s", out)
	}

	// A protected_fallback name (main) is protected whatever the API says, as
	// the tools gather it, and the API is not asked for it.
	fake.protected, fake.asked = false, nil
	out, _ = runCLIWith(t, facts, "policy", "test", "-config", cfg, "-tool", "git_push",
		"-arg", "branch=feature/a", "-live", "https://github.com/example-user/x.git", "-branch", "main")
	if !strings.Contains(out, "deny") || strings.Contains(out, "own repo feature pushes") || slices.Contains(fake.asked, "protected main") {
		t.Fatalf("main must stay protected although the API says not (asked %v):\n%s", fake.asked, out)
	}

	// A failing branch lookup leaves protected unknown (not false) for a
	// branch outside protected_fallback, as the tools gather it: the rule that
	// needs protected: false does not match.
	fake.protected, fake.protErr = false, errors.New("forge lookup budget exhausted, try again later")
	out, _ = runCLIWith(t, facts, "policy", "test", "-config", cfg, "-tool", "git_push",
		"-arg", "branch=feature/a", "-live", "https://github.com/example-user/x.git", "-branch", "feature/a")
	if !strings.Contains(out, "deny") || strings.Contains(out, "own repo feature pushes") || strings.Contains(out, "fact protected") {
		t.Fatalf("a failed branch lookup must leave protected unknown:\n%s", out)
	}
	fake.protErr = nil

	// A failing repo lookup is an error, not a silent offline run.
	fake.repoErr = errors.New("gh: not logged in")
	out, code = runCLIWith(t, facts, "policy", "test", "-config", cfg, "-tool", "git_push",
		"-live", "https://github.com/example-user/x.git")
	if code != ExitError || !strings.Contains(out, "gather facts") {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
}

func TestPolicyList(t *testing.T) {
	cfg := writeConfig(t, `
version: 2
rules:
  - name: git
    tier: 0
    match:
      tools:
        'git_(commit|push)': {}
  - name: prs
    tier: 1
    match:
      tools:
        'pr_.*': {}
  - name: proxied
    tier: 2
    match:
      tools:
        'mcp:x/.*': {}
`)
	out, code := runCLI(t, "policy", "list", "-config", cfg)
	if code != ExitOK {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	for _, want := range []string{
		`rule 0 "git" tier 0`,
		"git_(commit|push) -> git_commit, git_push",
		`rule 1 "prs" tier 1`,
		"pr_.* -> pr_comment, pr_create, pr_merge",
		`rule 2 "proxied" tier 2`,
		"mcp:x/.* -> (no built-in tool; proxied mcp:<server>/<tool> names are not listed)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "git_fetch") {
		t.Errorf("git_fetch matches no rule:\n%s", out)
	}
}

func TestPolicyUsageErrors(t *testing.T) {
	cfg := writeConfig(t, "version: 2\nrules: []\n")
	for _, args := range [][]string{
		{"policy"},
		{"policy", "bogus"},
		{"policy", "test", "-config", cfg},
		{"policy", "test", "-config", cfg, "-tool", "git_push", "-arg", "nope"},
		{"policy", "test", "-config", cfg, "-tool", "git_push", "-fact", "nope"},
		{"policy", "test", "-config", cfg, "-tool", "git_push", "-live", "not a url"},
		{"policy", "test", "-config", cfg, "-tool", "git_push", "extra"},
		{"policy", "list", "-config", cfg, "extra"},
	} {
		out, code := runCLI(t, args...)
		if code != ExitUsage || !strings.Contains(out, "usage:") || !strings.Contains(out, "gatekeeper policy test") {
			t.Errorf("%v: exit %d, output:\n%s", args, code, out)
		}
	}
}

func TestPolicyTestSessionHost(t *testing.T) {
	cfg := writeConfig(t, `
version: 2
rules:
  - name: remote commits
    tier: 1
    match:
      tools:
        git_commit:
          facts: {session_host: 'example-host'}
`)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"matching host", []string{"-session-host", "example-host"}, "remote commits"},
		{"other host", []string{"-session-host", "other-host"}, "default"},
		{"local session", nil, "default"},
	}
	for _, c := range cases {
		args := append([]string{"policy", "test", "-config", cfg, "-tool", "git_commit"}, c.args...)
		out, code := runCLI(t, args...)
		if code != ExitOK || !strings.Contains(out, c.want) {
			t.Errorf("%s: exit %d, output:\n%s", c.name, code, out)
		}
	}
	out, _ := runCLI(t, "policy", "test", "-config", cfg, "-tool", "git_commit", "-session-host", "example-host")
	if !strings.Contains(out, "fact session_host = example-host") {
		t.Errorf("fact not shown:\n%s", out)
	}
}

func TestPolicyTestSandboxed(t *testing.T) {
	cfg := writeConfig(t, `
version: 2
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
		args []string
		want string
	}{
		{"host session", []string{"-sandboxed=false"}, "host sessions"},
		{"default is sandboxed", nil, "default"},
		{"explicit sandboxed", []string{"-sandboxed=true"}, "default"},
		{"remote host session", []string{"-sandboxed=false", "-session-host", "example-host"}, "default"},
	}
	for _, c := range cases {
		args := append([]string{"policy", "test", "-config", cfg, "-tool", "pr_merge"}, c.args...)
		out, code := runCLI(t, args...)
		if code != ExitOK || !strings.Contains(out, c.want) {
			t.Errorf("%s: exit %d, output:\n%s", c.name, code, out)
		}
	}
	out, _ := runCLI(t, "policy", "test", "-config", cfg, "-tool", "pr_merge", "-sandboxed=false")
	if !strings.Contains(out, "fact sandboxed = false") || !strings.Contains(out, "four_eyes = false") {
		t.Errorf("output:\n%s", out)
	}
}
