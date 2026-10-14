package policy

import "testing"

// Each row is a call the old example config decided; the migrated example must decide it the same way,
// with ONE intended semantic change. Old model: remote role fork (cwrau/*) and upstream (example-upstream-org/*,
// gitlab */*), fork_exists derived from the policy listing any role: fork remote on the same host, so
// every github.com upstream push was tier 2. New model: the real has_own_fork fact, so "push upstream,
// no fork" is tier 1. All other rows are the same situations expressed as gathered facts.
//
// The rows feed `protected` directly. Name-based protection (main/master stay protected even when
// the forge reports them unprotected, as the old protected_branches default did) lives in the tools'
// factsFor and is pinned by tools.TestProtectedNamesStayProtectedWhatEverTheAPISays.
func TestMigratedExampleReplaysTodaysDecisions(t *testing.T) {
	cfg, err := Load("../../examples/gatekeeper.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const (
		own      = "github.com/cwrau/example-repo"
		upstream = "github.com/example-upstream-org/example-repo"
		gitlab   = "gitlab.example.com/example-group/example-repo"
	)
	f := func(repo, protected, hasFork string) FactFunc {
		return facts(map[string]string{"repo": repo, "protected": protected, "has_own_fork": hasFork})
	}
	rows := []struct {
		name string
		a    Action
		want Tier
	}{
		{"commit", Action{Tool: "git_commit"}, Tier0},
		{"fetch own", Action{Tool: "git_fetch", Facts: f(own, "false", "false")}, Tier0},
		{"fetch upstream", Action{Tool: "git_fetch", Facts: f(upstream, "false", "false")}, Tier0},
		{"fetch gitlab", Action{Tool: "git_fetch", Facts: f(gitlab, "false", "false")}, Tier0},
		{"fetch unlisted repo", Action{Tool: "git_fetch", Facts: f("github.com/other/x", "false", "false")}, Deny},
		{"push own fork branch", Action{Tool: "git_push", Args: map[string]string{"force": "false"}, Facts: f(own, "false", "false")}, Tier1},
		{"force push own", Action{Tool: "git_push", Args: map[string]string{"force": "true"}, Facts: f(own, "false", "false")}, Tier2},
		{"push own main (protected)", Action{Tool: "git_push", Args: map[string]string{"force": "false"}, Facts: f(own, "true", "false")}, Tier2},
		{"push upstream, we have a fork", Action{Tool: "git_push", Args: map[string]string{"force": "false"}, Facts: f(upstream, "false", "true")}, Tier2},
		{"push upstream, no fork", Action{Tool: "git_push", Args: map[string]string{"force": "false"}, Facts: f(upstream, "false", "false")}, Tier1},
		{"push gitlab, no fork", Action{Tool: "git_push", Args: map[string]string{"force": "false"}, Facts: f(gitlab, "false", "false")}, Tier1},
		{"push unlisted repo", Action{Tool: "git_push", Args: map[string]string{"force": "false"}, Facts: f("github.com/other/x", "false", "false")}, Deny},
		{"pr create", Action{Tool: "pr_create", Facts: f(upstream, "false", "false")}, Tier1},
		{"pr comment", Action{Tool: "pr_comment", Facts: f(gitlab, "false", "false")}, Tier1},
		{"pr merge", Action{Tool: "pr_merge", Facts: f(own, "false", "false")}, Tier2},
		{"gitlab subgroup is not allowlisted (old */* matched two segments)", Action{Tool: "git_push", Args: map[string]string{"force": "false"}, Facts: f("gitlab.example.com/a/b/c", "false", "false")}, Deny},
		{"unknown repo fact (forge down) is denied", Action{Tool: "git_push", Args: map[string]string{"force": "false"}}, Deny},
		// A failed branch lookup (API error, exhausted lookup budget) leaves protected unknown: the
		// push rules name protected: false, so the push is denied, never run without a human.
		{"push own, protected unknown", Action{Tool: "git_push", Args: map[string]string{"force": "false"},
			Facts: facts(map[string]string{"repo": own, "has_own_fork": "false"})}, Deny},
		{"push upstream without a fork, protected unknown", Action{Tool: "git_push", Args: map[string]string{"force": "false"},
			Facts: facts(map[string]string{"repo": upstream, "has_own_fork": "false"})}, Deny},
	}
	for _, r := range rows {
		if d := cfg.Evaluate(r.a); d.Tier != r.want {
			t.Errorf("%s: tier %v (%s), want %v", r.name, d.Tier, d.Reason, r.want)
		}
	}
}
