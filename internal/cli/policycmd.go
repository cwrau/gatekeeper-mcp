package cli

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

// builtinTools are the tool names gatekeeper itself serves.
var builtinTools = []string{"git_commit", "git_fetch", "git_push", "pr_comment", "pr_create", "pr_merge"}

type kvFlag map[string]string

func (k kvFlag) String() string { return "" }
func (k kvFlag) Set(s string) error {
	name, v, ok := strings.Cut(s, "=")
	if !ok || name == "" {
		return fmt.Errorf("%q is not name=value", s)
	}
	k[name] = v
	return nil
}

func policyCmd(args []string, env Env) error {
	if len(args) == 0 {
		return usageErr("policy: missing subcommand")
	}
	switch args[0] {
	case "test":
		return policyTest(args[1:], env)
	case "list":
		return policyList(args[1:], env)
	}
	return usageErr("policy: unknown subcommand %q", args[0])
}

func loadPolicy(cfgFlag string, env Env) (*policy.Config, error) {
	path, err := ConfigPath(cfgFlag, env.Getenv)
	if err != nil {
		return nil, err
	}
	return policy.Load(path)
}

func policyTest(args []string, env Env) error {
	fs := newFlags("policy test")
	cfgFlag := fs.String("config", "", "config file")
	tool := fs.String("tool", "", "tool name, e.g. git_push or mcp:server/tool")
	profile := fs.String("profile", "", "session profile")
	sessionHost := fs.String("session-host", "", "remote host of the session (empty: a local session)")
	sandboxed := fs.Bool("sandboxed", true, "policy fact sandboxed of the session")
	live := fs.String("live", "", "remote URL: gather its facts from the forge")
	branch := fs.String("branch", "", "branch for the protected fact (with -live)")
	argFlags, factFlags := kvFlag{}, kvFlag{}
	fs.Var(argFlags, "arg", "agent argument name=value (repeatable)")
	fs.Var(factFlags, "fact", "fact name=value (repeatable; unset facts are unknown)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *tool == "" {
		return usageErr("policy test: -tool is required and no positional arguments are accepted")
	}
	var info remote.Info
	if *live != "" {
		if info, err = remote.Parse(*live); err != nil {
			return usageErr("policy test: -live: %v", err)
		}
	}
	cfg, err := loadPolicy(*cfgFlag, env)
	if err != nil {
		return err
	}
	facts := map[string]string{}
	maps.Copy(facts, factFlags)
	if *live != "" {
		src := forge.FactSource(forge.NewGatherer(forge.OSRunner{}))
		if env.Facts != nil {
			src = env.Facts()
		}
		rf, err := src.Repo(context.Background(), info)
		if err != nil {
			return fmt.Errorf("gather facts for %s/%s: %w", info.Host, info.Path, err)
		}
		maps.Copy(facts, map[string]string{
			"host": rf.Host, "repo": rf.Repo, "owner": rf.Owner, "forge": rf.Forge,
			"is_fork": fmt.Sprint(rf.IsFork), "parent": rf.Parent, "own_fork": fmt.Sprint(rf.OwnFork),
			"has_own_fork": fmt.Sprint(rf.HasOwnFork), "default_branch": rf.DefaultBranch, "archived": fmt.Sprint(rf.Archived),
		})
		if *branch != "" {
			// As the tools gather it: a protected_fallback name is always
			// protected, otherwise the forge decides, and a failed lookup leaves
			// the fact unknown (not set).
			if cfg.ProtectedByName(*branch) {
				facts["protected"] = "true"
			} else if v, perr := src.Protected(context.Background(), info, *branch); perr == nil {
				facts["protected"] = fmt.Sprint(v)
			} else {
				fmt.Fprintf(env.Stderr, "protected unknown: %v\n", perr)
			}
		}
	}
	d := cfg.Evaluate(policy.Action{
		Tool: *tool, Profile: *profile, SessionHost: *sessionHost, Unsandboxed: !*sandboxed, Args: argFlags,
		Facts: func(n string) (string, bool) { v, ok := facts[n]; return v, ok },
	})
	fmt.Fprintf(env.Stdout, "tier %s  rule %q\n%s\n", d.Tier, d.Rule, d.Reason)
	for _, k := range slices.Sorted(maps.Keys(d.Facts)) {
		fmt.Fprintf(env.Stdout, "  fact %s = %s\n", k, d.Facts[k])
	}
	if *tool == "pr_merge" {
		fmt.Fprintf(env.Stdout, "  four_eyes = %v\n", d.FourEyes)
	}
	return nil
}

func policyList(args []string, env Env) error {
	fs := newFlags("policy list")
	cfgFlag := fs.String("config", "", "config file")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("policy list: no positional arguments are accepted")
	}
	cfg, err := loadPolicy(*cfgFlag, env)
	if err != nil {
		return err
	}
	for i, r := range cfg.Rules {
		fmt.Fprintf(env.Stdout, "rule %d %q tier %s\n", i, r.Name, *r.Tier)
		for _, pat := range r.ToolPatterns() {
			var hit []string
			for _, t := range builtinTools {
				if pat.Match(t) {
					hit = append(hit, t)
				}
			}
			if len(hit) == 0 {
				hit = []string{"(no built-in tool; proxied mcp:<server>/<tool> names are not listed)"}
			}
			fmt.Fprintf(env.Stdout, "  %s -> %s\n", pat, strings.Join(hit, ", "))
		}
	}
	return nil
}
