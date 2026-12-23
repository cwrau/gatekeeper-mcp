package policy

import (
	"strings"
	"testing"
	"time"
)

const rememberCfg = `
version: 2
default: deny
mcp_default: 2
rules:
  - name: never
    tier: deny
    match:
      tools:
        git_push:
          args: {branch: secret}
  - name: forced
    tier: 2
    match:
      tools:
        git_push:
          args: {force: true}
  - name: locked
    tier: 2
    remember: false
    match:
      tools:
        git_push:
          args: {branch: locked}
  - name: push asks
    tier: 2
    match:
      tools:
        git_push: {}
  - name: pr asks
    tier: 2
    match:
      tools:
        'pr_(create|comment|merge)': {}
  - name: fetch
    tier: 0
    match:
      tools:
        git_fetch: {}
`

var t0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func repoFacts(repo, owner, protected string) FactFunc {
	m := map[string]string{"repo": repo, "owner": owner, "host": "github.com"}
	if protected != "" {
		m["protected"] = protected
	}
	return facts(m)
}

func push(branch, force, repo, protected string) Action {
	return Action{
		Tool: "git_push", SessionID: "s1", SessionLabel: "aoe:0123456789abcdef",
		Args:  map[string]string{"repo_path": "/w", "remote": "origin", "branch": branch, "force": force},
		Facts: repoFacts(repo, "me", protected),
	}
}

func basePush() Action { return push("feat/x", "false", "github.com/me/app", "false") }

func mustBuild(t *testing.T, cfg *Config, a Action, c Choice) Remembered {
	t.Helper()
	o := NewOffer(cfg, a, cfg.Evaluate(a), OfferContext{})
	r, err := o.Build(c, t0)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	r.ID = "r1"
	return r
}

func with(cfg *Config, rules ...Remembered) *Config {
	return cfg.WithRemembered(rules, func() time.Time { return t0 })
}

func wantTier(t *testing.T, cfg *Config, a Action, tier Tier) Decision {
	t.Helper()
	d := cfg.Evaluate(a)
	if d.Tier != tier {
		t.Fatalf("tier = %s (%s), want %s", d.Tier, d.Rule, tier)
	}
	return d
}

func TestRememberedNarrowestAllow(t *testing.T) {
	cfg := loadV2(t, rememberCfg)
	r := mustBuild(t, cfg, basePush(), Choice{Effect: EffectAllow})
	c := with(cfg, r)
	d := wantTier(t, c, basePush(), Tier1)
	if d.Rule != "remembered:r1" || d.Remembered != "r1" {
		t.Fatalf("decision %+v", d)
	}
	other := basePush()
	other.SessionLabel = "aoe:ffffffffffffffff"
	remoteSameLabel := basePush()
	remoteSameLabel.SessionHost = "box"
	for name, a := range map[string]Action{
		"other branch":    push("feat/y", "false", "github.com/me/app", "false"),
		"forced":          push("feat/x", "true", "github.com/me/app", "false"),
		"protected":       push("feat/x", "false", "github.com/me/app", "true"),
		"other repo":      push("feat/x", "false", "github.com/me/other", "false"),
		"other session":   other,
		"host same label": remoteSameLabel,
	} {
		if d := c.Evaluate(a); d.Tier != Tier2 {
			t.Errorf("%s: tier %s by %s, want 2", name, d.Tier, d.Rule)
		}
	}
}

func TestRememberedSilentTierAndExpiry(t *testing.T) {
	cfg := loadV2(t, rememberCfg)
	r := mustBuild(t, cfg, basePush(), Choice{Effect: EffectAllow, Then: "silent", Until: "hour"})
	wantTier(t, with(cfg, r), basePush(), Tier0)
	late := cfg.WithRemembered([]Remembered{r}, func() time.Time { return t0.Add(time.Hour) })
	wantTier(t, late, basePush(), Tier2)
}

func TestRememberedAllowNeverOverridesDenyOrOptOut(t *testing.T) {
	cfg := loadV2(t, rememberCfg)
	broad := mustBuild(t, cfg, basePush(), Choice{Effect: EffectAllow, Who: "sandboxed", Covers: "git", Where: "anywhere", Until: "forever"})
	if !broad.Broad {
		t.Fatal("not marked broad")
	}
	c := with(cfg, broad)
	wantTier(t, c, push("secret", "false", "github.com/me/app", "false"), Deny)
	wantTier(t, c, push("locked", "false", "github.com/me/app", "false"), Tier2)
	wantTier(t, c, push("feat/y", "false", "github.com/them/x", "false"), Tier1)
	wantTier(t, c, push("feat/y", "true", "github.com/them/x", "false"), Tier2)
	wantTier(t, c, push("main", "false", "github.com/them/x", "true"), Tier2)
	wantTier(t, c, Action{Tool: "nothing", SessionLabel: "aoe:0123456789abcdef"}, Deny)
}

func TestRememberedSingleToolIsBoundToTheAskingRule(t *testing.T) {
	cfg := loadV2(t, rememberCfg)
	r := mustBuild(t, cfg, basePush(), Choice{Effect: EffectAllow, Match: "any"})
	c := with(cfg, r)
	wantTier(t, c, push("feat/y", "false", "github.com/me/app", "false"), Tier1)
	edited := loadV2(t, strings.Replace(rememberCfg, "git_push: {}", "git_push: {facts: {forge: github}}", 1))
	a := basePush()
	a.Facts = facts(map[string]string{"repo": "github.com/me/app", "owner": "me", "host": "github.com", "protected": "false", "forge": "github"})
	wantTier(t, with(edited, r), a, Tier2)
}

func TestRememberedDeny(t *testing.T) {
	cfg := loadV2(t, rememberCfg)
	r := mustBuild(t, cfg, basePush(), Choice{Effect: EffectDeny, Reason: "not that one"})
	allow := mustBuild(t, cfg, basePush(), Choice{Effect: EffectAllow, Covers: "git", Where: "anywhere"})
	allow.ID = "r2"
	c := with(cfg, allow, r)
	d := wantTier(t, c, basePush(), Deny)
	if !strings.Contains(d.Reason, "not that one") {
		t.Fatalf("reason %q", d.Reason)
	}
	wantTier(t, c, push("feat/x", "true", "github.com/me/app", "false"), Deny)
	wantTier(t, c, push("feat/x", "false", "github.com/Me/App", "false"), Deny)
	unknown := basePush()
	unknown.Facts = facts(map[string]string{"protected": "false"})
	wantTier(t, c, unknown, Tier2)
}

func TestRememberedGitCoverAndOwner(t *testing.T) {
	cfg := loadV2(t, rememberCfg)
	r := mustBuild(t, cfg, basePush(), Choice{Effect: EffectAllow, Covers: "git", Where: "owner"})
	c := with(cfg, r)
	comment := Action{Tool: "pr_comment", SessionID: "s1", SessionLabel: "aoe:0123456789abcdef", Args: map[string]string{"number": "3"}, Facts: repoFacts("github.com/me/other", "me", "")}
	wantTier(t, c, comment, Tier1)
	comment.Facts = repoFacts("github.com/them/other", "them", "")
	wantTier(t, c, comment, Tier2)
}

func mcp(tool, hash string, args map[string]string) Action {
	names := sortedKeys(args)
	return Action{
		Tool: tool, SessionID: "s1", SessionLabel: "work", ServerHash: hash,
		Args: args, ArgNames: names, ArgsHash: strings.Join(names, ",") + "=" + strings.Join(values(args, names), ","),
	}
}

func values(m map[string]string, keys []string) []string {
	var out []string
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

func TestRememberedMCPMatching(t *testing.T) {
	cfg := loadV2(t, rememberCfg)
	a := mcp("mcp:ha/call", "h1", map[string]string{"domain": "light", "entity": "a"})
	call := mustBuild(t, cfg, a, Choice{Effect: EffectAllow})
	if call.SessionID != "s1" || call.SessionLabel != "" {
		t.Fatalf("a label that is not an aoe one is not stable: %+v", call)
	}
	c := with(cfg, call)
	wantTier(t, c, a, Tier1)
	wantTier(t, c, mcp("mcp:ha/call", "h1", map[string]string{"domain": "light", "entity": "b"}), Tier2)
	wantTier(t, c, mcp("mcp:ha/call", "h2", a.Args), Tier2)

	chosen := mustBuild(t, cfg, a, Choice{Effect: EffectAllow, Match: "chosen", Fix: []string{"domain"}})
	c = with(cfg, chosen)
	wantTier(t, c, mcp("mcp:ha/call", "h1", map[string]string{"domain": "light", "entity": "b"}), Tier1)
	wantTier(t, c, mcp("mcp:ha/call", "h1", map[string]string{"domain": "lock", "entity": "a"}), Tier2)
	wantTier(t, c, mcp("mcp:ha/call", "h1", map[string]string{"domain": "light"}), Tier2)
	wantTier(t, c, mcp("mcp:ha/call", "h1", map[string]string{"domain": "light", "entity": "a", "extra": "1"}), Tier2)

	server := mustBuild(t, cfg, a, Choice{Effect: EffectAllow, Covers: "server"})
	wantTier(t, with(cfg, server), mcp("mcp:ha/restart", "h1", nil), Tier1)
	wantTier(t, with(cfg, server), mcp("mcp:ha/restart", "h2", nil), Tier2)

	deny := mustBuild(t, cfg, a, Choice{Effect: EffectDeny, Match: "chosen", Fix: []string{"domain"}})
	wantTier(t, with(cfg, deny), mcp("mcp:ha/call", "h1", map[string]string{"domain": "LIGHT", "entity": "a"}), Deny)
}

func TestRememberedGitHubCover(t *testing.T) {
	cfg := loadV2(t, rememberCfg)
	o := NewOffer(cfg, basePush(), cfg.Evaluate(basePush()), OfferContext{GitHubHash: "gh", GitHubURL: "http://127.0.0.1:4750/mcp"})
	r, err := o.Build(Choice{Effect: EffectAllow, Covers: "github"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	c := with(cfg, r)
	args := func(owner, repo string, more ...string) map[string]string {
		m := map[string]string{"owner": owner, "repo": repo}
		for i := 0; i+1 < len(more); i += 2 {
			m[more[i]] = more[i+1]
		}
		return m
	}
	on := func(tool, hash string, m map[string]string) Action {
		a := mcp("mcp:github/"+tool, hash, m)
		a.SessionLabel = "aoe:0123456789abcdef"
		return a
	}
	wantTier(t, c, on("add_issue_comment", "gh", args("Me", "App")), Tier1)
	wantTier(t, c, on("pull_request_review_write", "gh", args("me", "app", "method", "create")), Tier1)
	for name, a := range map[string]Action{
		"other repo":     on("add_issue_comment", "gh", args("me", "other")),
		"other server":   on("add_issue_comment", "evil", args("me", "app")),
		"not listed":     on("push_files", "gh", args("me", "app")),
		"fork":           on("fork_repository", "gh", args("me", "app")),
		"thread resolve": on("pull_request_review_write", "gh", args("me", "app", "method", "resolve_thread")),
		"no repo":        on("add_issue_comment", "gh", map[string]string{"owner": "me"}),
	} {
		if d := c.Evaluate(a); d.Tier != Tier2 {
			t.Errorf("%s: tier %s by %s, want 2", name, d.Tier, d.Rule)
		}
	}
}

func TestOfferRefusesWhatItDidNotOffer(t *testing.T) {
	cfg := loadV2(t, rememberCfg)
	o := NewOffer(cfg, basePush(), cfg.Evaluate(basePush()), OfferContext{})
	for name, c := range map[string]Choice{
		"no effect":         {},
		"github not there":  {Effect: EffectAllow, Covers: "github"},
		"server for git":    {Effect: EffectAllow, Covers: "server"},
		"unknown who":       {Effect: EffectAllow, Who: "everyone"},
		"host of local":     {Effect: EffectAllow, Who: "host"},
		"empty profile":     {Effect: EffectAllow, Who: "profile"},
		"session end broad": {Effect: EffectAllow, Who: "sandboxed", Until: "session"},
		"past date":         {Effect: EffectAllow, Until: "date", Date: "2026-02-01"},
		"bad then":          {Effect: EffectAllow, Then: "loud"},
	} {
		if _, err := o.Build(c, t0); err == nil {
			t.Errorf("%s: built", name)
		}
	}
	locked := push("locked", "false", "github.com/me/app", "false")
	lo := NewOffer(cfg, locked, cfg.Evaluate(locked), OfferContext{})
	if _, err := lo.Build(Choice{Effect: EffectAllow}, t0); err == nil {
		t.Error("allow built for a remember: false rule")
	}
	if _, err := lo.Build(Choice{Effect: EffectDeny}, t0); err != nil {
		t.Errorf("deny: %v", err)
	}
	long := push(strings.Repeat("a", 300), "false", "github.com/me/app", "false")
	if _, err := NewOffer(cfg, long, cfg.Evaluate(long), OfferContext{}).Build(Choice{Effect: EffectAllow}, t0); err == nil {
		t.Error("built with an over-long value")
	}
}

func TestOfferSentence(t *testing.T) {
	cfg := loadV2(t, rememberCfg)
	o := NewOffer(cfg, basePush(), cfg.Evaluate(basePush()), OfferContext{Title: "fix login"})
	r, err := o.Build(Choice{Effect: EffectAllow}, t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"fix login"`, "aoe:0123456789abcdef", "git push", `"feat/x"`, "github.com/me/app", "not forced", "until the session ends", "notified"} {
		if !strings.Contains(r.Text, want) {
			t.Errorf("sentence %q lacks %q", r.Text, want)
		}
	}
	if r.Broad || !r.UntilSessionEnds {
		t.Fatalf("%+v", r)
	}
}

func TestRememberedDenySurvivesArgumentAndDefinitionChanges(t *testing.T) {
	cfg := loadV2(t, rememberCfg)
	a := mcp("mcp:ha/call", "h1", map[string]string{"domain": "lock", "entity": "a"})
	chosen := mustBuild(t, cfg, a, Choice{Effect: EffectDeny, Match: "chosen", Fix: []string{"domain"}})
	c := with(cfg, chosen)
	wantTier(t, c, mcp("mcp:ha/call", "h1", map[string]string{"domain": "lock", "entity": "a", "zz": "1"}), Deny)
	wantTier(t, c, mcp("mcp:ha/call", "h1", map[string]string{"domain": "lock"}), Deny)
	wantTier(t, c, mcp("mcp:ha/call", "h1", map[string]string{"Domain": "lock"}), Deny)
	wantTier(t, c, mcp("mcp:ha/call", "h2", a.Args), Deny)
	object := mcp("mcp:ha/call", "h1", map[string]string{"entity": "a"})
	object.ArgNames = []string{"domain", "entity"}
	wantTier(t, c, object, Deny)
	wantTier(t, c, mcp("mcp:ha/call", "h1", map[string]string{"domain": "light"}), Tier2)
	if strings.Contains(chosen.Text, "http") {
		t.Errorf("a deny must not read as bound to a URL: %q", chosen.Text)
	}

	server := mustBuild(t, cfg, a, Choice{Effect: EffectDeny, Covers: "server"})
	wantTier(t, with(cfg, server), mcp("mcp:ha/restart", "h2", nil), Deny)
}

func TestRememberedGitHubToolKeepsWhere(t *testing.T) {
	cfg := loadV2(t, rememberCfg)
	args := func(repo string) map[string]string { return map[string]string{"owner": "me", "repo": repo} }
	a := mcp("mcp:github/add_issue_comment", "gh", args("app"))
	o := NewOffer(cfg, a, cfg.Evaluate(a), OfferContext{GitHubHash: "gh"})
	r, err := o.Build(Choice{Effect: EffectAllow, Match: "any"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Text, "github.com/me/app") {
		t.Errorf("sentence names no repository: %q", r.Text)
	}
	c := with(cfg, r)
	wantTier(t, c, a, Tier1)
	wantTier(t, c, mcp("mcp:github/add_issue_comment", "gh", args("other")), Tier2)
}

func TestRememberedAllowNeedsKnownProtection(t *testing.T) {
	cfg := loadV2(t, rememberCfg)
	a := push("feat/x", "false", "github.com/me/app", "")
	o := NewOffer(cfg, a, cfg.Evaluate(a), OfferContext{})
	if _, err := o.Build(Choice{Effect: EffectAllow}, t0); err == nil {
		t.Error("allow built without knowing whether the branch is protected")
	}
}

func TestRememberedDenyWithUnknownFactAsks(t *testing.T) {
	cfg := loadV2(t, rememberCfg)
	fetch := Action{Tool: "git_fetch", SessionID: "s1", SessionLabel: "aoe:0123456789abcdef", Facts: repoFacts("github.com/me/app", "me", "")}
	r := mustBuild(t, cfg, fetch, Choice{Effect: EffectDeny})
	fetch.Facts = facts(map[string]string{})
	wantTier(t, with(cfg, r), fetch, Tier2)
}

func TestRememberedOwnerDenyCoversSubgroups(t *testing.T) {
	cfg := loadV2(t, rememberCfg)
	at := func(owner string) Action {
		a := basePush()
		a.Facts = facts(map[string]string{"repo": "github.com/" + owner + "/app", "owner": owner, "host": "github.com", "protected": "false"})
		return a
	}
	deny := mustBuild(t, cfg, at("group"), Choice{Effect: EffectDeny, Covers: "git", Where: "owner"})
	wantTier(t, with(cfg, deny), at("group/sub"), Deny)
	wantTier(t, with(cfg, deny), at("groupie"), Tier2)
	allow := mustBuild(t, cfg, at("group"), Choice{Effect: EffectAllow, Covers: "git", Where: "owner"})
	wantTier(t, with(cfg, allow), at("group/sub"), Tier2)
}
