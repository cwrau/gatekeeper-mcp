package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

const (
	EffectAllow = "allow"
	EffectDeny  = "deny"
)

const (
	CoverTool   = "tool"
	CoverGit    = "git"
	CoverGitHub = "github"
	CoverServer = "server"
)

const rememberedPrefix = "remembered:"

var gitCoverTools = []string{"git_fetch", "git_push", "pr_create", "pr_comment", "pr_merge"}

var githubCoverTools = map[string][]string{
	"add_issue_comment":                 nil,
	"add_reply_to_pull_request_comment": nil,
	"add_comment_to_pending_review":     nil,
	"pull_request_review_write":         {"create", "submit_pending", "delete_pending"},
	"update_issue_comment":              nil,
	"create_pull_request":               nil,
	"update_pull_request":               nil,
	"update_pull_request_branch":        nil,
	"merge_pull_request":                nil,
}

const githubServer = "github"

type Remembered struct {
	ID     string `json:"id"`
	Effect string `json:"effect"`
	Tier   int    `json:"tier"`
	Reason string `json:"reason,omitempty"`

	SessionLabel string `json:"session_label,omitempty"`
	SessionID    string `json:"session_id,omitempty"`
	Profile      string `json:"profile,omitempty"`
	Host         string `json:"host,omitempty"`
	Sandboxed    bool   `json:"sandboxed,omitempty"`

	Covers     string            `json:"covers"`
	Tool       string            `json:"tool,omitempty"`
	Args       map[string]string `json:"args,omitempty"`
	ArgNames   []string          `json:"arg_names,omitempty"`
	ArgsHash   string            `json:"args_hash,omitempty"`
	ServerHash string            `json:"server_hash,omitempty"`
	GitHubHash string            `json:"github_hash,omitempty"`
	Force      string            `json:"force,omitempty"`
	Protected  string            `json:"protected,omitempty"`
	Repo       string            `json:"repo,omitempty"`
	HostName   string            `json:"host_name,omitempty"`
	Owner      string            `json:"owner,omitempty"`
	AskedBy    string            `json:"asked_by,omitempty"`

	Created          time.Time `json:"created"`
	Expires          time.Time `json:"expires,omitzero"`
	UntilSessionEnds bool      `json:"until_session_ends,omitempty"`
	Text             string    `json:"text"`
	Broad            bool      `json:"broad,omitempty"`
}

func (c *Config) WithRemembered(rules []Remembered, now func() time.Time) *Config {
	out := *c
	out.remembered, out.now = slices.Clone(rules), now
	return &out
}

func (r Rule) Fingerprint() string {
	type tool struct {
		Name        string
		Args, Facts map[string][]string
	}
	flat := func(sets []namedSet) map[string][]string {
		out := map[string][]string{}
		for _, s := range sets {
			for _, p := range s.set {
				out[s.name] = append(out[s.name], p.src)
			}
		}
		return out
	}
	v := struct {
		Tier  string
		Tools []tool
	}{}
	if r.Tier != nil {
		v.Tier = r.Tier.String()
	}
	for _, t := range r.tools {
		v.Tools = append(v.Tools, tool{t.name.src, flat(t.args), flat(t.facts)})
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

func splitMCP(tool string) (server, name string) {
	server, name, _ = strings.Cut(strings.TrimPrefix(tool, "mcp:"), "/")
	return server, name
}

type ruleMatch struct {
	a       Action
	deny    bool
	no      bool
	unknown bool
	used    map[string]string
}

func (m *ruleMatch) equal(have, want string) bool {
	if m.deny {
		return strings.EqualFold(have, want)
	}
	return have == want
}

func (m *ruleMatch) require(ok bool) {
	if !ok {
		m.no = true
	}
}

func (m *ruleMatch) fact(name string, ok func(string) bool) {
	if m.no {
		return
	}
	v, known := m.a.fact(name)
	if !known {
		m.unknown = true
		return
	}
	if !ok(v) {
		m.no = true
		return
	}
	m.used[name] = v
}

func (m *ruleMatch) who(r Remembered) {
	a := m.a
	named := false
	if r.SessionLabel != "" {
		named = true
		m.require(a.SessionLabel == r.SessionLabel && a.SessionHost == r.Host)
	}
	if r.SessionID != "" {
		named = true
		m.require(a.SessionID == r.SessionID && a.SessionHost == r.Host)
	}
	if r.Profile != "" {
		named = true
		m.require(a.Profile == r.Profile)
	}
	if r.Host != "" {
		named = true
		m.require(a.SessionHost == r.Host)
	}
	if r.Sandboxed {
		named = true
		m.require(!a.Unsandboxed)
	}
	m.require(named)
}

func (m *ruleMatch) where(r Remembered) {
	if r.Repo != "" {
		m.fact("repo", func(v string) bool { return strings.EqualFold(v, r.Repo) })
	}
	if r.Owner != "" {
		m.fact("host", func(v string) bool { return strings.EqualFold(v, r.HostName) })
		m.fact("owner", func(v string) bool {
			return strings.EqualFold(v, r.Owner) || (m.deny && strings.HasPrefix(strings.ToLower(v), strings.ToLower(r.Owner)+"/"))
		})
	}
}

func (m *ruleMatch) arg(name string) (string, bool) {
	if v, ok := m.a.Args[name]; ok || !m.deny {
		return v, ok
	}
	for k, v := range m.a.Args {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

func (m *ruleMatch) unreadable(name string) bool {
	if _, ok := m.arg(name); ok {
		return false
	}
	return slices.ContainsFunc(m.a.ArgNames, func(k string) bool { return strings.EqualFold(k, name) })
}

func (m *ruleMatch) pins(r Remembered) {
	for k, v := range r.Args {
		if m.deny && m.unreadable(k) {
			continue
		}
		have, ok := m.arg(k)
		m.require(ok && m.equal(have, v))
	}
	if r.Protected != "" {
		m.fact("protected", func(v string) bool { return v == r.Protected })
	}
}

func (m *ruleMatch) github(r Remembered) {
	server, name := splitMCP(m.a.Tool)
	methods, listed := githubCoverTools[name]
	m.require(server == githubServer && listed && r.GitHubHash != "" && (m.deny || m.a.ServerHash == r.GitHubHash))
	if methods != nil {
		method, _ := m.arg("method")
		m.require(slices.ContainsFunc(methods, func(x string) bool { return m.equal(method, x) }))
	}
	m.githubTarget(r)
}

func (m *ruleMatch) githubTarget(r Remembered) {
	owner, _ := m.arg("owner")
	repo, _ := m.arg("repo")
	m.require(owner != "" && repo != "" && !strings.Contains(owner, "/") && !strings.Contains(repo, "/"))
	if r.Repo != "" {
		m.require(strings.EqualFold("github.com/"+owner+"/"+repo, r.Repo))
	}
	if r.Owner != "" {
		m.require(strings.EqualFold(r.HostName, "github.com") && strings.EqualFold(owner, r.Owner))
	}
}

func (r Remembered) match(a Action, now time.Time) ruleMatch {
	m := ruleMatch{a: a, deny: r.Effect == EffectDeny, used: map[string]string{}}
	m.require(r.Expires.IsZero() || now.Before(r.Expires))
	m.who(r)
	switch r.Covers {
	case CoverTool:
		m.require(a.Tool == r.Tool)
		m.pins(r)
		if !IsMCPTool(r.Tool) {
			m.where(r)
			break
		}
		m.require(m.deny || (r.ServerHash != "" && a.ServerHash == r.ServerHash))
		m.require(r.ArgsHash == "" || a.ArgsHash == r.ArgsHash)
		m.require(m.deny || r.ArgNames == nil || slices.Equal(slices.Sorted(slices.Values(a.ArgNames)), r.ArgNames))
		if r.Repo != "" || r.Owner != "" {
			m.githubTarget(r)
		}
	case CoverGit, CoverGitHub:
		if r.Covers == CoverGitHub && IsMCPTool(a.Tool) {
			m.github(r)
			break
		}
		m.require(slices.Contains(gitCoverTools, a.Tool))
		if a.Tool == "git_push" && !m.deny {
			m.require(a.Args["force"] == r.Force)
			m.fact("protected", func(v string) bool { return v == r.Protected })
		}
		m.where(r)
	case CoverServer:
		server, _ := splitMCP(a.Tool)
		want, _ := splitMCP(r.Tool)
		m.require(IsMCPTool(a.Tool) && server == want && (m.deny || (r.ServerHash != "" && a.ServerHash == r.ServerHash)))
	default:
		m.no = true
	}
	return m
}

func (c *Config) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *Config) applyRemembered(a Action, d Decision) Decision {
	if d.Tier == Deny || len(c.remembered) == 0 {
		return d
	}
	now := c.clock()
	blocked := false
	for _, r := range c.remembered {
		if r.Effect != EffectDeny {
			continue
		}
		switch m := r.match(a, now); {
		case m.no:
		case m.unknown:
			blocked = true
		default:
			reason := "denied by a remembered rule"
			if r.Reason != "" {
				reason += ": " + r.Reason
			}
			return Decision{Tier: Deny, Rule: rememberedPrefix + r.ID, Reason: reason, Facts: m.used, Remembered: r.ID}
		}
	}
	if blocked && d.Tier < Tier2 {
		return Decision{Tier: Tier2, Rule: d.Rule, Reason: "a remembered refusal could not be checked", FourEyes: d.FourEyes, Facts: d.Facts, AskedBy: d.AskedBy}
	}
	if d.Tier != Tier2 || blocked || !d.Rememberable {
		return d
	}
	for _, r := range c.remembered {
		if r.Effect != EffectAllow || (r.Covers == CoverTool && r.AskedBy != d.AskedBy) {
			continue
		}
		m := r.match(a, now)
		if m.no || m.unknown {
			continue
		}
		tier := Tier1
		if r.Tier == int(Tier0) {
			tier = Tier0
		}
		return Decision{Tier: tier, Rule: rememberedPrefix + r.ID, Reason: "allowed by a remembered rule", FourEyes: d.FourEyes, Facts: m.used, Remembered: r.ID, AskedBy: d.AskedBy, Rememberable: true}
	}
	return d
}
