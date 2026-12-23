package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxRememberValue = 256
	maxRememberArgs  = 24
	MaxReasonLength  = 200
	aoeLabelPrefix   = "aoe:"
)

type Option struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Broad bool   `json:"broad,omitempty"`
}

type Group struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Options []Option `json:"options"`
	Default string   `json:"default"`
}

type OfferArg struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type OfferContext struct {
	Title      string
	GitHubHash string
	GitHubURL  string
	ServerURL  string
}

type Offer struct {
	Groups []Group    `json:"groups"`
	Args   []OfferArg `json:"args,omitempty"`
	Allow  bool       `json:"allow"`

	a                       Action
	ctx                     OfferContext
	askedBy                 string
	repo, owner, host, prot string
}

type Choice struct {
	Effect string   `json:"effect"`
	Who    string   `json:"who,omitempty"`
	Covers string   `json:"covers,omitempty"`
	Match  string   `json:"match,omitempty"`
	Where  string   `json:"where,omitempty"`
	Until  string   `json:"until,omitempty"`
	Date   string   `json:"date,omitempty"`
	Then   string   `json:"then,omitempty"`
	Fix    []string `json:"fix,omitempty"`
	Reason string   `json:"reason,omitempty"`
}

func shortEnough(values ...string) bool {
	for _, v := range values {
		if len(v) > maxRememberValue || !utf8.ValidString(v) {
			return false
		}
	}
	return true
}

func (o *Offer) group(id string) (Group, bool) {
	for _, g := range o.Groups {
		if g.ID == id {
			return g, true
		}
	}
	return Group{}, false
}

func (o *Offer) add(id, title, def string, opts ...Option) {
	if len(opts) == 0 {
		return
	}
	if def == "" || !slices.ContainsFunc(opts, func(x Option) bool { return x.ID == def }) {
		def = ""
		if !opts[0].Broad {
			def = opts[0].ID
		}
	}
	o.Groups = append(o.Groups, Group{ID: id, Title: title, Options: opts, Default: def})
}

func isGitCover(tool string) bool { return slices.Contains(gitCoverTools, tool) }

func toolName(tool string) string {
	if IsMCPTool(tool) {
		server, name := splitMCP(tool)
		return name + " of " + server
	}
	return strings.ReplaceAll(tool, "_", " ")
}

func (o *Offer) sessionName() string {
	name := o.a.SessionLabel
	if o.ctx.Title != "" {
		return strconv.Quote(o.ctx.Title) + " (" + name + ")"
	}
	return strconv.Quote(name)
}

func NewOffer(c *Config, a Action, d Decision, ctx OfferContext) *Offer {
	o := &Offer{a: a, ctx: ctx, askedBy: d.AskedBy, Allow: d.Rememberable}
	mcp := IsMCPTool(a.Tool)
	fact := func(name string) string {
		if v, ok := a.fact(name); ok && shortEnough(v) {
			return v
		}
		return ""
	}
	targeted := false
	if isGitCover(a.Tool) {
		targeted = true
		o.repo, o.owner, o.host = fact("repo"), fact("owner"), fact("host")
		if a.Tool == "git_push" || a.Tool == "pr_create" {
			o.prot = fact("protected")
		}
	}
	server, name := splitMCP(a.Tool)
	githubTool := false
	if mcp && server == githubServer && ctx.GitHubHash != "" && a.ServerHash == ctx.GitHubHash {
		if methods, ok := githubCoverTools[name]; ok && (methods == nil || slices.Contains(methods, a.Args["method"])) {
			owner, repo := a.Args["owner"], a.Args["repo"]
			if owner != "" && repo != "" && !strings.Contains(owner+repo, "/") && shortEnough(owner, repo) {
				githubTool, targeted = true, true
				o.repo, o.owner, o.host = "github.com/"+owner+"/"+repo, owner, "github.com"
			}
		}
	}

	who := []Option{{ID: "session", Label: "only this session: " + o.sessionName()}}
	if a.Profile != "" && shortEnough(a.Profile) {
		who = append(who, Option{ID: "profile", Label: "every session with profile " + strconv.Quote(a.Profile), Broad: true})
	}
	if a.SessionHost != "" {
		who = append(who, Option{ID: "host", Label: "every session of remote host " + strconv.Quote(a.SessionHost), Broad: true})
	}
	if !a.Unsandboxed {
		who = append(who, Option{ID: "sandboxed", Label: "EVERY sandboxed session", Broad: true})
	}
	o.add("who", "Who", "session", who...)

	covers := []Option{{ID: CoverTool, Label: "only " + toolName(a.Tool)}}
	if isGitCover(a.Tool) || githubTool {
		covers = append(covers, Option{ID: CoverGit, Label: "gatekeeper's git and PR tools (fetch, push, open, comment, merge)", Broad: true})
		if ctx.GitHubHash != "" {
			covers = append(covers, Option{ID: CoverGitHub, Label: "git and PR tools plus GitHub tools for comments, reviews, PRs and merges (server " + strconv.Quote(ctx.GitHubURL) + ")", Broad: true})
		}
	}
	if githubTool {
		covers = slices.DeleteFunc(covers, func(x Option) bool { return x.ID == CoverGit })
	}
	if mcp {
		covers = append(covers, Option{ID: CoverServer, Label: "ALL tools of server " + strconv.Quote(server) + " (" + strconv.Quote(ctx.ServerURL) + ")", Broad: true})
	}
	o.add("covers", "Covers", CoverTool, covers...)

	var match []Option
	switch {
	case mcp:
		if a.ArgsHash != "" {
			match = []Option{{ID: "call", Label: "exactly this call, same arguments"}}
		}
		for _, k := range a.ArgNames {
			if v, ok := a.Args[k]; ok && shortEnough(k, v) && len(o.Args) < maxRememberArgs {
				o.Args = append(o.Args, OfferArg{k, v})
			}
		}
		if len(o.Args) > 0 {
			match = append(match, Option{ID: "chosen", Label: "the ticked arguments fixed, the others can be anything", Broad: true})
		}
		match = append(match, Option{ID: "any", Label: "ANY arguments", Broad: true})
	case a.Tool == "git_push" && shortEnough(a.Args["branch"]):
		match = []Option{{ID: "exact", Label: "branch " + strconv.Quote(a.Args["branch"])}}
		if o.prot == "false" {
			match = append(match, Option{ID: "any", Label: "any unprotected branch", Broad: true})
		}
	case a.Tool == "pr_create" && shortEnough(a.Args["base"], a.Args["head"]):
		match = []Option{{ID: "exact", Label: "from " + strconv.Quote(a.Args["head"]) + " into " + strconv.Quote(a.Args["base"])}, {ID: "any", Label: "any branches", Broad: true}}
	case a.Tool == "pr_comment" || a.Tool == "pr_merge":
		if shortEnough(a.Args["number"], a.Args["method"]) {
			match = []Option{{ID: "exact", Label: "PR " + a.Args["number"]}, {ID: "any", Label: "any PR", Broad: true}}
		}
	case a.Tool == "git_fetch" || a.Tool == "git_commit":
		match = []Option{{ID: "exact", Label: toolName(a.Tool)}}
	}
	o.add("match", "Which calls (only for a single tool)", "", match...)

	if targeted {
		var where []Option
		if o.repo != "" {
			where = append(where, Option{ID: "repo", Label: strconv.Quote(o.repo)})
		}
		if o.owner != "" && o.host != "" {
			where = append(where, Option{ID: "owner", Label: "every repository of " + strconv.Quote(o.host+"/"+o.owner), Broad: true})
		}
		where = append(where, Option{ID: "anywhere", Label: "ANY repository", Broad: true})
		o.add("where", "Where", "repo", where...)
	}

	o.add("until", "Until", "default",
		Option{ID: "default", Label: "until the session ends (30 days for broader choices)"},
		Option{ID: "hour", Label: "for 1 hour"}, Option{ID: "day", Label: "for 1 day"}, Option{ID: "month", Label: "for 30 days"},
		Option{ID: "date", Label: "until the end of a date", Broad: true}, Option{ID: "forever", Label: "FOREVER", Broad: true})
	o.add("then", "When used (allow)", "notify",
		Option{ID: "notify", Label: "run and notify me"}, Option{ID: "silent", Label: "run silently"})
	return o
}

func (o *Offer) Hash() string {
	b, err := json.Marshal(o)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

var errNotOffered = errors.New("that choice is not offered")

func (o *Offer) pick(id, chosen string) (string, error) {
	g, ok := o.group(id)
	if !ok {
		if chosen != "" {
			return "", fmt.Errorf("%w: %s", errNotOffered, id)
		}
		return "", nil
	}
	if chosen == "" {
		chosen = g.Default
	}
	if !slices.ContainsFunc(g.Options, func(x Option) bool { return x.ID == chosen }) {
		return "", fmt.Errorf("%w: choose %q", errNotOffered, g.Title)
	}
	return chosen, nil
}

func (o *Offer) broad(id, chosen string) bool {
	g, _ := o.group(id)
	return slices.ContainsFunc(g.Options, func(x Option) bool { return x.ID == chosen && x.Broad })
}

func (o *Offer) Build(c Choice, now time.Time) (Remembered, error) {
	var zero Remembered
	switch c.Effect {
	case EffectDeny:
	case EffectAllow:
		if !o.Allow {
			return zero, errors.New("the policy rule that asked does not allow remembering an approval")
		}
	default:
		return zero, errors.New("effect must be allow or deny")
	}
	picks := map[string]string{}
	for id, chosen := range map[string]string{"who": c.Who, "covers": c.Covers, "until": c.Until, "then": c.Then} {
		v, err := o.pick(id, chosen)
		if err != nil {
			return zero, err
		}
		picks[id] = v
	}
	r := Remembered{Effect: c.Effect, Covers: picks["covers"], Created: now.UTC()}
	a := o.a
	var whoText, what, where string

	session := func() {
		if strings.HasPrefix(a.SessionLabel, aoeLabelPrefix) {
			r.SessionLabel = a.SessionLabel
		} else {
			r.SessionID = a.SessionID
		}
		r.Host = a.SessionHost
	}
	switch picks["who"] {
	case "session":
		session()
		whoText = "session " + o.sessionName()
		if a.SessionHost != "" {
			whoText += " on host " + strconv.Quote(a.SessionHost)
		}
	case "profile":
		r.Profile, whoText = a.Profile, "every session with profile "+strconv.Quote(a.Profile)
	case "host":
		r.Host, whoText = a.SessionHost, "every session of remote host "+strconv.Quote(a.SessionHost)
	case "sandboxed":
		r.Sandboxed, whoText = true, "every sandboxed session"
	}

	target := func() error {
		v, err := o.pick("where", c.Where)
		if err != nil {
			return err
		}
		switch v {
		case "repo":
			r.Repo, where = o.repo, " on "+strconv.Quote(o.repo)
		case "owner":
			r.HostName, r.Owner, where = o.host, o.owner, " on every repository of "+strconv.Quote(o.host+"/"+o.owner)
		case "anywhere":
			where = " on ANY repository"
		}
		r.Broad = r.Broad || o.broad("where", v)
		return nil
	}

	switch r.Covers {
	case CoverTool:
		r.Tool, r.AskedBy = a.Tool, o.askedBy
		match, err := o.pick("match", c.Match)
		if err != nil {
			return zero, err
		}
		if match == "" {
			return zero, fmt.Errorf("%w: this call has values too long to remember", errNotOffered)
		}
		r.Broad = r.Broad || o.broad("match", match)
		if what, err = o.matchTool(&r, match, c.Fix); err != nil {
			return zero, err
		}
		if _, ok := o.group("where"); ok {
			if err := target(); err != nil {
				return zero, err
			}
		}
	case CoverGit, CoverGitHub:
		r.Force, r.Protected = "false", "false"
		if a.Tool == "git_push" {
			r.Force, r.Protected = a.Args["force"], o.prot
			if r.Protected == "" && c.Effect == EffectAllow {
				return zero, errors.New("whether the branch is protected is unknown")
			}
		}
		what = "use gatekeeper's git and PR tools (fetch, push, open, comment, merge)"
		if r.Covers == CoverGitHub {
			r.GitHubHash = o.ctx.GitHubHash
			what += " and the GitHub tools for comments, reviews, PRs and merges of " + strconv.Quote(o.ctx.GitHubURL)
		}
		if c.Effect == EffectAllow {
			what += ", pushes " + pushText(r.Force, r.Protected)
		}
		if err := target(); err != nil {
			return zero, err
		}
	case CoverServer:
		server, _ := splitMCP(a.Tool)
		r.Tool, r.ServerHash = a.Tool, a.ServerHash
		what = "use ALL tools of server " + strconv.Quote(server) + o.boundURL(c.Effect)
		if _, ok := o.group("where"); ok {
			where = " on ANY repository"
		}
	}

	for _, id := range []string{"who", "covers"} {
		r.Broad = r.Broad || o.broad(id, picks[id])
	}

	untilText, err := o.expiry(&r, picks["until"], picks["who"], c.Date, now)
	if err != nil {
		return zero, err
	}
	r.Broad = r.Broad || o.broad("until", picks["until"])

	if c.Effect == EffectAllow {
		r.Tier = int(Tier1)
		then := "You are notified each time."
		if picks["then"] == "silent" {
			r.Tier, then = int(Tier0), "It runs silently."
		}
		r.Text = fmt.Sprintf("Allow without asking: %s may %s%s, %s. %s", whoText, what, where, untilText, then)
	} else {
		r.Tier = int(Deny)
		if utf8.RuneCountInString(c.Reason) > MaxReasonLength {
			return zero, errors.New("the reason is too long")
		}
		r.Reason = c.Reason
		r.Text = fmt.Sprintf("Refuse: %s may not %s%s, %s.", whoText, what, where, untilText)
	}
	if r.Broad {
		r.Text = "BROAD. " + r.Text
	}
	return r, nil
}

func (o *Offer) boundURL(effect string) string {
	if effect != EffectAllow {
		return ""
	}
	return " (" + strconv.Quote(o.ctx.ServerURL) + ")"
}

func pushText(force, protected string) string {
	f, p := "not forced", "to unprotected branches only"
	if force == "true" {
		f = "FORCED"
	}
	if protected == "true" {
		p = "to PROTECTED branches"
	}
	return f + " and " + p
}

func (o *Offer) matchTool(r *Remembered, match string, fix []string) (string, error) {
	a := o.a
	allow := r.Effect == EffectAllow
	name := toolName(a.Tool)
	if match != "chosen" && len(fix) > 0 {
		return "", fmt.Errorf("%w: ticked arguments need the ticked-arguments choice", errNotOffered)
	}
	pin := func(keys ...string) {
		for _, k := range keys {
			if v, ok := a.Args[k]; ok {
				if r.Args == nil {
					r.Args = map[string]string{}
				}
				r.Args[k] = v
			}
		}
	}
	if IsMCPTool(a.Tool) {
		r.ServerHash = a.ServerHash
		name = "call " + name + o.boundURL(r.Effect)
		switch match {
		case "call":
			r.ArgsHash = a.ArgsHash
			var parts []string
			for _, arg := range o.Args {
				parts = append(parts, arg.Name+"="+strconv.Quote(arg.Value))
			}
			return name + " with exactly the same arguments: " + strings.Join(parts, ", "), nil
		case "chosen":
			if len(fix) == 0 {
				return "", errors.New("tick at least one argument")
			}
			var fixed, free []string
			for _, k := range fix {
				if !slices.ContainsFunc(o.Args, func(x OfferArg) bool { return x.Name == k }) {
					return "", fmt.Errorf("%w: argument %q", errNotOffered, k)
				}
				pin(k)
				fixed = append(fixed, k+"="+strconv.Quote(a.Args[k]))
			}
			r.ArgNames = slices.Sorted(slices.Values(a.ArgNames))
			for _, k := range r.ArgNames {
				if !slices.Contains(fix, k) {
					free = append(free, strconv.Quote(k))
				}
			}
			text := name + " with " + strings.Join(fixed, ", ")
			if len(free) > 0 {
				text += " (these can be ANYTHING: " + strings.Join(free, ", ") + ")"
			}
			return text, nil
		}
		return name + " with ANY arguments", nil
	}
	switch a.Tool {
	case "git_push":
		if allow && o.prot == "" {
			return "", errors.New("whether the branch is protected is unknown")
		}
		if allow {
			pin("force")
			r.Protected = o.prot
		}
		branch := "any unprotected branch"
		if match == "exact" {
			pin("branch")
			branch = "branch " + strconv.Quote(a.Args["branch"])
		} else {
			r.Protected = "false"
		}
		kind := ""
		if allow {
			kind = " (" + map[bool]string{true: "FORCED", false: "not forced"}[a.Args["force"] == "true"]
			switch r.Protected {
			case "false":
				kind += ", not protected"
			case "true":
				kind += ", PROTECTED"
			}
			kind += ")"
		}
		return "git push " + branch + kind, nil
	case "pr_create":
		if allow {
			pin("draft")
		}
		if match == "exact" {
			pin("base", "head")
			return "open a PR from " + strconv.Quote(a.Args["head"]) + " into " + strconv.Quote(a.Args["base"]), nil
		}
		return "open any PR", nil
	case "pr_comment", "pr_merge":
		if a.Tool == "pr_merge" {
			pin("method")
		}
		verb := map[string]string{"pr_comment": "comment on", "pr_merge": "merge (" + a.Args["method"] + ")"}[a.Tool]
		if match == "exact" {
			pin("number")
			return verb + " PR " + a.Args["number"], nil
		}
		return verb + " any PR", nil
	}
	return name, nil
}

func (o *Offer) expiry(r *Remembered, until, who, date string, now time.Time) (string, error) {
	if until != "date" && date != "" {
		return "", fmt.Errorf("%w: a date needs the date choice", errNotOffered)
	}
	in := func(d time.Duration) string {
		r.Expires = now.Add(d).UTC()
		return "until " + r.Expires.Local().Format("2006-01-02 15:04 MST")
	}
	switch until {
	case "default":
		if who == "session" {
			r.UntilSessionEnds = true
			return "until the session ends", nil
		}
		return in(30 * 24 * time.Hour), nil
	case "hour":
		return in(time.Hour), nil
	case "day":
		return in(24 * time.Hour), nil
	case "month":
		return in(30 * 24 * time.Hour), nil
	case "date":
		d, err := time.ParseInLocation(time.DateOnly, date, time.Local)
		if err != nil {
			return "", errors.New("the date must be YYYY-MM-DD")
		}
		end := d.AddDate(0, 0, 1)
		if !end.After(now) {
			return "", errors.New("the date is in the past")
		}
		r.Expires = end.UTC()
		return "until the end of " + date, nil
	}
	return "forever", nil
}
