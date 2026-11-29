// Package tools implements the MCP tool handlers. Every argument comes from an
// untrusted sandboxed agent: names are validated before they reach git or a
// forge CLI, the repository is resolved through the session's path map and its
// git config is checked before any git runs, and every action goes through the
// gate (policy decision, audit, approval). Errors returned to the agent carry
// container paths only; audit records and approval facts keep host paths.
//
// The sandbox can replace repository paths at any time. Pushes are bound to a
// commit id that gitexec reads through os.Root beneath the mapped root, so a
// push can only send the validated commit. Commit and fetch cannot be bound
// that way: gitexec re-checks the repository identity right before git starts
// and after it exits, and a swap in place only while git runs can still make
// host git operate on another repository the host user can reach (see the
// gitexec package doc). A detected change (gitexec.ErrTampered) is audited as
// "tamper-detected" and calls Deps.OnTamper, which is meant to revoke the
// session and alert the human; without OnTamper the gate sends the "alert".
package tools

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
	"github.com/cwrau/gatekeeper-mcp/internal/pathmap"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

// Bounds on what flows into approval facts. The approval page shows every
// value in full, so oversized input is rejected, never truncated (truncation
// would hide content from the approver).
const (
	maxTitleRunes     = 256
	maxTextBytes      = 16 << 10 // commit messages, PR bodies, comment bodies
	maxFacts          = 32
	maxFactKeyRunes   = 64
	maxFactValueBytes = 16 << 10
	maxPathBytes      = 4096
	maxNameBytes      = 256
	shadowDirName     = ".gatekeeper-shadow"
)

var (
	errInput           = errors.New("invalid input")
	errShadowReachable = errors.New("shadow directory would be reachable from the sandbox: map a narrower root")
)

// AllRoots, if set, returns the mapped host roots of every session; the shadow
// directory must not be reachable from any of them (nil: only the caller's roots).
// OnTamper, if set, is called once per detected repository tampering with a
// reason free of host paths and at most 500 runes long (gate.BoundReason); it
// must alert the human itself (the gate's alert is then suppressed).
type Deps struct {
	Gate     *gate.Gate
	Policy   func() *policy.Config
	Git      gitexec.Runner
	Forges   map[string]forge.Forge
	Facts    forge.FactSource // nil: gathered facts are unknown (rules naming them never match)
	Sign     bool
	AllRoots func() []string
	OnTamper func(sess session.Session, reason string)
	Scratch  *scratch.Manager
	DiffDir  string
}

type CommitInput struct {
	RepoPath string `json:"repo_path" jsonschema:"container path of the repository"`
	Message  string `json:"message" jsonschema:"commit message"`
}

type PushInput struct {
	RepoPath string `json:"repo_path" jsonschema:"container path of the repository"`
	Remote   string `json:"remote" jsonschema:"name of a configured remote"`
	Branch   string `json:"branch" jsonschema:"local branch to push to the same-named remote branch"`
	Force    bool   `json:"force,omitempty" jsonschema:"force push (requires manual approval)"`
}

type FetchInput struct {
	RepoPath string `json:"repo_path" jsonschema:"container path of the repository"`
	Remote   string `json:"remote" jsonschema:"name of a configured remote"`
}

type PRCreateInput struct {
	RepoPath string `json:"repo_path" jsonschema:"container path of the repository"`
	Remote   string `json:"remote" jsonschema:"remote whose repository receives the PR/MR"`
	Title    string `json:"title" jsonschema:"PR/MR title"`
	Body     string `json:"body" jsonschema:"PR/MR description"`
	Base     string `json:"base" jsonschema:"target branch"`
	Head     string `json:"head" jsonschema:"source branch, or owner:branch for GitHub forks"`
	Draft    bool   `json:"draft,omitempty" jsonschema:"open as a draft"`
}

type PRCommentInput struct {
	RepoPath string `json:"repo_path" jsonschema:"container path of the repository"`
	Remote   string `json:"remote" jsonschema:"remote whose repository holds the PR/MR"`
	Number   int    `json:"number" jsonschema:"PR or MR number"`
	Body     string `json:"body" jsonschema:"comment text"`
}

type PRMergeInput struct {
	RepoPath string `json:"repo_path" jsonschema:"container path of the repository"`
	Remote   string `json:"remote" jsonschema:"remote whose repository holds the PR/MR"`
	Number   int    `json:"number" jsonschema:"PR or MR number"`
	Method   string `json:"method" jsonschema:"merge, squash or rebase"`
}

type repoCtx struct {
	repo gitexec.Repo
	urls map[string]string
}

type target struct {
	name, rawURL string
	info         remote.Info
}

func inputErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errInput, fmt.Sprintf(format, a...))
}

// checkLen bounds a field before any validator echoes it into an error or the audit log.
func checkLen(field, s string, max int) error {
	if len(s) > max {
		return inputErr("%s is longer than %d bytes", field, max)
	}
	return nil
}

func checkName(field, s string, valid func(string) error) error {
	if err := checkLen(field, s, maxNameBytes); err != nil {
		return err
	}
	if err := valid(s); err != nil {
		return fmt.Errorf("%w: %s: %w", errInput, field, err)
	}
	return nil
}

// checkText bounds free text (bytes) and requires valid UTF-8 without NUL.
func checkText(field, s string, required bool) error {
	switch {
	case len(s) > maxTextBytes:
		return inputErr("%s is longer than %d bytes", field, maxTextBytes)
	case !utf8.ValidString(s):
		return inputErr("%s is not valid UTF-8", field)
	case strings.ContainsRune(s, 0):
		return inputErr("%s contains a NUL byte", field)
	case required && strings.TrimSpace(s) == "":
		return inputErr("%s must not be empty", field)
	}
	return nil
}

func checkTitle(s string) error {
	switch {
	case len(s) > maxTitleRunes*utf8.UTFMax, !utf8.ValidString(s):
		return inputErr("title must be valid UTF-8 of at most %d characters", maxTitleRunes)
	case utf8.RuneCountInString(s) > maxTitleRunes:
		return inputErr("title is longer than %d characters", maxTitleRunes)
	case strings.ContainsFunc(s, unicode.IsControl):
		return inputErr("title contains control characters")
	case strings.TrimSpace(s) == "":
		return inputErr("title must not be empty")
	}
	return nil
}

// checkFacts enforces the approval-page bounds on a complete description.
func checkFacts(facts map[string]string) error {
	if len(facts) > maxFacts {
		return inputErr("too many facts (%d, max %d)", len(facts), maxFacts)
	}
	for k, v := range facts {
		if utf8.RuneCountInString(k) > maxFactKeyRunes {
			return inputErr("fact key longer than %d characters", maxFactKeyRunes)
		}
		if len(v) > maxFactValueBytes {
			return inputErr("fact %q is longer than %d bytes", k, maxFactValueBytes)
		}
	}
	return nil
}

func (d *Deps) policy() (*policy.Config, error) {
	if d.Policy == nil {
		return nil, errors.New("no policy loaded")
	}
	cfg := d.Policy()
	if cfg == nil {
		return nil, errors.New("no policy loaded")
	}
	return cfg, nil
}

func within(root, p string) bool {
	return p == root || strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/")
}

// shadowBase is <parent of the mapped root containing hostRepo>/.gatekeeper-shadow: it
// stays in the same tree for the host's includeIf "gitdir:" identity rules, and
// must not overlap any mapped root (as given or symlink-resolved) of the session
// or of the other host roots in others (every session's roots).
func shadowBase(pm []session.PathPair, others []string, hostRepo string) (string, error) {
	root, err := pathmap.RootOf(pm, hostRepo)
	if err != nil {
		return "", err
	}
	return shadowBaseOf(root, pm, others)
}

// shadowBaseOf is shadowBase for the symlink-resolved mapped root root.
func shadowBaseOf(root string, pm []session.PathPair, others []string) (string, error) {
	base := filepath.Join(filepath.Dir(root), shadowDirName)
	hosts := slices.Clone(others)
	for _, p := range pm {
		hosts = append(hosts, p.Host)
	}
	for _, h := range hosts {
		if !filepath.IsAbs(h) {
			return "", fmt.Errorf("mapped root %q is not absolute", h)
		}
		roots := []string{filepath.Clean(h)}
		if r, err := filepath.EvalSymlinks(h); err == nil {
			roots = append(roots, r)
		}
		for _, r := range roots {
			if within(r, base) || within(base, r) {
				return "", errShadowReachable
			}
		}
	}
	return base, nil
}

// ShadowBases returns, sorted and deduplicated, every shadow base a tool call
// of the given sessions can use: one per resolvable mapped root whose base is
// not reachable from any mapped root of any of the sessions. It is meant for a
// janitor calling gitexec.SweepShadows; bases that would be refused are left out.
func ShadowBases(all []session.Session) []string {
	var hosts []string
	for _, s := range all {
		for _, p := range s.PathMap {
			hosts = append(hosts, p.Host)
		}
	}
	var out []string
	for _, s := range all {
		for _, p := range s.PathMap {
			root, err := filepath.EvalSymlinks(p.Host)
			if err != nil || !filepath.IsAbs(root) {
				continue
			}
			if base, err := shadowBaseOf(root, s.PathMap, hosts); err == nil && !slices.Contains(out, base) {
				out = append(out, base)
			}
		}
	}
	slices.Sort(out)
	return out
}

func (d *Deps) prepare(ctx context.Context, sess session.Session, cfg *policy.Config, containerPath string) (*repoCtx, error) {
	if err := checkLen("repo_path", containerPath, maxPathBytes); err != nil {
		return nil, err
	}
	hostRepo, err := pathmap.Resolve(sess.PathMap, containerPath)
	if err != nil {
		return nil, err
	}
	gitDir, commonDir, err := pathmap.GitDirs(sess.PathMap, hostRepo)
	if err != nil {
		return nil, err
	}
	var others []string
	if d.AllRoots != nil {
		others = d.AllRoots()
	}
	base, err := shadowBase(sess.PathMap, others, hostRepo)
	if err != nil {
		return nil, err
	}
	entries, bare, err := gitsafe.LoadRepoConfigFull(ctx, gitDir, commonDir)
	if err != nil {
		return nil, err
	}
	if err := gitsafe.CheckConfig(entries, cfg.RepoConfigAllow); err != nil {
		return nil, err
	}
	root, err := pathmap.RootOf(sess.PathMap, commonDir)
	if err != nil {
		return nil, err
	}
	// Every root of this session and of any other session: the host's hooks must run from none.
	mapped := slices.Clone(others)
	for _, p := range sess.PathMap {
		mapped = append(mapped, p.Host)
	}
	return &repoCtx{
		repo: gitexec.Repo{
			WorkTree: hostRepo, GitDir: gitDir, CommonDir: commonDir, Entries: entries, ShadowBase: base, Root: root,
			HostHooks: cfg.GitHooks == policy.GitHooksHost, RepoConfigAllow: cfg.RepoConfigAllow, MappedRoots: mapped, BareEntries: bare,
		},
		urls: gitsafe.RemoteURLs(entries),
	}, nil
}

// target resolves a remote name to its validated URL. It does not allowlist:
// whether the destination is allowed is the policy's decision (a rule must
// say yes, everything else gets the default).
func (d *Deps) target(rc *repoCtx, name string) (target, error) {
	if err := checkName("remote", name, gitsafe.ValidRemoteName); err != nil {
		return target{}, err
	}
	raw, ok := rc.urls[name]
	if !ok {
		return target{}, fmt.Errorf("remote %q is not configured", name)
	}
	info, err := remote.Parse(raw)
	if err != nil {
		return target{}, fmt.Errorf("remote %q has an unsupported URL", name)
	}
	return target{name: name, rawURL: raw, info: info}, nil
}

// forgeFor returns the forge client of t's host, detected by the fact source.
func (d *Deps) forgeFor(ctx context.Context, t target) (forge.Forge, error) {
	if d.Facts == nil {
		return nil, errors.New("no forge detection configured")
	}
	name, err := d.Facts.Forge(ctx, t.info.Host)
	if err != nil {
		return nil, err
	}
	f, ok := d.Forges[name]
	if !ok || f == nil {
		return nil, fmt.Errorf("no %s forge client configured", name)
	}
	return f, nil
}

// errNoForge is the result of a Run that must never be reached: the call was
// denied by the policy, so no forge client was looked up.
var errNoForge = errors.New("no forge client for a denied call")

// forgeUnlessDenied returns t's forge client, or nil without any forge call
// when dec denies (the gate then denies and audits the call). A lookup failure
// is rejected (audited).
func (c *call) forgeUnlessDenied(ctx context.Context, t target, dec policy.Decision) (forge.Forge, error) {
	if dec.Tier == policy.Deny {
		return nil, nil
	}
	fg, err := c.d.forgeFor(ctx, t)
	if err != nil {
		return nil, c.reject(err)
	}
	return fg, nil
}

// factsFor returns the lookup of the facts a rule may ask for. host needs no
// API; protected is true when the branch name matches protected_fallback or
// the forge says the branch is protected (unknown when that lookup fails for a
// branch outside the list, and without a branch); everything else comes from one
// cached forge lookup of the repository and is unknown when that fails. Each
// lookup happens at most once per returned function, so the handler's and the
// gate's evaluation of the same action see the same facts.
func (d *Deps) factsFor(ctx context.Context, cfg *policy.Config, info remote.Info, branch string) policy.FactFunc {
	var rf *forge.RepoFacts
	var rfErr error
	repo := func() (forge.RepoFacts, bool) {
		if rf == nil && rfErr == nil {
			if d.Facts == nil {
				rfErr = errors.New("no fact source")
			} else if v, err := d.Facts.Repo(ctx, info); err != nil {
				rfErr = err
				// Once per call: the facts are unknown and every rule naming them
				// falls through; the operator needs to see why.
				slog.Warn("forge facts unavailable, rules naming them do not match",
					"repo", info.Host+"/"+info.Path, "error", err.Error())
			} else {
				rf = &v
			}
		}
		if rfErr != nil {
			return forge.RepoFacts{}, false
		}
		return *rf, true
	}
	var prot *bool
	var protKnown bool
	protected := func() (bool, bool) {
		if prot == nil {
			// A name in protected_fallback is always protected; otherwise the
			// forge decides, and a failed lookup (API error, exhausted lookup
			// budget) leaves the fact unknown, never false.
			p, known := cfg.ProtectedByName(branch), true
			if !p {
				known = false
				if d.Facts != nil {
					if v, err := d.Facts.Protected(ctx, info, branch); err == nil {
						p, known = v, true
					}
				}
			}
			prot, protKnown = &p, known
		}
		return *prot, protKnown
	}
	return func(name string) (string, bool) {
		switch name {
		case "host":
			return info.Host, true
		case "protected":
			if branch == "" {
				return "", false
			}
			p, ok := protected()
			if !ok {
				return "", false
			}
			return strconv.FormatBool(p), true
		}
		f, ok := repo()
		if !ok {
			return "", false
		}
		switch name {
		case "repo":
			return f.Repo, true
		case "owner":
			return f.Owner, true
		case "forge":
			return f.Forge, true
		case "is_fork":
			return strconv.FormatBool(f.IsFork), true
		case "parent":
			return f.Parent, true
		case "own_fork":
			return strconv.FormatBool(f.OwnFork), true
		case "has_own_fork":
			return strconv.FormatBool(f.HasOwnFork), true
		case "default_branch":
			return f.DefaultBranch, true
		case "archived":
			return strconv.FormatBool(f.Archived), true
		}
		return "", false
	}
}

// action builds the policy action of a remote-bound call. args are the
// agent-sent top-level values as canonical text; branch is the branch the
// `protected` fact refers to ("" for tools without one).
func (d *Deps) action(ctx context.Context, cfg *policy.Config, tool string, sess session.Session, t target, branch string, args map[string]string) policy.Action {
	return policy.Action{Tool: tool, Profile: sess.Profile, SessionHost: sess.Host, Args: args, Facts: d.factsFor(ctx, cfg, t.info, branch)}
}

// policyFacts is what the approver sees and what a re-check compares: the rule
// that decided and the facts it consulted.
func policyFacts(dec policy.Decision) map[string]string {
	// The tier too: two rules may share a name.
	out := map[string]string{"policy.rule": dec.Rule, "policy.tier": dec.Tier.String()}
	for k, v := range dec.Facts {
		out["policy.fact."+k] = v
	}
	return out
}

func withPolicy(facts map[string]string, dec policy.Decision) map[string]string {
	for k, v := range policyFacts(dec) {
		facts[k] = v
	}
	return facts
}

// recheck gathers the facts of t's repository again, bypassing the cache, and
// evaluates the same call, for the comparison after an approval.
func (d *Deps) recheck(cfg *policy.Config, t target, a func() policy.Action) policy.Decision {
	if d.Facts != nil {
		d.Facts.Forget(t.info)
	}
	return cfg.Evaluate(a())
}

const maxAuditInput = 256

// bound shortens s for the audit log only (never for approval facts).
func bound(s string) string {
	if len(s) <= maxAuditInput {
		return s
	}
	cut := maxAuditInput
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + fmt.Sprintf("...[%d bytes]", len(s))
}

func boundFacts(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[bound(k)] = bound(v)
	}
	return out
}

// call is one tool invocation: rejections audit the bounded raw inputs.
type call struct {
	d    *Deps
	sess session.Session
	tool string
	raw  map[string]string
	wt   string // host work tree once resolved, to map gitexec's <worktree>
}

// begin charges the call against the session's tool call limit before anything
// else, so rejected calls count too; a refusal is audited by the gate.
func (d *Deps) begin(sess session.Session, tool string, kv ...string) (*call, error) {
	raw := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		raw[kv[i]] = bound(kv[i+1])
	}
	if err := d.Gate.Admit(sess, tool, raw); err != nil {
		return nil, toAgentIn(sess, "", err)
	}
	return &call{d: d, sess: sess, tool: tool, raw: raw}, nil
}

// reject audits err (with host paths) and returns its container-path form.
func (c *call) reject(err error) error { return c.rejectWith(c.raw, err) }

func (c *call) rejectWith(facts map[string]string, err error) error {
	agentErr := toAgentIn(c.sess, c.wt, c.d.Gate.Reject(c.sess, c.tool, facts, err.Error()), err)
	return c.checkTamper(facts, err, agentErr)
}

// checkTamper handles a detected repository change in err: it audits it as
// tamper-detected, alerts and calls OnTamper. It returns agentErr, joined with
// an audit failure if there was one.
func (c *call) checkTamper(facts map[string]string, err, agentErr error) error {
	if !errors.Is(err, gitexec.ErrTampered) {
		return agentErr
	}
	reason := gate.BoundReason(c.tool + ": " + containerizeIn(c.sess, c.wt, err.Error()))
	var aerr error
	if c.d.OnTamper != nil {
		// OnTamper alerts the human itself; one alert per tampering.
		aerr = c.d.Gate.RecordTamper(c.sess, c.tool, facts, reason)
		c.d.OnTamper(c.sess, reason)
	} else {
		aerr = c.d.Gate.Tamper(c.sess, c.tool, facts, reason)
	}
	if aerr != nil {
		return errors.Join(agentErr, toAgentIn(c.sess, c.wt, aerr))
	}
	return agentErr
}

// setup resolves the repo and the named remote, rejecting (audited) on any failure.
func (c *call) setup(ctx context.Context, repoPath, remoteName string) (*policy.Config, *repoCtx, target, error) {
	cfg, rc, err := c.prepare(ctx, repoPath)
	if err != nil {
		return nil, nil, target{}, err
	}
	t, err := c.d.target(rc, remoteName)
	if err != nil {
		return nil, nil, target{}, c.reject(err)
	}
	return cfg, rc, t, nil
}

func (c *call) prepare(ctx context.Context, repoPath string) (*policy.Config, *repoCtx, error) {
	cfg, err := c.d.policy()
	if err != nil {
		return nil, nil, c.reject(err)
	}
	rc, err := c.d.prepare(ctx, c.sess, cfg, repoPath)
	if err != nil {
		return nil, nil, c.reject(err)
	}
	c.wt = rc.repo.WorkTree
	return cfg, rc, nil
}

// tier2Room is the non-binding, non-charging check of a tier 2 request against
// the tier 2 rate limit and the pending caps (Gate.PendingRoom), run before any
// git or forge call the request needs; a refusal is audited.
func (c *call) tier2Room() error {
	err := c.d.Gate.PendingRoom(c.sess)
	if errors.Is(err, gate.ErrRateLimited) {
		return toAgentIn(c.sess, c.wt, c.d.Gate.RejectRateLimited(c.sess, c.tool, c.raw))
	}
	if err != nil {
		return c.reject(err)
	}
	return nil
}

// do bounds the facts and runs the request through the gate with the policy
// snapshot cfg the request was built from.
func (c *call) do(ctx context.Context, cfg *policy.Config, r gate.Request) (gate.Output, error) {
	r.Policy, r.Session, r.Tool = cfg, c.sess, c.tool
	if err := checkFacts(r.Desc.Facts); err != nil {
		return gate.Output{}, c.reject(err)
	}
	out, err := c.d.Gate.Do(ctx, r)
	// gitexec scrubs repo and home paths, but git output can name others (e.g. a
	// URL rewritten by the host's insteadOf to a local path).
	out.Stdout, out.Stderr = containerizeIn(c.sess, c.wt, out.Stdout), containerizeIn(c.sess, c.wt, out.Stderr)
	if err != nil {
		return out, c.checkTamper(r.Desc.Facts, err, toAgentIn(c.sess, c.wt, err))
	}
	return out, nil
}

func toOutput(r gitexec.Result) gate.Output {
	return gate.Output{ExitCode: r.ExitCode, Stdout: r.Stdout, Stderr: r.Stderr}
}

func (t target) url() string { return t.info.Host + "/" + t.info.Path }

func (d *Deps) GitCommit(ctx context.Context, sess session.Session, in CommitInput) (gate.Output, error) {
	const tool = "git_commit"
	c, err := d.begin(sess, tool, "repo_path", in.RepoPath, "message_bytes", strconv.Itoa(len(in.Message)))
	if err != nil {
		return gate.Output{}, err
	}
	if err := checkText("message", in.Message, true); err != nil {
		return gate.Output{}, c.reject(err)
	}
	cfg, rc, err := c.prepare(ctx, in.RepoPath)
	if err != nil {
		return gate.Output{}, err
	}
	a := policy.Action{Tool: tool, Profile: sess.Profile, SessionHost: sess.Host, Args: map[string]string{"repo_path": in.RepoPath, "message": in.Message}}
	return c.do(ctx, cfg, gate.Request{
		Action: a,
		Desc:   approval.Desc{Tool: tool, Facts: withPolicy(map[string]string{"repo": rc.repo.WorkTree, "message": in.Message}, cfg.Evaluate(a))},
		Run: func(ctx context.Context) (gate.Output, error) {
			res, err := gitexec.Commit(ctx, d.Git, rc.repo, in.Message, d.Sign)
			return toOutput(res), err
		},
	})
}

const noRemoteBranch = "(does not exist)"

func (d *Deps) GitPush(ctx context.Context, sess session.Session, in PushInput) (gate.Output, error) {
	const tool = "git_push"
	c, err := d.begin(sess, tool, "repo_path", in.RepoPath, "remote", in.Remote, "branch", in.Branch, "force", strconv.FormatBool(in.Force))
	if err != nil {
		return gate.Output{}, err
	}
	if err := checkName("branch", in.Branch, gitsafe.ValidRef); err != nil {
		return gate.Output{}, c.reject(err)
	}
	cfg, rc, t, err := c.setup(ctx, in.RepoPath, in.Remote)
	if err != nil {
		return gate.Output{}, err
	}
	branchArgs := map[string]string{"repo_path": in.RepoPath, "remote": in.Remote, "branch": in.Branch, "force": strconv.FormatBool(in.Force)}
	newAction := func(ctx context.Context) policy.Action {
		return d.action(ctx, cfg, tool, sess, t, in.Branch, branchArgs)
	}
	a := newAction(ctx)
	dec := cfg.Evaluate(a)
	// state is what the push is bound to: the local commit and, for a force
	// push, the remote tip the lease expects ("" = must not exist).
	state := func(ctx context.Context) (sha, remoteTip string, err error) {
		sha, err = gitexec.ResolveBranchTip(ctx, d.Git, rc.repo, in.Branch)
		if err != nil || !in.Force {
			return sha, "", err
		}
		remoteTip, err = gitexec.RemoteTip(ctx, d.Git, rc.repo, t.rawURL, in.Branch)
		return sha, remoteTip, err
	}
	factsFor := func(sha, remoteTip string, dec policy.Decision) map[string]string {
		f := map[string]string{
			"repo": rc.repo.WorkTree, "remote": t.name, "url": t.url(), "branch": in.Branch,
			"commit": sha, "force": strconv.FormatBool(in.Force),
		}
		if in.Force && sha != "" {
			f["remote_tip"] = cmp.Or(remoteTip, noRemoteBranch)
		}
		return withPolicy(f, dec)
	}
	// Inspecting the repo and the remote is skipped when the policy denies the
	// push anyway (the gate makes the decision and audits it).
	var sha, remoteTip string
	if tier := dec.Tier; tier != policy.Deny {
		// Non-binding and not charging: a request that would be refused for the
		// tier 2 rate limit or the pending cap anyway must not cause local git
		// runs or a network round trip (ls-remote) first. Gate.Do charges the
		// tier 2 limit once, under its lock.
		if tier == policy.Tier2 {
			if err := c.tier2Room(); err != nil {
				return gate.Output{}, err
			}
		}
		if sha, remoteTip, err = state(ctx); err != nil {
			return gate.Output{}, c.reject(err)
		}
	}
	var lease *gitexec.Lease
	if in.Force {
		lease = &gitexec.Lease{Expected: remoteTip}
	}
	return c.do(ctx, cfg, gate.Request{
		Action: a,
		Desc:   approval.Desc{Tool: tool, Facts: factsFor(sha, remoteTip, dec)},
		Verify: func(ctx context.Context) (approval.Desc, error) {
			s, rt, err := state(ctx)
			if err != nil {
				return approval.Desc{}, err
			}
			fresh := d.recheck(cfg, t, func() policy.Action { return newAction(ctx) })
			return approval.Desc{Tool: tool, Facts: factsFor(s, rt, fresh)}, nil
		},
		Run: func(ctx context.Context) (gate.Output, error) {
			res, err := gitexec.PushRemote(ctx, d.Git, rc.repo, t.name, t.rawURL, in.Branch, sha, lease)
			return toOutput(res), err
		},
	})
}

func (d *Deps) GitFetch(ctx context.Context, sess session.Session, in FetchInput) (gate.Output, error) {
	const tool = "git_fetch"
	c, err := d.begin(sess, tool, "repo_path", in.RepoPath, "remote", in.Remote)
	if err != nil {
		return gate.Output{}, err
	}
	cfg, rc, t, err := c.setup(ctx, in.RepoPath, in.Remote)
	if err != nil {
		return gate.Output{}, err
	}
	newAction := func(ctx context.Context) policy.Action {
		return d.action(ctx, cfg, tool, sess, t, "", map[string]string{"repo_path": in.RepoPath, "remote": in.Remote})
	}
	factsFor := func(dec policy.Decision) map[string]string {
		return withPolicy(map[string]string{"repo": rc.repo.WorkTree, "remote": t.name, "url": t.url()}, dec)
	}
	a := newAction(ctx)
	return c.do(ctx, cfg, gate.Request{
		Action: a,
		Desc:   approval.Desc{Tool: tool, Facts: factsFor(cfg.Evaluate(a))},
		Verify: func(ctx context.Context) (approval.Desc, error) {
			fresh := d.recheck(cfg, t, func() policy.Action { return newAction(ctx) })
			return approval.Desc{Tool: tool, Facts: factsFor(fresh)}, nil
		},
		Run: func(ctx context.Context) (gate.Output, error) {
			res, err := gitexec.Fetch(ctx, d.Git, rc.repo, t.rawURL, t.name)
			return toOutput(res), err
		},
	})
}

func (d *Deps) PRCreate(ctx context.Context, sess session.Session, in PRCreateInput) (gate.Output, error) {
	const tool = "pr_create"
	c, err := d.begin(sess, tool, "repo_path", in.RepoPath, "remote", in.Remote, "base", in.Base, "head", in.Head,
		"title", in.Title, "body_bytes", strconv.Itoa(len(in.Body)), "draft", strconv.FormatBool(in.Draft))
	if err != nil {
		return gate.Output{}, err
	}
	for _, err := range []error{
		checkName("base", in.Base, gitsafe.ValidRef),
		checkName("head", in.Head, gitsafe.ValidHead),
		checkTitle(in.Title),
		checkText("body", in.Body, false),
	} {
		if err != nil {
			return gate.Output{}, c.reject(err)
		}
	}
	cfg, rc, t, err := c.setup(ctx, in.RepoPath, in.Remote)
	if err != nil {
		return gate.Output{}, err
	}
	newAction := func(ctx context.Context) policy.Action {
		return d.action(ctx, cfg, tool, sess, t, in.Base, map[string]string{
			"repo_path": in.RepoPath, "remote": in.Remote, "title": in.Title, "body": in.Body,
			"base": in.Base, "head": in.Head, "draft": strconv.FormatBool(in.Draft),
		})
	}
	factsFor := func(dec policy.Decision) map[string]string {
		return withPolicy(map[string]string{
			"repo": rc.repo.WorkTree, "remote": t.name, "url": t.url(), "base": in.Base, "head": in.Head,
			"title": in.Title, "body": in.Body, "draft": strconv.FormatBool(in.Draft),
		}, dec)
	}
	a := newAction(ctx)
	dec := cfg.Evaluate(a)
	fg, err := c.forgeUnlessDenied(ctx, t, dec)
	if err != nil {
		return gate.Output{}, err
	}
	return c.do(ctx, cfg, gate.Request{
		Action: a,
		Desc:   approval.Desc{Tool: tool, Facts: factsFor(dec)},
		Verify: func(ctx context.Context) (approval.Desc, error) {
			fresh := d.recheck(cfg, t, func() policy.Action { return newAction(ctx) })
			return approval.Desc{Tool: tool, Facts: factsFor(fresh)}, nil
		},
		Run: func(ctx context.Context) (gate.Output, error) {
			if fg == nil {
				return gate.Output{}, errNoForge
			}
			url, err := fg.Create(ctx, t.info, in.Title, in.Body, in.Base, in.Head, in.Draft)
			return gate.Output{Stdout: url}, err
		},
	})
}

func (d *Deps) PRComment(ctx context.Context, sess session.Session, in PRCommentInput) (gate.Output, error) {
	const tool = "pr_comment"
	c, err := d.begin(sess, tool, "repo_path", in.RepoPath, "remote", in.Remote, "number", strconv.Itoa(in.Number),
		"body_bytes", strconv.Itoa(len(in.Body)))
	if err != nil {
		return gate.Output{}, err
	}
	if in.Number <= 0 {
		return gate.Output{}, c.reject(inputErr("number must be positive"))
	}
	if err := checkText("body", in.Body, true); err != nil {
		return gate.Output{}, c.reject(err)
	}
	cfg, rc, t, err := c.setup(ctx, in.RepoPath, in.Remote)
	if err != nil {
		return gate.Output{}, err
	}
	newAction := func(ctx context.Context) policy.Action {
		return d.action(ctx, cfg, tool, sess, t, "", map[string]string{
			"repo_path": in.RepoPath, "remote": in.Remote, "number": strconv.Itoa(in.Number), "body": in.Body,
		})
	}
	factsFor := func(dec policy.Decision) map[string]string {
		return withPolicy(map[string]string{
			"repo": rc.repo.WorkTree, "remote": t.name, "url": t.url(), "number": strconv.Itoa(in.Number), "body": in.Body,
		}, dec)
	}
	a := newAction(ctx)
	dec := cfg.Evaluate(a)
	fg, err := c.forgeUnlessDenied(ctx, t, dec)
	if err != nil {
		return gate.Output{}, err
	}
	return c.do(ctx, cfg, gate.Request{
		Action: a,
		Desc:   approval.Desc{Tool: tool, Facts: factsFor(dec)},
		Verify: func(ctx context.Context) (approval.Desc, error) {
			fresh := d.recheck(cfg, t, func() policy.Action { return newAction(ctx) })
			return approval.Desc{Tool: tool, Facts: factsFor(fresh)}, nil
		},
		Run: func(ctx context.Context) (gate.Output, error) {
			if fg == nil {
				return gate.Output{}, errNoForge
			}
			return gate.Output{}, fg.Comment(ctx, t.info, in.Number, in.Body)
		},
	})
}

func (d *Deps) PRMerge(ctx context.Context, sess session.Session, in PRMergeInput) (gate.Output, error) {
	const tool = "pr_merge"
	c, err := d.begin(sess, tool, "repo_path", in.RepoPath, "remote", in.Remote, "number", strconv.Itoa(in.Number), "method", in.Method)
	if err != nil {
		return gate.Output{}, err
	}
	switch in.Method {
	case "merge", "squash", "rebase":
	default:
		return gate.Output{}, c.reject(inputErr("method must be merge, squash or rebase"))
	}
	if in.Number <= 0 {
		return gate.Output{}, c.reject(inputErr("number must be positive"))
	}
	cfg, rc, t, err := c.setup(ctx, in.RepoPath, in.Remote)
	if err != nil {
		return gate.Output{}, err
	}
	newAction := func(ctx context.Context) policy.Action {
		return d.action(ctx, cfg, tool, sess, t, "", map[string]string{
			"repo_path": in.RepoPath, "remote": in.Remote, "number": strconv.Itoa(in.Number), "method": in.Method,
		})
	}
	a := newAction(ctx)
	dec := cfg.Evaluate(a)
	if dec.Tier == policy.Deny {
		// No forge call for a denied merge: the gate denies and audits it, and
		// the agent learns nothing about the PR's review state.
		return c.do(ctx, cfg, gate.Request{
			Action: a,
			Desc: approval.Desc{Tool: tool, Facts: withPolicy(map[string]string{
				"repo": rc.repo.WorkTree, "remote": t.name, "url": t.url(), "number": strconv.Itoa(in.Number), "method": in.Method,
			}, dec)},
			Run: func(context.Context) (gate.Output, error) { return gate.Output{}, errNoForge },
		})
	}
	fg, err := d.forgeFor(ctx, t)
	if err != nil {
		return gate.Output{}, c.reject(err)
	}
	// The forge lookup uses the host's credentials: a tier 2 merge that would be
	// refused for the rate limit or the pending cap anyway must not make it.
	if dec.Tier == policy.Tier2 {
		if err := c.tier2Room(); err != nil {
			return gate.Output{}, err
		}
	}
	factsFor := func(r forge.Review, dec policy.Decision) map[string]string {
		approvers := slices.Sorted(slices.Values(r.Approvers))
		return withPolicy(map[string]string{
			"repo": rc.repo.WorkTree, "remote": t.name, "url": t.url(), "number": strconv.Itoa(in.Number),
			"method": in.Method, "head_sha": r.HeadSHA, "author": r.Author, "approvers": strings.Join(approvers, ","),
			"four_eyes": strconv.FormatBool(dec.FourEyes),
		}, dec)
	}
	check := func(r forge.Review, dec policy.Decision) error {
		if dec.FourEyes {
			return forge.CheckFourEyes(r)
		}
		if r.HeadSHA == "" {
			return errors.New("head commit unknown")
		}
		return nil
	}
	review, err := fg.Approvals(ctx, t.info, in.Number)
	if err != nil {
		return gate.Output{}, c.reject(err)
	}
	if err := check(review, dec); err != nil {
		// Forge-supplied strings are unbounded: bound them for the audit log.
		return gate.Output{}, c.rejectWith(boundFacts(factsFor(review, dec)), err)
	}
	return c.do(ctx, cfg, gate.Request{
		Action: a,
		Desc:   approval.Desc{Tool: tool, Facts: factsFor(review, dec)},
		Verify: func(ctx context.Context) (approval.Desc, error) {
			fresh := d.recheck(cfg, t, func() policy.Action { return newAction(ctx) })
			r, err := fg.Approvals(ctx, t.info, in.Number)
			if err != nil {
				return approval.Desc{}, err
			}
			if err := check(r, fresh); err != nil {
				return approval.Desc{}, err
			}
			return approval.Desc{Tool: tool, Facts: factsFor(r, fresh)}, nil
		},
		Run: func(ctx context.Context) (gate.Output, error) {
			out, err := fg.Merge(ctx, t.info, in.Number, review.HeadSHA, in.Method)
			return gate.Output{Stdout: out}, err
		},
	})
}

// agentError carries a container-path-only message. It unwraps only to the
// sentinels below, never to errors whose text embeds host paths.
type agentError struct {
	msg    string
	causes []error
}

func (e *agentError) Error() string   { return e.msg }
func (e *agentError) Unwrap() []error { return e.causes }

var agentSentinels = []error{
	context.Canceled, context.DeadlineExceeded, errInput, errShadowReachable, pathmap.ErrOutside,
	gate.ErrDenied, gate.ErrRejected, gate.ErrTooManyPending, gate.ErrApprovalDenied, gate.ErrApprovalTimeout,
	gate.ErrApprovalCancel, gate.ErrStateChanged, gate.ErrAudit, gate.ErrExitCode,
	gate.ErrBadConfig, gate.ErrInactive, gate.ErrRateLimited, gitexec.ErrInvalidArgument, gitexec.ErrInvalidRepo, gitexec.ErrInvalidHead, gitexec.ErrDetachedHead,
	gitexec.ErrShadowBase, gitexec.ErrUnknownBranch, gitexec.ErrRemote, gitexec.ErrTampered,
	gitexec.ErrHooks,
}

func toAgent(sess session.Session, err error, also ...error) error {
	return toAgentIn(sess, "", err, also...)
}

// toAgentIn returns err's message containerized (workTree maps gitexec's
// <worktree>); errors.Is still matches the sentinels found in err or any of also.
func toAgentIn(sess session.Session, workTree string, err error, also ...error) error {
	if err == nil {
		return nil
	}
	var causes []error
	for _, s := range agentSentinels {
		for _, e := range append([]error{err}, also...) {
			if errors.Is(e, s) {
				causes = append(causes, s)
				break
			}
		}
	}
	return &agentError{msg: containerizeIn(sess, workTree, err.Error()), causes: causes}
}

const hostPathToken = "<host path>"

type hostMapping struct{ host, container string }

func isNameByte(c byte) bool {
	return c >= 0x80 || c == '.' || c == '_' || c == '-' || c == '+' || c == '~' || c == '@' || c == '%' ||
		('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// pathEnd reports bytes that end an absolute-path token in an error message.
func pathEnd(c byte) bool {
	return c <= ' ' || strings.IndexByte("\"'`,;:()[]{}<>|", c) >= 0
}

// replaceRoot replaces whole-component occurrences of root in s. With
// anyStart, root may follow any byte (it can sit inside a URL like file:///tmp).
func replaceRoot(s, root, token string, anyStart bool) string {
	var b strings.Builder
	for {
		i := strings.Index(s, root)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		end := i + len(root)
		startOK := anyStart || i == 0 || (s[i-1] != '/' && !isNameByte(s[i-1]))
		endOK := end == len(s) || s[end] == '/' || !isNameByte(s[end])
		if startOK && endOK {
			b.WriteString(s[:i])
			b.WriteString(token)
			s = s[end:]
		} else {
			b.WriteString(s[:i+1])
			s = s[i+1:]
		}
	}
}

func sentinel(i int) string { return "\x00" + strconv.Itoa(i) + "\x00" }

// mapHost returns the sentinel form of host path p under the longest mapped
// root (maps is sorted longest first), or false.
func mapHost(maps []hostMapping, p string) (string, bool) {
	for i, m := range maps {
		if within(m.host, p) {
			return sentinel(i) + strings.TrimPrefix(p, m.host), true
		}
	}
	return "", false
}

// tokenStart reports whether a path token may start at s[i]: at the start, or
// after a byte that is not part of a name, not '/', not '>' (gitexec's
// <worktree>/...) and not the mapping sentinel.
func tokenStart(s string, i int) bool {
	return i == 0 || (!isNameByte(s[i-1]) && s[i-1] != '/' && s[i-1] != '>' && s[i-1] != 0)
}

// replaceAbsPaths replaces every absolute-path token (a word-starting '/'
// followed by a name byte) and every home-relative token (a word-starting '~'
// followed by '/' or ending the token, as gitexec writes $HOME) with its
// mapped container form, or hostPathToken when it is outside the mapped roots.
func replaceAbsPaths(s string, maps []hostMapping, home string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		abs := s[i] == '/' && i+1 < len(s) && isNameByte(s[i+1])
		tilde := s[i] == '~' && (i+1 == len(s) || s[i+1] == '/' || (pathEnd(s[i+1]) && s[i+1] > ' '))
		if (abs || tilde) && tokenStart(s, i) {
			j := i + 1
			for j < len(s) && !pathEnd(s[j]) {
				j++
			}
			repl := hostPathToken
			if tilde && filepath.IsAbs(home) {
				if m, ok := mapHost(maps, filepath.Clean(home+s[i+1:j])); ok {
					repl = m
				}
			}
			b.WriteString(repl)
			i = j
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func containerize(sess session.Session, s string) string { return containerizeIn(sess, "", s) }

// containerizeIn makes a host-side message safe for the agent: paths under a
// mapped Host root (as given or symlink-resolved; longest root first, whole
// components only), ~/ paths under one, and gitexec's <worktree> (when
// workTree is given and mapped) become the matching container path; every
// other absolute or ~/ path, plus the temp dir and home dir anywhere in s,
// becomes "<host path>".
func containerizeIn(sess session.Session, workTree, s string) string {
	s = strings.ReplaceAll(s, "\x00", "?")
	var maps []hostMapping
	add := func(host, container string) {
		if host != "/" && filepath.IsAbs(host) && !slices.Contains(maps, hostMapping{host, container}) {
			maps = append(maps, hostMapping{host, container})
		}
	}
	for _, p := range sess.PathMap {
		if !filepath.IsAbs(p.Host) || !filepath.IsAbs(p.Container) {
			continue
		}
		c := filepath.Clean(p.Container)
		add(filepath.Clean(p.Host), c)
		if r, err := filepath.EvalSymlinks(p.Host); err == nil {
			add(r, c)
		}
	}
	slices.SortStableFunc(maps, func(a, b hostMapping) int { return len(b.host) - len(a.host) })
	if workTree != "" {
		if m, ok := mapHost(maps, filepath.Clean(workTree)); ok {
			s = strings.ReplaceAll(s, "<worktree>", m)
		}
	}
	for i, m := range maps {
		s = replaceRoot(s, m.host, sentinel(i), false)
	}
	home := os.Getenv("HOME")
	s = replaceAbsPaths(s, maps, home)
	var backstop []string
	for _, p := range []string{os.TempDir(), home} {
		if p == "" || !filepath.IsAbs(p) {
			continue
		}
		backstop = append(backstop, filepath.Clean(p))
		if r, err := filepath.EvalSymlinks(p); err == nil {
			backstop = append(backstop, r)
		}
	}
	for _, m := range maps {
		backstop = append(backstop, m.host)
	}
	slices.SortStableFunc(backstop, func(a, b string) int { return len(b) - len(a) })
	for _, p := range backstop {
		if p != "/" {
			s = replaceRoot(s, p, hostPathToken, true)
		}
	}
	for i, m := range maps {
		s = strings.ReplaceAll(s, sentinel(i), m.container)
	}
	return s
}
