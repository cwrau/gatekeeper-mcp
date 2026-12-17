package tools

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/phonesign"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/signer"
)

const (
	maxResignedBytes  = 4 << 20
	maxCommitFacts    = 50
	maxCommitSubject  = 120
	maxAuthorFacts    = 10
	msgTooManyResign  = "too many commits to re-sign in one push"
	msgTooManyCommits = "too many commits in the pushed range"
	msgHistoryBroken  = "the pushed history is incomplete or cannot be reproduced"
	msgDiffTooLarge   = "the change is too large to record and sign"
	msgRemoteRead     = "could not read the remote repository"
	msgPushFailed     = "the push failed or was rejected by the remote"
	msgTipUnavailable = "tip is not available: upload it first"
	msgPushPrepare    = "could not prepare the push"
	msgResignFailed   = "could not re-sign the commits"
	msgUnsignable     = "a commit cannot be re-signed"
	msgSignBudget     = "the signature budget of this host is used up for now"
	msgPrepareTimeout = "preparing the push took too long"
	signBudgetWindow  = 24 * time.Hour
)

var prepareTimeout = 5 * time.Minute

type pushJob struct {
	d       *Deps
	c       *call
	cfg     *policy.Config
	sess    session.Session
	in      hostproto.PushArgs
	env     remoteEnv
	gr      gitexec.Repo
	entries []gitsafe.Entry
	bundle  string
	held    []heldDiff
	signed  bool
}

func (c *call) rejectErr(err error) error {
	if pe, ok := errors.AsType[*publicError](err); ok {
		return c.rejectPublic(pe.text, pe.detail)
	}
	return c.reject(err)
}

func validRemoteTarget(sess session.Session, repoID, repoURL, repoPath, remoteName string) error {
	if !hostproto.ValidHostName(sess.Host) {
		return inputErr("session does not belong to a remote host")
	}
	if !hostproto.ValidRepoID(repoID) {
		return inputErr("invalid repo_id")
	}
	if err := checkRepoURL(repoURL); err != nil {
		return err
	}
	if err := checkDisplayPath(repoPath); err != nil {
		return err
	}
	if err := checkName("remote", remoteName, gitsafe.ValidRemoteName); err != nil {
		return err
	}
	if strings.HasSuffix(remoteName, ".") {
		return inputErr("remote: invalid name")
	}
	return nil
}

func validTrackedBranch(branch string) error {
	if err := checkName("branch", branch, gitsafe.ValidRef); err != nil {
		return err
	}
	if branch == "HEAD" || strings.HasPrefix(branch, "refs/") {
		return inputErr("branch must be a plain branch name")
	}
	return nil
}

func (d *Deps) diffCap(host string) int64 {
	if d.MaxDiffBytes != nil {
		if n := d.MaxDiffBytes(host); n > 0 {
			return n
		}
	}
	return int64(policy.DefaultMaxDiffKiB) << 10
}

func maxResignFor(cfg *policy.Config, host string) int {
	m := int(cfg.RemoteHosts[host].MaxResign)
	if m <= 0 || m > policy.DefaultMaxResign {
		return policy.DefaultMaxResign
	}
	return m
}

func maxSignaturesFor(cfg *policy.Config, host string) int {
	m := int(cfg.RemoteHosts[host].MaxSignaturesPerDay)
	if m <= 0 {
		return policy.DefaultMaxSignaturesPerDay
	}
	return m
}

func (j *pushJob) checkSignBudget(need int) error {
	if need <= 0 {
		return nil
	}
	used, err := j.d.Scratch.SignedSince(j.sess.Host, time.Now().Add(-signBudgetWindow))
	if err != nil {
		return public(msgPushPrepare, err)
	}
	if limit := maxSignaturesFor(j.cfg, j.sess.Host); used+need > limit {
		return public(msgSignBudget, fmt.Errorf("%d signatures in the last %s, %d needed, limit %d", used, signBudgetWindow, need, limit))
	}
	return nil
}

func (d *Deps) RemotePush(ctx context.Context, sess session.Session, in hostproto.PushArgs) (PushResult, error) {
	const tool = "git_push"
	bundle := BundleSHA256(ctx)
	kv := []string{"session_host", sess.Host, "repo_id", in.RepoID, "repo_url", remote.Display(in.RepoURL), "remote", in.Remote,
		"branch", in.Branch, "tip", in.Tip, "force", strconv.FormatBool(in.Force), "config_keys", configKeysFact(in.Config)}
	if bundle != "" {
		kv = append(kv, "bundle_sha256", bundle)
	}
	c, err := d.begin(sess, tool, kv...)
	if err != nil {
		return PushResult{}, err
	}
	if err := validRemoteTarget(sess, in.RepoID, in.RepoURL, in.RepoPath, in.Remote); err != nil {
		return PushResult{}, c.reject(err)
	}
	if err := validTrackedBranch(in.Branch); err != nil {
		return PushResult{}, c.reject(err)
	}
	if !isFullObjectID(in.Tip) {
		return PushResult{}, c.reject(inputErr("tip must be a full lowercase object id"))
	}
	entries, err := configEntries(in.Config)
	if err != nil {
		return PushResult{}, c.reject(err)
	}
	cfg, err := d.policy()
	if err != nil {
		return PushResult{}, c.reject(err)
	}
	if err := gitsafe.CheckConfig(entries, cfg.RepoConfigAllow); err != nil {
		return PushResult{}, c.reject(err)
	}
	info, err := remote.Parse(in.RepoURL)
	if err != nil {
		return PushResult{}, c.reject(inputErr("repo_url is not a supported remote URL"))
	}
	t := target{name: in.Remote, rawURL: in.RepoURL, info: info}
	args := map[string]string{"repo_path": in.RepoPath, "remote": in.Remote, "branch": in.Branch, "force": strconv.FormatBool(in.Force)}
	newAction := func(ctx context.Context) policy.Action { return d.action(ctx, cfg, tool, sess, t, in.Branch, args) }
	a := newAction(ctx)
	dec := cfg.Evaluate(a)
	base := map[string]string{
		"session_host": sess.Host, "repo_id": in.RepoID, "repo_url": remote.Display(in.RepoURL), "remote": in.Remote, "url": t.url(),
		"branch": in.Branch, "tip": in.Tip, "force": strconv.FormatBool(in.Force), "config_keys": configKeysFact(in.Config),
	}
	if bundle != "" {
		base["bundle_sha256"] = bundle
	}
	if dec.Tier == policy.Deny || (d.Gate.Active != nil && !d.Gate.Active(sess.ID)) {
		_, err := c.do(ctx, cfg, gate.Request{
			Action: a,
			Desc:   approval.Desc{Tool: tool, Facts: withPolicy(base, dec)},
			Run: func(context.Context) (gate.Output, error) {
				return gate.Output{}, errors.New("refused call reached its action")
			},
		})
		return PushResult{}, err
	}
	if dec.Tier == policy.Tier2 {
		if err := c.tier2Room(); err != nil {
			return PushResult{}, err
		}
	}
	env, release, err := c.openRemote(in.RepoID, in.RepoURL)
	if err != nil {
		return PushResult{}, err
	}
	defer release()
	j := &pushJob{d: d, c: c, cfg: cfg, sess: sess, in: in, env: env, entries: entries, bundle: bundle,
		gr: env.pushRepo(cfg, sess, entries, len(in.Tip))}
	if j.gr, err = d.httpsRepo(ctx, cfg, j.gr, in.RepoURL); err != nil {
		return PushResult{}, c.rejectErr(public(errHTTPSDetect.Error(), err))
	}

	defer func() { releaseDiffs(j.held, j.signed) }()
	prep, err := j.prepareLocked(ctx, a)
	if err != nil {
		return PushResult{}, c.rejectErr(err)
	}

	factsFor := func(remoteTip string, dec policy.Decision) map[string]string {
		f := make(map[string]string, len(base)+len(prep.facts)+4)
		maps.Copy(f, base)
		maps.Copy(f, prep.facts)
		f["remote_tip"] = cmp.Or(remoteTip, noRemoteBranch)
		return withPolicy(f, dec)
	}
	desc := factsFor(prep.remoteTip, dec)
	audit := make(map[string]string, len(desc)+2)
	maps.Copy(audit, desc)
	var result PushResult
	_, err = c.do(ctx, cfg, gate.Request{
		Action:     a,
		Desc:       approval.Desc{Tool: tool, Facts: desc},
		AuditFacts: audit,
		Verify: func(ctx context.Context) (approval.Desc, error) {
			rt, err := j.state(ctx)
			if err != nil {
				return approval.Desc{}, err
			}
			fresh := d.recheck(cfg, t, func() policy.Action { return newAction(ctx) })
			return approval.Desc{Tool: tool, Facts: factsFor(rt, fresh)}, nil
		},
		Run: func(ctx context.Context) (gate.Output, error) {
			unlock, err := lockRemoteRepo(ctx, env.workTree)
			if err != nil {
				return gate.Output{}, public(msgRepoBusy, err)
			}
			defer unlock()
			res, err := j.run(ctx, prep, audit)
			if err != nil {
				return gate.Output{}, err
			}
			result = res
			return gate.Output{Stdout: res.Stdout}, nil
		},
	})
	if err != nil {
		return PushResult{}, err
	}
	return result, nil
}

type pushPrep struct {
	plan      scratch.Plan
	remoteTip string
	facts     map[string]string
	branches  []string
}

func tipKindError(tip, kind string, err error) error {
	if err == nil {
		err = fmt.Errorf("object kind %q, want commit", kind)
	}
	return fmt.Errorf("tip %s: %w", tip, err)
}

func (j *pushJob) tipAvailable(ctx context.Context) error {
	repo := j.env.repo
	kind, err := repo.ObjectKind(ctx, j.in.Tip)
	if err != nil || kind != "commit" {
		return public(msgTipUnavailable, tipKindError(j.in.Tip, kind, err))
	}
	if j.bundle != "" {
		return nil
	}
	haves, err := repo.Have(ctx)
	if err != nil {
		return public(msgPushPrepare, err)
	}
	if len(haves) == 0 {
		return public(msgTipUnavailable, errors.New("no known tips and no upload"))
	}
	args := []string{"rev-list", "--max-count=1", j.in.Tip}
	for _, h := range haves {
		args = append(args, "^"+h)
	}
	args = append(args, "--")
	res, err := gitexec.RunHardened(ctx, j.d.Git, j.gr, gitexec.HardenedOpts{}, args...)
	if err == nil && res.ExitCode != 0 {
		err = fmt.Errorf("git exit code %d", res.ExitCode)
	}
	if err != nil {
		return public(msgPushPrepare, fmt.Errorf("known tip check failed: %w", err))
	}
	if strings.TrimSpace(res.Stdout) != "" {
		return public(msgTipUnavailable, errors.New("tip is not reachable from a known tip and no upload"))
	}
	return nil
}

func (j *pushJob) state(ctx context.Context) (string, error) {
	if err := j.tipAvailable(ctx); err != nil {
		return "", err
	}
	rt, err := gitexec.RemoteTip(ctx, j.d.Git, j.gr, j.in.RepoURL, j.in.Branch)
	if err != nil {
		return "", public(msgRemoteRead, err)
	}
	return rt, nil
}

func (j *pushJob) roomErr(err error) error {
	switch {
	case errors.Is(err, scratch.ErrQuotaExceeded):
		return public(msgQuota, err)
	case errors.Is(err, scratch.ErrTooLarge):
		return public(msgDiffTooLarge, err)
	}
	return public(msgPushPrepare, err)
}

func (j *pushJob) trackedBranches(ctx context.Context, a policy.Action) ([]string, error) {
	branches := []string{j.in.Branch}
	def := ""
	if a.Facts != nil {
		def, _ = a.Facts("default_branch")
	}
	if def == "" {
		var err error
		if def, err = gitexec.RemoteDefaultBranch(ctx, j.d.Git, j.gr, j.in.RepoURL); err != nil {
			return nil, public(msgRemoteRead, err)
		}
	}
	if def != "" && def != j.in.Branch && validTrackedBranch(def) == nil {
		branches = append(branches, def)
	}
	return branches, nil
}

func (j *pushJob) fetchBoundaries(ctx context.Context, branches []string) error {
	repo, in := j.env.repo, j.in
	for i, b := range branches {
		lim, err := repo.BeginFetch(ctx, in.Remote, in.RepoURL)
		if err != nil {
			return j.roomErr(err)
		}
		if i == 0 {
			if err := repo.DropTracking(ctx, in.Remote, branches); err != nil {
				lim.Done()
				return public(msgPushPrepare, err)
			}
		}
		res, ferr, endErr := j.d.boundedFetch(ctx, j.sess, repo, in.Remote, lim, func(fctx context.Context, r gitexec.Runner) (gitexec.Result, error) {
			return gitexec.FetchBranches(fctx, r, j.gr, in.RepoURL, in.Remote, []string{b})
		})
		switch {
		case endErr != nil:
			return j.roomErr(endErr)
		case errors.Is(ferr, gitexec.ErrNoRemoteBranch):
		case errors.Is(ferr, scratch.ErrTooLarge):
			return j.roomErr(ferr)
		case ferr != nil:
			return public(msgRemoteRead, ferr)
		case res.ExitCode != 0:
			return public(msgRemoteRead, fmt.Errorf("fetch exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr)))
		}
	}
	return nil
}

func (j *pushJob) prepareLocked(ctx context.Context, a policy.Action) (pushPrep, error) {
	pctx, cancel := context.WithTimeout(ctx, prepareTimeout)
	defer cancel()
	unlock, err := lockRemoteRepo(pctx, j.env.workTree)
	if err != nil {
		return pushPrep{}, j.prepareErr(ctx, msgRepoBusy, err)
	}
	defer unlock()
	prep, err := j.prepare(pctx, a)
	if err != nil && pctx.Err() != nil {
		return pushPrep{}, j.prepareErr(ctx, msgPrepareTimeout, err)
	}
	return prep, err
}

func (j *pushJob) prepareErr(ctx context.Context, text string, err error) error {
	if ctx.Err() != nil {
		return public(msgPushPrepare, err)
	}
	return public(text, err)
}

func (j *pushJob) prepare(ctx context.Context, a policy.Action) (pushPrep, error) {
	repo, sess, in := j.env.repo, j.sess, j.in
	var prep pushPrep
	if j.d.Scratch != nil && j.d.Scratch.Rejections(sess.Host, rejectWindow) >= maxPushRejects {
		return prep, public(msgPushBackoff, fmt.Errorf("%d or more pushes rejected by the push rules in %s", maxPushRejects, rejectWindow))
	}
	remoteTip, err := j.state(ctx)
	if err != nil {
		return prep, err
	}
	prep.remoteTip = remoteTip
	if kind, err := repo.ObjectKind(ctx, in.Tip); err != nil || kind != "commit" {
		return prep, public(msgTipUnavailable, tipKindError(in.Tip, kind, err))
	}
	if prep.branches, err = j.trackedBranches(ctx, a); err != nil {
		return prep, err
	}
	if err := j.fetchBoundaries(ctx, prep.branches); err != nil {
		return prep, err
	}
	tips, err := repo.TrackingTips(ctx, in.Remote, prep.branches)
	if err != nil {
		return prep, public(msgPushPrepare, err)
	}
	plan, err := repo.Plan(ctx, in.Tip, tips, func(sha string) bool { return repo.IsSigned(sha, sess.Host, in.RepoID) }, maxResignFor(j.cfg, sess.Host))
	switch {
	case errors.Is(err, scratch.ErrTooManyResign):
		return prep, public(msgTooManyResign, err)
	case errors.Is(err, scratch.ErrTooManyCommits):
		return prep, public(msgTooManyCommits, err)
	case errors.Is(err, scratch.ErrNotFound), errors.Is(err, scratch.ErrBadCommit):
		return prep, public(msgHistoryBroken, err)
	case errors.Is(err, scratch.ErrUnsignable):
		var ue *scratch.UnsignableError
		errors.As(err, &ue)
		return prep, public(msgUnsignable+" ("+ue.SHA[:7]+")", err)
	case err != nil:
		return prep, public(msgPushPrepare, err)
	}
	prep.plan = plan
	for _, c := range plan.Commits {
		if serverMergeSubject(c.Message) {
			return prep, public(msgServerMerge, fmt.Errorf("commit %s has a subject the push rules skip", c.SHA[:7]))
		}
		if c.AuthorEmail == "" {
			return prep, public(msgBadAuthor, fmt.Errorf("commit %s has no author email", c.SHA[:7]))
		}
	}
	if len(pushAuthors(plan)) > maxPushAuthors {
		return prep, public(msgTooManyAuthors, fmt.Errorf("%d distinct authors, at most %d", len(pushAuthors(plan)), maxPushAuthors))
	}
	if err := j.checkSignBudget(plan.Recreated); err != nil {
		return prep, err
	}
	facts, err := j.recordDiffs(ctx, plan)
	if err != nil {
		return prep, err
	}
	facts["new_commits"] = strconv.Itoa(len(plan.Commits))
	facts["resign_count"] = strconv.Itoa(plan.Recreated)
	facts["commits"] = commitsFact(plan.Commits)
	if authors := authorsFact(plan.Commits); authors != "" {
		facts["authors"] = authors
	}
	prep.facts = facts
	return prep, nil
}

func (j *pushJob) recordDiffs(ctx context.Context, plan scratch.Plan) (map[string]string, error) {
	facts := map[string]string{}
	var hashes, stats strings.Builder
	var total int64
	limit := j.d.diffCap(j.sess.Host)
	for _, c := range plan.Commits {
		if !c.Recreate {
			continue
		}
		parent := ""
		if len(c.Parents) > 0 {
			parent = c.Parents[0]
		}
		patch, err := j.env.repo.Diff(ctx, parent, c.Tree)
		switch {
		case errors.Is(err, scratch.ErrTooLarge):
			return nil, public(msgDiffTooLarge, err)
		case errors.Is(err, scratch.ErrQuotaExceeded):
			return nil, public(msgQuota, err)
		case err != nil:
			return nil, public("could not compute the diff", err)
		}
		if total += int64(len(patch.Bytes)); total > limit {
			return nil, public(msgDiffTooLarge, fmt.Errorf("the diffs of the re-signed commits together exceed %d bytes", limit))
		}
		if j.d.DiffDir == "" {
			return nil, errors.New("no diff store configured, refusing to sign unrecorded content")
		}
		held, err := storeDiffHeld(filepath.Join(j.d.DiffDir, j.sess.Host), patch, j.d.diffStoreBudget(j.sess.Host))
		if err == nil {
			j.held = append(j.held, held)
		}
		if err != nil {
			text := "could not store the diff"
			if errors.Is(err, scratch.ErrQuotaExceeded) {
				text = msgQuota
			}
			return nil, public(text, fmt.Errorf("the diff could not be stored in full, refusing to sign unrecorded content: %w", err))
		}
		hashes.WriteString(c.SHA + "=" + patch.SHA256 + "\n")
		stats.WriteString(c.SHA[:7] + "\n" + patch.Stat)
		if !strings.HasSuffix(patch.Stat, "\n") {
			stats.WriteString("\n")
		}
	}
	if hashes.Len() > 0 {
		sum := sha256.Sum256([]byte(hashes.String()))
		facts["resign_diffs_sha256"] = hex.EncodeToString(sum[:])
		facts["diff_stat"] = statForFacts(stats.String())
	}
	return facts, nil
}

func cleanSubject(raw []byte) string {
	subject, _, _ := strings.Cut(strings.ToValidUTF8(string(raw), ""), "\n")
	return cleanLine(subject)
}

func authorsFact(commits []scratch.PlanCommit) string {
	var seen []string
	for _, c := range commits {
		if !c.Recreate {
			continue
		}
		a := cleanLine(c.AuthorName + " <" + c.AuthorEmail + ">")
		if !slices.Contains(seen, a) {
			seen = append(seen, a)
		}
	}
	if len(seen) > maxAuthorFacts {
		rest := len(seen) - maxAuthorFacts
		seen = append(seen[:maxAuthorFacts], fmt.Sprintf("... and %d more", rest))
	}
	return strings.Join(seen, "\n")
}

func cleanLine(subject string) string {
	subject = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
			return '?'
		}
		return r
	}, subject)
	if len(subject) > maxCommitSubject {
		cut := maxCommitSubject
		for cut > 0 && !utf8.RuneStart(subject[cut]) {
			cut--
		}
		subject = subject[:cut] + "..."
	}
	return subject
}

func commitsFact(commits []scratch.PlanCommit) string {
	lines := make([]string, 0, min(len(commits), maxCommitFacts)+1)
	for i, c := range commits {
		if i == maxCommitFacts {
			lines = append(lines, fmt.Sprintf("... and %d more", len(commits)-maxCommitFacts))
			break
		}
		lines = append(lines, c.SHA[:7]+" "+cleanSubject(c.Message))
	}
	return strings.Join(lines, "\n")
}

func authorLine(c scratch.PlanCommit) string {
	return c.AuthorName + " <" + c.AuthorEmail + "> " + c.AuthorDate
}

func authorLines(raw []byte) []string {
	head, _, _ := bytes.Cut(raw, []byte("\n\n"))
	var out []string
	for l := range strings.SplitSeq(string(head), "\n") {
		if v, ok := strings.CutPrefix(l, "author "); ok {
			out = append(out, v)
		}
	}
	return out
}

func (j *pushJob) resign(ctx context.Context, plan scratch.Plan, audit map[string]string) ([]hostproto.ResignedCommit, map[string]string, error) {
	repo, sess := j.env.repo, j.sess
	defer j.d.Scratch.Invalidate(sess.Host)
	mapping := map[string]string{}
	var out []hostproto.ResignedCommit
	var total int
	batch, index, err := j.phoneBatch(ctx, j.phoneContext(), plan)
	if err != nil {
		return nil, nil, public(msgResignFailed, err)
	}
	if batch != nil {
		defer batch.Close()
	}
	for _, c := range plan.Commits {
		if !c.Recreate {
			continue
		}
		release, err := j.d.Scratch.ReserveSignature(sess.Host, time.Now().Add(-signBudgetWindow), maxSignaturesFor(j.cfg, sess.Host))
		switch {
		case errors.Is(err, scratch.ErrSignBudget):
			return nil, nil, public(msgSignBudget, err)
		case err != nil:
			return nil, nil, public(msgResignFailed, err)
		}
		defer release()
		parents := make([]string, len(c.Parents))
		for i, p := range c.Parents {
			parents[i] = cmp.Or(mapping[p], p)
		}
		sha, err := j.d.commitTree(ctx, j.gr, gitexec.CommitTreeInput{
			Tree: c.Tree, Parents: parents, Message: c.Message,
			AuthorName: c.AuthorName, AuthorEmail: c.AuthorEmail, AuthorDate: c.AuthorDate,
		}, signer.RunOptions{Ctx: j.phoneContext(), Batch: batch, Index: index[c.SHA]})
		if err != nil {
			return nil, nil, signFailure(msgResignFailed, err)
		}
		j.signed = true
		audit["unrecorded_signature"] = c.SHA[:7] + "->" + sha[:7]
		raw, err := repo.CommitObject(ctx, sha)
		if err != nil {
			return nil, nil, public(msgResignFailed, err)
		}
		tree, gotParents := parseCommitHeaders(raw)
		if tree != c.Tree || !slices.Equal(gotParents, parents) || commitMessageOf(raw) != string(c.Message) ||
			!slices.Equal(authorLines(raw), []string{authorLine(c)}) {
			return nil, nil, public(msgResignFailed, errors.New("a re-signed commit differs from its original in tree, parents, author or message"))
		}
		if total += len(raw); total > maxResignedBytes {
			return nil, nil, public(msgResignFailed, errors.New("the re-signed commit objects are too large to return"))
		}
		if err := repo.RecordSigned(sha, sess.Host, sess.ID, time.Now()); err != nil {
			return nil, nil, public(msgResignFailed, fmt.Errorf("recording the signed commit failed: %w", err))
		}
		release()
		delete(audit, "unrecorded_signature")
		mapping[c.SHA] = sha
		if batch != nil {
			batch.Done(index[c.SHA], sha)
		}
		out = append(out, hostproto.ResignedCommit{Old: c.SHA, New: sha, Object: raw})
		audit["resigned"] = resignedFact(out)
		if err := repo.MarkKnown(ctx, sha); err != nil {
			return nil, nil, public(msgResignFailed, fmt.Errorf("recording the signed commit as a known tip failed: %w", err))
		}
	}
	return out, mapping, nil
}

func (j *pushJob) phoneContext() phonesign.Context {
	return phonesign.Context{Repo: remote.Display(j.in.RepoURL), Session: j.sess.Label, Host: j.sess.Host, ChangesOf: j.d.changesOf(j.gr, gitexec.ChangesOpts{})}
}

func (j *pushJob) phoneBatch(ctx context.Context, pc phonesign.Context, plan scratch.Plan) (*phonesign.Batch, map[string]int, error) {
	if j.d.Phone == nil || plan.Recreated == 0 {
		return nil, nil, nil
	}
	index := map[string]int{}
	var entries []phonesign.Entry
	for _, c := range plan.Commits {
		if !c.Recreate {
			continue
		}
		parents := make([]phonesign.Parent, len(c.Parents))
		for i, p := range c.Parents {
			if k, ok := index[p]; ok {
				parents[i] = phonesign.Parent{Entry: &k}
			} else {
				parents[i] = phonesign.Parent{SHA: p}
			}
		}
		index[c.SHA] = len(entries)
		entries = append(entries, phonesign.Entry{Tree: c.Tree, Parents: parents, Author: authorLine(c), Message: string(c.Message)})
	}
	b, err := j.d.Phone.NewBatch(ctx, pc, entries)
	if err != nil {
		return nil, nil, err
	}
	return b, index, nil
}

func resignedFact(res []hostproto.ResignedCommit) string {
	parts := make([]string, len(res))
	for i, r := range res {
		parts[i] = r.Old[:7] + "->" + r.New[:7]
	}
	return strings.Join(parts, ",")
}

func (j *pushJob) run(ctx context.Context, prep pushPrep, audit map[string]string) (PushResult, error) {
	repo, sess, in := j.env.repo, j.sess, j.in
	defer func() {
		if err := repo.Unstage(); err != nil {
			slog.Warn("scratch work tree could not be removed", "host", sess.Host, "error", err)
		}
	}()
	gr, err := j.d.httpsRepo(ctx, j.cfg, j.gr, in.RepoURL)
	if err != nil {
		return PushResult{}, public(errHTTPSDetect.Error(), err)
	}
	j.gr = gr
	resigned, mapping, err := j.resign(ctx, prep.plan, audit)
	if err != nil {
		return PushResult{}, err
	}
	newTip := cmp.Or(mapping[in.Tip], in.Tip)
	audit["new_tip"] = newTip
	if err := repo.Unstage(); err != nil {
		return PushResult{}, public(msgPushFailed, fmt.Errorf("removing the scratch work tree failed: %w", err))
	}
	hookCtx, cancelHooks := context.WithTimeout(ctx, hookPhaseBudget)
	defer cancelHooks()
	for _, email := range pushAuthors(prep.plan) {
		res, err := gitexec.PrePushAs(hookCtx, j.d.Git, j.gr, in.Remote, in.RepoURL, in.Branch, newTip, prep.remoteTip, email)
		if err != nil {
			return PushResult{}, public(msgPushFailed, err)
		}
		if res.ExitCode != 0 {
			return PushResult{}, j.pushFailure(res)
		}
	}
	cancelHooks()
	var lease *gitexec.Lease
	if in.Force {
		lease = &gitexec.Lease{Expected: prep.remoteTip}
	}
	res, err := gitexec.PushRemote(ctx, j.d.Git, j.gr, in.Remote, in.RepoURL, in.Branch, newTip, lease)
	if err != nil {
		return PushResult{}, public(msgPushFailed, err)
	}
	if res.ExitCode != 0 {
		return PushResult{}, j.pushFailure(res)
	}
	if err := repo.SetTracking(ctx, in.Remote, in.Branch, newTip); err != nil {
		slog.Warn("tracking ref could not be updated", "host", sess.Host, "error", err)
	}
	j.d.Scratch.Invalidate(sess.Host)
	return PushResult{NewTip: newTip, Resigned: resigned, Stdout: "pushed " + in.Branch}, nil
}

// hiddenRules are rule ids a host is never told: that one fired is a bit about the blocked-name
// list, and a host that picks the pushed text could use the bits to find out which words are on it.
var hiddenRules = []string{"blocked-name-hash"}

var ruleLineRe = regexp.MustCompile(`^\s+ERROR\s+([a-z0-9][a-z0-9-]{0,39})(\s|$)`)

// pushHookStderr turns the stderr of a failed push into what the host may see: nothing when the
// remote spoke (its lines would leak forge detail) or the hook printed no rule line, else one
// fixed sentence with the ids of the rules that failed (never where, what or which line, and never
// a hidden rule). The hook's full text stays in the audit record.
func pushHookStderr(stderr string) string {
	var ids []string
	saw := false
	for l := range strings.SplitSeq(stderr, "\n") {
		if strings.HasPrefix(l, "remote:") || strings.HasPrefix(l, "To ") || strings.HasPrefix(l, " ! [") || strings.HasPrefix(l, "fatal:") {
			return ""
		}
		m := ruleLineRe.FindStringSubmatch(l)
		saw = saw || m != nil
		if m != nil && !slices.Contains(hiddenRules, m[1]) && !slices.Contains(ids, m[1]) {
			ids = append(ids, m[1])
		}
	}
	if len(ids) > 8 {
		ids = ids[:8]
	}
	if len(ids) == 0 {
		if saw {
			return "rejected by the push rules"
		}
		return ""
	}
	return "rejected by the push rules: " + strings.Join(ids, ", ")
}

// maxPushAuthors is how many distinct author emails one push may carry: the pre-push hook runs
// once for each of them (see pushAuthors).
const maxPushAuthors = 8

const msgTooManyAuthors = "too many different authors in the pushed range"

// pushAuthors are the distinct author emails of the commits a push sends, in order. The host
// picks them and a re-signed commit keeps its author, but a pre-push hook that only lints the
// user's own identities would skip those commits, so gatekeeper runs the hook once more for each
// author, with that email as the repository identity (gitexec.PrePushAs).
func pushAuthors(plan scratch.Plan) []string {
	var out []string
	for _, c := range plan.Commits {
		if !slices.Contains(out, c.AuthorEmail) {
			out = append(out, c.AuthorEmail)
		}
	}
	return out
}

func (j *pushJob) pushFailure(res gitexec.Result) error {
	if ruleRejected(res.Stderr) {
		j.d.Scratch.AddRejection(j.sess.Host)
	}
	detail := fmt.Errorf("%w: exit %d: %s", gate.ErrExitCode, res.ExitCode, strings.TrimSpace(res.Stderr))
	if text := pushHookStderr(res.Stderr); text != "" {
		return public(msgPushFailed+": "+text, detail)
	}
	return public(msgPushFailed, detail)
}

const (
	msgServerMerge = "a commit message cannot be pushed through a remote host"
	msgPushBackoff = "too many pushes were rejected by the push rules, try again later"
	msgBadAuthor   = "a commit has an author email that cannot be checked"
)

var (
	// hookPhaseBudget bounds all the per-author hook runs of one push together, so the repository
	// lock is not held for one hook timeout per author.
	hookPhaseBudget = 5 * time.Minute
	// rejectWindow and maxPushRejects: after that many pushes of one host rejected by the push
	// rules inside the window, further pushes of the host are refused until old ones age out.
	rejectWindow   = 15 * time.Minute
	maxPushRejects = 5
)

// serverMergeSubject reports whether the subject of a commit message matches what push-rules'
// server_merge skips ("Merge ... into '...'"): a host that picks the subject would pick a commit
// the rules never read. The subject is git's: the first paragraph with its lines joined by spaces.
func serverMergeSubject(msg []byte) bool {
	para, _, _ := strings.Cut(strings.TrimSpace(string(msg)), "\n\n")
	subject := strings.ToLower(strings.Join(strings.Fields(strings.ReplaceAll(para, "\n", " ")), " "))
	return strings.HasPrefix(subject, "merge ") && strings.Contains(subject, " into '")
}

// ruleRejected reports whether a failed push's stderr carries a rule line of the pre-push hook
// and nothing from the remote: the failures that count towards the host's back-off.
func ruleRejected(stderr string) bool {
	saw := false
	for l := range strings.SplitSeq(stderr, "\n") {
		if strings.HasPrefix(l, "remote:") || strings.HasPrefix(l, "To ") || strings.HasPrefix(l, " ! [") || strings.HasPrefix(l, "fatal:") {
			return false
		}
		saw = saw || ruleLineRe.MatchString(l)
	}
	return saw
}
