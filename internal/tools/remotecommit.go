package tools

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	workBranchRef   = "refs/heads/work"
	statSummaryNote = "(stat too long for this field, full diff in the diff store)"
)

var errNoRemoteHosts = errors.New("remote hosts are not enabled")

type CommitResult struct {
	SHA    string
	Object []byte
}

type repoLock struct {
	slot chan struct{}
	refs int
}

var remoteRepoLocks = struct {
	sync.Mutex
	m map[string]*repoLock
}{m: map[string]*repoLock{}}

func releaseRepoLockRef(dir string, l *repoLock) {
	remoteRepoLocks.Lock()
	defer remoteRepoLocks.Unlock()
	if l.refs--; l.refs <= 0 {
		delete(remoteRepoLocks.m, dir)
	}
}

func lockRemoteRepo(ctx context.Context, dir string) (func(), error) {
	remoteRepoLocks.Lock()
	l := remoteRepoLocks.m[dir]
	if l == nil {
		l = &repoLock{slot: make(chan struct{}, 1)}
		remoteRepoLocks.m[dir] = l
	}
	l.refs++
	remoteRepoLocks.Unlock()
	select {
	case l.slot <- struct{}{}:
	case <-ctx.Done():
		releaseRepoLockRef(dir, l)
		return nil, ctx.Err()
	}
	return func() {
		<-l.slot
		releaseRepoLockRef(dir, l)
	}, nil
}

func remoteRepoLockCount() int {
	remoteRepoLocks.Lock()
	defer remoteRepoLocks.Unlock()
	return len(remoteRepoLocks.m)
}

type publicError struct {
	text   string
	detail error
}

func (e *publicError) Error() string       { return e.text }
func (e *publicError) Unwrap() error       { return e.detail }
func (e *publicError) AuditDetail() string { return e.detail.Error() }

func public(text string, detail error) error {
	return &publicError{text: text, detail: detail}
}

const maxHookStderr = 1024

func hookStderr(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(strings.TrimSpace(s), ""))
	if len(s) > maxHookStderr {
		s = strings.ToValidUTF8(s[:maxHookStderr], "") + "..."
	}
	return strings.TrimSpace(s)
}

type bundleSHAKey struct{}

func WithBundleSHA256(ctx context.Context, sum string) context.Context {
	return context.WithValue(ctx, bundleSHAKey{}, sum)
}

func BundleSHA256(ctx context.Context) string {
	s, _ := ctx.Value(bundleSHAKey{}).(string)
	return s
}

const (
	defaultDiffStoreBytes = 512 << 20
	msgQuota              = "host storage quota exceeded"
	msgRepoUnavailable    = "repository not available"
	msgRepoBusy           = "the repository is busy, try again later"
	msgCommitFailed       = "could not create the commit"
)

var diffStoreMu sync.Mutex

func checkRepoURL(u string) error {
	if err := checkLen("repo_url", u, maxPathBytes); err != nil {
		return err
	}
	if !utf8.ValidString(u) {
		return inputErr("repo_url is not valid UTF-8")
	}
	if strings.ContainsFunc(u, unicode.IsControl) {
		return inputErr("repo_url contains control characters")
	}
	if err := remote.CheckRepoURL(u); err != nil {
		return inputErr("%s", err.Error())
	}
	return nil
}

func emptyTreeID(hexLen int) string {
	if hexLen == 64 {
		return "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
	}
	return "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
}

func isFullObjectID(s string) bool { return gitexec.ValidObjectID(s) }

func dirBytes(dir string) int64 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	var total int64
	for _, e := range entries {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
	}
	return total
}

func storeDiff(dir string, p scratch.Patch, budget int64) error {
	diffStoreMu.Lock()
	defer diffStoreMu.Unlock()
	final, _, err := storeDiffLocked(dir, p, budget)
	if pin := diffPins[final]; err == nil && pin != nil {
		pin.kept = true
	}
	return err
}

type diffPin struct {
	n       int
	created bool
	kept    bool
}

var diffPins = map[string]*diffPin{}

type heldDiff struct{ path string }

func storeDiffHeld(dir string, p scratch.Patch, budget int64) (heldDiff, error) {
	diffStoreMu.Lock()
	defer diffStoreMu.Unlock()
	final, created, err := storeDiffLocked(dir, p, budget)
	if err != nil {
		return heldDiff{}, err
	}
	pin := diffPins[final]
	if pin == nil {
		pin = &diffPin{}
		diffPins[final] = pin
	}
	pin.n++
	pin.created = pin.created || created
	return heldDiff{path: final}, nil
}

func releaseDiffs(held []heldDiff, keep bool) {
	diffStoreMu.Lock()
	defer diffStoreMu.Unlock()
	for _, h := range held {
		pin := diffPins[h.path]
		if pin == nil {
			continue
		}
		pin.kept = pin.kept || keep
		if pin.n--; pin.n > 0 {
			continue
		}
		delete(diffPins, h.path)
		if pin.created && !pin.kept {
			if err := os.Remove(h.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				slog.Warn("diff of a call that signed nothing could not be removed", "error", err)
			}
		}
	}
}

func storeDiffLocked(dir string, p scratch.Patch, budget int64) (final string, created bool, err error) {
	sum := sha256.Sum256(p.Bytes)
	if hex.EncodeToString(sum[:]) != p.SHA256 {
		return "", false, errors.New("diff hash does not match its content")
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return "", false, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", false, err
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // directory needs the search bit, 0700 is owner-only
		return "", false, err
	}
	final = filepath.Join(dir, p.SHA256+".patch.gz")
	if fi, err := os.Lstat(final); err == nil && fi.Mode().IsRegular() {
		return final, false, nil
	}
	return final, true, writeDiffFile(dir, final, p, budget)
}

func writeDiffFile(dir, final string, p scratch.Patch, budget int64) error {
	used := dirBytes(dir)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	zw := gzip.NewWriter(tmp)
	if _, err := zw.Write(p.Bytes); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	fi, err := tmp.Stat()
	if err != nil {
		return err
	}
	if used+fi.Size() > budget {
		return fmt.Errorf("%w: diff store of this host is at %d of %d bytes", scratch.ErrQuotaExceeded, used, budget)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, final); err != nil {
		return err
	}
	ok = true
	return nil
}

func statForFacts(stat string) string {
	if len(stat) <= maxFactValueBytes {
		return stat
	}
	lines := strings.Split(strings.TrimRight(stat, "\n"), "\n")
	last := lines[len(lines)-1]
	return statSummaryNote + "\n" + last
}

const (
	maxConfigEntries  = 64
	maxConfigValue    = 4 << 10
	maxConfigKeysFact = 4 << 10
)

func configKeysFact(cfg map[string]string) string {
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		keys = append(keys, strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return '?'
			}
			return r
		}, k))
	}
	slices.Sort(keys)
	out := strings.Join(keys, ",")
	if len(out) > maxConfigKeysFact {
		out = strings.ToValidUTF8(out[:maxConfigKeysFact], "") + "..."
	}
	return out
}

func configEntries(cfg map[string]string) ([]gitsafe.Entry, error) {
	if len(cfg) > maxConfigEntries {
		return nil, inputErr("too many config entries (%d, max %d)", len(cfg), maxConfigEntries)
	}
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]gitsafe.Entry, 0, len(keys))
	for _, k := range keys {
		if len(k) > maxNameBytes {
			return nil, inputErr("config key is longer than %d bytes", maxNameBytes)
		}
		if err := checkLen("config value", cfg[k], maxConfigValue); err != nil {
			return nil, err
		}
		out = append(out, gitsafe.Entry{Key: k, Value: cfg[k]})
	}
	return out, nil
}

func parseCommitHeaders(raw []byte) (tree string, parents []string) {
	head, _, _ := bytes.Cut(raw, []byte("\n\n"))
	for line := range strings.SplitSeq(string(head), "\n") {
		switch {
		case strings.HasPrefix(line, "tree "):
			tree = strings.TrimPrefix(line, "tree ")
		case strings.HasPrefix(line, "parent "):
			parents = append(parents, strings.TrimPrefix(line, "parent "))
		}
	}
	return tree, parents
}

func commitMessageOf(raw []byte) string {
	_, msg, _ := bytes.Cut(raw, []byte("\n\n"))
	return string(msg)
}

func cleanCommitMessage(m string) string {
	var out []string
	blank := false
	for line := range strings.SplitSeq(m, "\n") {
		line = strings.TrimRight(line, " \t\v\f\r")
		if line == "" {
			blank = len(out) > 0
			continue
		}
		if blank {
			out = append(out, "")
			blank = false
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n") + "\n"
}

func (d *Deps) scratchRepo(sess session.Session, repoID, repoURL string) (*scratch.Repo, error) {
	if d.Scratch == nil {
		return nil, errNoRemoteHosts
	}
	return d.Scratch.Repo(sess.Host, repoID, repoURL)
}

func (d *Deps) checkScratchLocation(dir string) (string, []string, error) {
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", nil, errors.New("scratch repository is not available")
	}
	var others []string
	if d.AllRoots != nil {
		others = d.AllRoots()
	}
	for _, h := range others {
		roots := []string{filepath.Clean(h)}
		if r, err := filepath.EvalSymlinks(h); err == nil {
			roots = append(roots, r)
		}
		for _, r := range roots {
			if within(r, resolved) || within(resolved, r) {
				return "", nil, errors.New("scratch repository is reachable from a mapped session root")
			}
		}
	}
	return resolved, others, nil
}

func (d *Deps) RemoteCommit(ctx context.Context, sess session.Session, in hostproto.CommitArgs) (CommitResult, error) {
	const tool = "git_commit"
	c, err := d.begin(sess, tool,
		"session_host", sess.Host, "repo_id", in.RepoID, "repo_url", remote.Display(in.RepoURL), "base", in.Base, "tree", in.Tree,
		"branch", in.Branch, "message_bytes", strconv.Itoa(len(in.Message)), "config_keys", configKeysFact(in.Config))
	if err != nil {
		return CommitResult{}, err
	}
	if !hostproto.ValidHostName(sess.Host) {
		return CommitResult{}, c.reject(inputErr("session does not belong to a remote host"))
	}
	if !hostproto.ValidRepoID(in.RepoID) {
		return CommitResult{}, c.reject(inputErr("invalid repo_id"))
	}
	if err := checkRepoURL(in.RepoURL); err != nil {
		return CommitResult{}, c.reject(err)
	}
	if err := checkText("message", in.Message, true); err != nil {
		return CommitResult{}, c.reject(err)
	}
	if err := checkName("branch", in.Branch, gitsafe.ValidRef); err != nil {
		return CommitResult{}, c.reject(err)
	}
	if !isFullObjectID(in.Tree) {
		return CommitResult{}, c.reject(inputErr("tree must be a full lowercase object id"))
	}
	if in.Base != "" && (!isFullObjectID(in.Base) || len(in.Base) != len(in.Tree)) {
		return CommitResult{}, c.reject(inputErr("base must be empty or a full lowercase object id of the tree's length"))
	}
	entries, err := configEntries(in.Config)
	if err != nil {
		return CommitResult{}, c.reject(err)
	}
	cfg, err := d.policy()
	if err != nil {
		return CommitResult{}, c.reject(err)
	}
	if err := gitsafe.CheckConfig(entries, cfg.RepoConfigAllow); err != nil {
		return CommitResult{}, c.reject(err)
	}
	a := policy.Action{
		Tool: tool, Profile: sess.Profile, SessionHost: sess.Host, Unsandboxed: sess.Unsandboxed,
		Args: map[string]string{"message": in.Message, "branch": in.Branch, "repo_url": in.RepoURL},
	}
	facts := map[string]string{
		"session_host":  sess.Host,
		"repo_id":       in.RepoID,
		"repo_url":      remote.Display(in.RepoURL),
		"base":          in.Base,
		"tree":          in.Tree,
		"branch":        in.Branch,
		"message_bytes": strconv.Itoa(len(in.Message)),
		"config_keys":   configKeysFact(in.Config),
		"message":       in.Message,
	}
	dec := cfg.Evaluate(a)
	if dec.Tier == policy.Deny || (d.Gate.Active != nil && !d.Gate.Active(sess.ID)) {
		_, err := c.do(ctx, cfg, gate.Request{
			Action: a,
			Desc:   approval.Desc{Tool: tool, Facts: withPolicy(facts, dec)},
			Run: func(context.Context) (gate.Output, error) {
				return gate.Output{}, errors.New("refused call reached its action")
			},
		})
		return CommitResult{}, err
	}
	if dec.Tier == policy.Tier2 {
		if err := c.tier2Room(); err != nil {
			return CommitResult{}, err
		}
	}
	repo, err := d.scratchRepo(sess, in.RepoID, in.RepoURL)
	switch {
	case errors.Is(err, errNoRemoteHosts):
		return CommitResult{}, c.reject(err)
	case errors.Is(err, scratch.ErrNoIdentity), errors.Is(err, scratch.ErrQuotaExceeded):
		return CommitResult{}, c.rejectPublic(err.Error(), err)
	case err != nil:
		return CommitResult{}, c.rejectPublic(msgRepoUnavailable, err)
	}
	defer repo.Hold()()
	workTree, others, err := d.checkScratchLocation(repo.Dir)
	if err != nil {
		return CommitResult{}, c.rejectPublic(msgRepoUnavailable, err)
	}
	shadow, err := shadowBaseOf(workTree, nil, others)
	if err != nil {
		return CommitResult{}, c.rejectPublic(msgRepoUnavailable, err)
	}
	if kind, err := repo.ObjectKind(ctx, in.Tree); err != nil || kind != "tree" {
		return CommitResult{}, c.reject(inputErr("tree object is not available: upload it first"))
	}
	if in.Base != "" {
		if kind, err := repo.ObjectKind(ctx, in.Base); err != nil || kind != "commit" {
			return CommitResult{}, c.reject(inputErr("base commit is not available: upload it first"))
		}
	}
	if err := repo.CheckRoom(ctx, in.Tree); err != nil {
		switch {
		case errors.Is(err, scratch.ErrQuotaExceeded):
			return CommitResult{}, c.rejectPublic(msgQuota, err)
		case errors.Is(err, scratch.ErrTooLarge):
			return CommitResult{}, c.rejectPublic("the change is too large to record and sign", err)
		}
		return CommitResult{}, c.rejectPublic("could not compute the diff", err)
	}
	patch, err := repo.Diff(ctx, in.Base, in.Tree)
	if errors.Is(err, scratch.ErrTooLarge) {
		return CommitResult{}, c.rejectPublic("the change is too large to record and sign", fmt.Errorf("the change is too large to record and sign: %w", err))
	}
	if err != nil {
		return CommitResult{}, c.rejectPublic("could not compute the diff", err)
	}
	if d.DiffDir == "" {
		return CommitResult{}, c.reject(errors.New("no diff store configured, refusing to sign unrecorded content"))
	}
	if err := storeDiff(filepath.Join(d.DiffDir, sess.Host), patch, d.diffStoreBudget(sess.Host)); err != nil {
		text := "could not store the diff"
		if errors.Is(err, scratch.ErrQuotaExceeded) {
			text = msgQuota
		}
		return CommitResult{}, c.rejectPublic(text, fmt.Errorf("the diff could not be stored in full, refusing to sign unrecorded content: %w", err))
	}

	facts["diff_sha256"] = patch.SHA256
	facts["diff_stat"] = statForFacts(patch.Stat)
	if sum := BundleSHA256(ctx); sum != "" {
		facts["bundle_sha256"] = sum
	}
	var result CommitResult
	_, err = c.do(ctx, cfg, gate.Request{
		Action: a,
		Desc:   approval.Desc{Tool: tool, Facts: withPolicy(facts, dec)},
		Run: func(ctx context.Context) (gate.Output, error) {
			unlock, err := lockRemoteRepo(ctx, workTree)
			if err != nil {
				return gate.Output{}, public(msgRepoBusy, err)
			}
			defer unlock()
			res, err := d.runRemoteCommit(ctx, cfg, sess, repo, workTree, shadow, others, entries, in)
			if err != nil {
				return gate.Output{}, err
			}
			result = res
			return gate.Output{}, nil
		},
	})
	if err != nil {
		return CommitResult{}, err
	}
	return result, nil
}

func (d *Deps) runRemoteCommit(ctx context.Context, cfg *policy.Config, sess session.Session, repo *scratch.Repo, workTree, shadow string, others []string, entries []gitsafe.Entry, in hostproto.CommitArgs) (CommitResult, error) {
	defer func() {
		if err := repo.Unstage(); err != nil {
			slog.Warn("scratch work tree could not be removed", "host", sess.Host, "error", err)
		}
	}()
	if err := repo.Stage(ctx, in.Base, in.Tree); err != nil {
		if errors.Is(err, scratch.ErrTooLarge) {
			return CommitResult{}, public("the change is too large to record and sign", err)
		}
		if errors.Is(err, scratch.ErrQuotaExceeded) {
			return CommitResult{}, public(msgQuota, err)
		}
		return CommitResult{}, public(msgCommitFailed, fmt.Errorf("staging the tree failed: %w", err))
	}
	gitDir := filepath.Join(workTree, ".git")
	mapped := append(slices.Clone(others), workTree)
	hooks := cfg.GitHooks == policy.GitHooksHost && cfg.RemoteHosts[sess.Host].GitHooks == policy.GitHooksInherit
	gr := gitexec.Repo{
		WorkTree: workTree, GitDir: gitDir, CommonDir: gitDir,
		Entries:    append([]gitsafe.Entry{{Key: "core.repositoryformatversion", Value: "0"}}, entries...),
		ShadowBase: shadow, Root: workTree,
		HostHooks: hooks, RepoConfigAllow: cfg.RepoConfigAllow, MappedRoots: mapped,
		AttrSource: emptyTreeID(len(in.Tree)),
	}
	res, err := d.commit(ctx, gr, in.Message, signer.RunOptions{Ctx: phonesign.Context{Repo: remote.Display(in.RepoURL), Session: sess.Label, Host: sess.Host, ChangesOf: d.changesOf(gr, gitexec.ChangesOpts{DuringSigning: true})}})
	if err != nil {
		return CommitResult{}, signFailure(msgCommitFailed, err)
	}
	if res.ExitCode != 0 {
		detail := fmt.Errorf("%w: exit %d: %s", gate.ErrExitCode, res.ExitCode, strings.TrimSpace(res.Stderr))
		if hooks {
			if text := hookStderr(res.Stderr); text != "" {
				return CommitResult{}, public(msgCommitFailed+": "+text, detail)
			}
		}
		return CommitResult{}, public(msgCommitFailed, detail)
	}
	rev, err := gitexec.RunHardened(ctx, d.Git, gr, gitexec.HardenedOpts{}, "rev-parse", "--verify", workBranchRef+"^{commit}")
	if err != nil {
		return CommitResult{}, public(msgCommitFailed, fmt.Errorf("reading the new commit failed: %w", err))
	}
	sha := strings.TrimSpace(rev.Stdout)
	if !isFullObjectID(sha) {
		return CommitResult{}, public(msgCommitFailed, errors.New("reading the new commit failed: unexpected output"))
	}
	raw, err := repo.CommitObject(ctx, sha)
	if err != nil {
		return CommitResult{}, public(msgCommitFailed, fmt.Errorf("reading the new commit failed: %w", err))
	}
	tree, parents := parseCommitHeaders(raw)
	wantParents := 0
	if in.Base != "" {
		wantParents = 1
	}
	if tree != in.Tree || len(parents) != wantParents || (wantParents == 1 && parents[0] != in.Base) {
		return CommitResult{}, errors.New("the created commit does not have the requested tree and parent, refusing to return it")
	}
	if commitMessageOf(raw) != cleanCommitMessage(in.Message) {
		return CommitResult{}, errors.New("the created commit message differs from the requested one (a commit-msg or prepare-commit-msg hook rewrote it), refusing to return it")
	}
	if err := repo.RecordSigned(sha, sess.Host, sess.ID, time.Now()); err != nil {
		return CommitResult{}, public(msgCommitFailed, fmt.Errorf("recording the signed commit failed: %w", err))
	}
	if err := repo.MarkKnown(ctx, sha); err != nil {
		return CommitResult{}, public(msgCommitFailed, fmt.Errorf("recording the signed commit as a known tip failed: %w", err))
	}
	d.Scratch.Invalidate(sess.Host)
	return CommitResult{SHA: sha, Object: raw}, nil
}

func (d *Deps) diffStoreBudget(host string) int64 {
	if d.DiffStoreBytes != nil {
		if n := d.DiffStoreBytes(host); n > 0 {
			return n
		}
	}
	return defaultDiffStoreBytes
}

func (c *call) rejectPublic(text string, detail error) error {
	slog.Warn("remote "+c.tool+" refused", "host", c.sess.Host, "reason", text, "error", detail)
	gerr := c.d.Gate.Reject(c.sess, c.tool, c.raw, detail.Error())
	if errors.Is(gerr, gate.ErrAudit) {
		return toAgentIn(c.sess, c.wt, gate.ErrAudit)
	}
	return toAgentIn(c.sess, c.wt, fmt.Errorf("%w: %s", gate.ErrRejected, text))
}
