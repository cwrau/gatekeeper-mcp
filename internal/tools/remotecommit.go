package tools

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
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

var remoteRepoLocks sync.Map

func lockRemoteRepo(dir string) func() {
	v, _ := remoteRepoLocks.LoadOrStore(dir, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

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

func storeDiff(dir string, p scratch.Patch) error {
	sum := sha256.Sum256(p.Bytes)
	if hex.EncodeToString(sum[:]) != p.SHA256 {
		return errors.New("diff hash does not match its content")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	final := filepath.Join(dir, p.SHA256+".patch.gz")
	if fi, err := os.Lstat(final); err == nil && fi.Mode().IsRegular() {
		return nil
	}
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
	for _, line := range strings.Split(string(head), "\n") {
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
	for _, line := range strings.Split(m, "\n") {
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
	real, err := filepath.EvalSymlinks(dir)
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
			if within(r, real) || within(real, r) {
				return "", nil, errors.New("scratch repository is reachable from a mapped session root")
			}
		}
	}
	return real, others, nil
}

func (d *Deps) RemoteCommit(ctx context.Context, sess session.Session, in hostproto.CommitArgs) (CommitResult, error) {
	const tool = "git_commit"
	c, err := d.begin(sess, tool,
		"session_host", sess.Host, "repo_id", in.RepoID, "repo_url", remote.Display(in.RepoURL), "base", in.Base, "tree", in.Tree,
		"branch", in.Branch, "message_bytes", strconv.Itoa(len(in.Message)), "config_keys", configKeysFact(in.Config))
	if err != nil {
		return CommitResult{}, err
	}
	if sess.Host == "" {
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
	repo, err := d.scratchRepo(sess, in.RepoID, in.RepoURL)
	if err != nil {
		return CommitResult{}, c.reject(err)
	}
	workTree, others, err := d.checkScratchLocation(repo.Dir)
	if err != nil {
		return CommitResult{}, c.reject(err)
	}
	shadow, err := shadowBaseOf(workTree, nil, others)
	if err != nil {
		return CommitResult{}, c.reject(err)
	}
	if kind, err := repo.ObjectKind(ctx, in.Tree); err != nil || kind != "tree" {
		return CommitResult{}, c.reject(inputErr("tree object is not available: upload it first"))
	}
	if in.Base != "" {
		if kind, err := repo.ObjectKind(ctx, in.Base); err != nil || kind != "commit" {
			return CommitResult{}, c.reject(inputErr("base commit is not available: upload it first"))
		}
	}
	patch, err := repo.Diff(ctx, in.Base, in.Tree)
	if errors.Is(err, scratch.ErrTooLarge) {
		return CommitResult{}, c.reject(fmt.Errorf("the change is too large to record and sign: %w", err))
	}
	if err != nil {
		return CommitResult{}, c.reject(fmt.Errorf("computing the diff failed: %w", err))
	}
	if d.DiffDir == "" {
		return CommitResult{}, c.reject(errors.New("no diff store configured, refusing to sign unrecorded content"))
	}
	if err := storeDiff(d.DiffDir, patch); err != nil {
		return CommitResult{}, c.reject(fmt.Errorf("the diff could not be stored in full, refusing to sign unrecorded content: %w", err))
	}

	a := policy.Action{
		Tool: tool, Profile: sess.Profile, SessionHost: sess.Host,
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
		"diff_sha256":   patch.SHA256,
		"diff_stat":     statForFacts(patch.Stat),
	}
	var result CommitResult
	_, err = c.do(ctx, cfg, gate.Request{
		Action: a,
		Desc:   approval.Desc{Tool: tool, Facts: withPolicy(facts, cfg.Evaluate(a))},
		Run: func(ctx context.Context) (gate.Output, error) {
			unlock := lockRemoteRepo(workTree)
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
	if err := repo.Stage(ctx, in.Base, in.Tree); err != nil {
		return CommitResult{}, fmt.Errorf("staging the tree failed: %w", err)
	}
	gitDir := filepath.Join(workTree, ".git")
	mapped := append(slices.Clone(others), workTree)
	gr := gitexec.Repo{
		WorkTree: workTree, GitDir: gitDir, CommonDir: gitDir,
		Entries:    append([]gitsafe.Entry{{Key: "core.repositoryformatversion", Value: "0"}}, entries...),
		ShadowBase: shadow, Root: workTree,
		HostHooks: cfg.GitHooks == policy.GitHooksHost && cfg.RemoteHosts[sess.Host].GitHooks != policy.GitHooksNone, RepoConfigAllow: cfg.RepoConfigAllow, MappedRoots: mapped,
		AttrSource: emptyTreeID(len(in.Tree)),
	}
	res, err := gitexec.Commit(ctx, d.Git, gr, in.Message, d.Sign)
	if err != nil {
		return CommitResult{}, err
	}
	if res.ExitCode != 0 {
		return CommitResult{}, fmt.Errorf("%w: exit %d: %s", gate.ErrExitCode, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	rev, err := gitexec.RunHardened(ctx, d.Git, gr, gitexec.HardenedOpts{}, "rev-parse", "--verify", workBranchRef+"^{commit}")
	if err != nil {
		return CommitResult{}, fmt.Errorf("reading the new commit failed: %w", err)
	}
	sha := strings.TrimSpace(rev.Stdout)
	if !isFullObjectID(sha) {
		return CommitResult{}, errors.New("reading the new commit failed: unexpected output")
	}
	raw, err := repo.CommitObject(ctx, sha)
	if err != nil {
		return CommitResult{}, fmt.Errorf("reading the new commit failed: %w", err)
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
		return CommitResult{}, fmt.Errorf("recording the signed commit failed: %w", err)
	}
	if err := repo.MarkKnown(ctx, sha); err != nil {
		return CommitResult{}, fmt.Errorf("recording the signed commit as a known tip failed: %w", err)
	}
	return CommitResult{SHA: sha, Object: raw}, nil
}
