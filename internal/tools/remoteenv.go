package tools

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

type remoteEnv struct {
	repo     *scratch.Repo
	workTree string
	shadow   string
	others   []string
}

func (d *Deps) remoteEnvFor(repo *scratch.Repo) (remoteEnv, error) {
	workTree, others, err := d.checkScratchLocation(repo.Dir)
	if err != nil {
		return remoteEnv{}, err
	}
	shadow, err := shadowBaseOf(workTree, nil, others)
	if err != nil {
		return remoteEnv{}, err
	}
	return remoteEnv{repo: repo, workTree: workTree, shadow: shadow, others: others}, nil
}

func hostHooksActive(cfg *policy.Config, sess session.Session) bool {
	return cfg.GitHooks == policy.GitHooksHost && cfg.RemoteHosts[sess.Host].GitHooks == policy.GitHooksInherit
}

func (e remoteEnv) gitRepo(cfg *policy.Config, sess session.Session, entries []gitsafe.Entry, hexLen int) gitexec.Repo {
	gitDir := filepath.Join(e.workTree, ".git")
	return gitexec.Repo{
		WorkTree: e.workTree, GitDir: gitDir, CommonDir: gitDir,
		Entries:    append([]gitsafe.Entry{{Key: "core.repositoryformatversion", Value: "0"}}, entries...),
		ShadowBase: e.shadow, Root: e.workTree,
		HostHooks: hostHooksActive(cfg, sess), RepoConfigAllow: cfg.RepoConfigAllow,
		MappedRoots: append(slices.Clone(e.others), e.workTree),
		AttrSource:  emptyTreeID(hexLen),
	}
}

func (c *call) openRemote(repoID, repoURL string) (remoteEnv, func(), error) {
	repo, err := c.d.scratchRepo(c.sess, repoID, repoURL)
	switch {
	case errors.Is(err, errNoRemoteHosts):
		return remoteEnv{}, nil, c.reject(err)
	case errors.Is(err, scratch.ErrNoIdentity), errors.Is(err, scratch.ErrQuotaExceeded):
		return remoteEnv{}, nil, c.rejectPublic(err.Error(), err)
	case err != nil:
		return remoteEnv{}, nil, c.rejectPublic(msgRepoUnavailable, err)
	}
	release := repo.Hold()
	env, err := c.d.remoteEnvFor(repo)
	if err != nil {
		release()
		return remoteEnv{}, nil, c.rejectPublic(msgRepoUnavailable, fmt.Errorf("scratch location: %w", err))
	}
	return env, release, nil
}

// pushRepo is gitRepo for a remote push. The global pre-push hook of the main gatekeeper host
// always runs (whatever git_hooks says), and it reads its settings (pushrules.*) from the main
// side only: the host's global git config, which git reads itself, and the operator's per-host
// push_config. Custom-section keys the host sent in the call config are dropped here, so the
// host cannot skip or loosen a rule.
func (e remoteEnv) pushRepo(cfg *policy.Config, sess session.Session, hostEntries []gitsafe.Entry, hexLen int) gitexec.Repo {
	drop := map[int]bool{}
	for _, i := range gitsafe.CopyableIndexes(hostEntries, cfg.RepoConfigAllow) {
		drop[i] = true
	}
	ops := cfg.RemoteHosts[sess.Host].PushConfig
	var entries []gitsafe.Entry
	for i, en := range hostEntries {
		if drop[i] {
			continue
		}
		if slices.ContainsFunc(slices.Collect(maps.Keys(ops)), func(k string) bool { return strings.EqualFold(k, en.Key) }) {
			continue
		}
		entries = append(entries, en)
	}
	keys := make([]string, 0, len(ops))
	for k := range ops {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		entries = append(entries, gitsafe.Entry{Key: k, Value: ops[k]})
	}
	gr := e.gitRepo(cfg, sess, entries, hexLen)
	gr.RequirePrePush = true
	gr.RepoConfigAllow = keys
	return gr
}
