package forge

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"

	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

type glProjectJSON struct {
	ID                *int   `json:"id"`
	PathWithNamespace string `json:"path_with_namespace"`
	Namespace         struct {
		FullPath string `json:"full_path"`
	} `json:"namespace"`
	ForkedFrom *struct {
		PathWithNamespace string `json:"path_with_namespace"`
	} `json:"forked_from_project"`
	DefaultBranch string `json:"default_branch"`
	Archived      *bool  `json:"archived"`
}

func (g *Gatherer) glab(ctx context.Context, host, endpoint string, out any) error {
	return GitLab{R: g.R}.api(ctx, host, endpoint, out)
}

// Spike (2026-10-14): projects/{url-encoded path} returns id, path_with_namespace,
// namespace.full_path, forked_from_project (null or object), default_branch and
// archived; projects/{id}/forks?owned=true&per_page=1 returns a JSON array.
// No project owned by the user that has a fork was known on the probed host, so
// the non-empty forks case rests on the documented API shape.
func (g *Gatherer) gitlabRepo(ctx context.Context, info remote.Info) (RepoFacts, error) {
	var p glProjectJSON
	if err := g.glab(ctx, info.Host, "projects/"+url.PathEscape(info.Path), &p); err != nil {
		return RepoFacts{}, err
	}
	if p.ID == nil || p.PathWithNamespace == "" || p.Namespace.FullPath == "" || p.Archived == nil {
		return RepoFacts{}, errors.New("parse glab project: id, path, namespace or archived missing")
	}
	var me glUser
	if err := g.glab(ctx, info.Host, "user", &me); err != nil {
		return RepoFacts{}, err
	}
	if me.Username == "" {
		return RepoFacts{}, errors.New("authenticated user unknown")
	}
	var forks []struct {
		ID int `json:"id"`
	}
	if err := g.glab(ctx, info.Host, "projects/"+strconv.Itoa(*p.ID)+"/forks?owned=true&per_page=1", &forks); err != nil {
		return RepoFacts{}, err
	}
	if forks == nil {
		// `null` decodes to a nil slice; only an array says "no fork".
		return RepoFacts{}, errors.New("malformed forks reply")
	}
	rf := RepoFacts{
		Host: info.Host, Repo: info.Host + "/" + p.PathWithNamespace, Owner: p.Namespace.FullPath, Forge: forgeGitLab,
		IsFork: p.ForkedFrom != nil, Archived: *p.Archived, HasOwnFork: len(forks) > 0, DefaultBranch: p.DefaultBranch,
	}
	if p.ForkedFrom != nil {
		if p.ForkedFrom.PathWithNamespace == "" {
			return RepoFacts{}, errors.New("fork without a parent")
		}
		rf.Parent = info.Host + "/" + p.ForkedFrom.PathWithNamespace
		rf.OwnFork = sameUser(p.Namespace.FullPath, me.Username)
	}
	return rf, nil
}

func (g *Gatherer) gitlabProtected(ctx context.Context, info remote.Info, branch string) (bool, error) {
	var b struct {
		Protected *bool `json:"protected"`
	}
	endpoint := fmt.Sprintf("projects/%s/repository/branches/%s", url.PathEscape(info.Path), url.PathEscape(branch))
	if err := g.glab(ctx, info.Host, endpoint, &b); err != nil {
		return false, err
	}
	if b.Protected == nil {
		return false, errors.New("protected missing")
	}
	return *b.Protected, nil
}
