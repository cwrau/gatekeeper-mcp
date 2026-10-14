package forge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

// One GraphQL round trip: the authenticated login, the repository and whether
// the login owns a fork of it.
//
// Spike (2026-10-14): `forks(first: 1, affiliations: [OWNER])` is relative to
// the viewer and works as is: totalCount was 1 on an upstream the viewer has a
// fork of and 0 on the fork itself and on an upstream without a fork, so
// ownerAffiliations is not needed.
const ghFactsQuery = `query($owner: String!, $name: String!) {
  viewer { login }
  repository(owner: $owner, name: $name) {
    nameWithOwner
    isFork
    isArchived
    owner { login }
    parent { nameWithOwner }
    defaultBranchRef { name }
    forks(first: 1, affiliations: [OWNER]) { totalCount }
  }
}`

type ghLoginObj struct {
	Login string `json:"login"`
}

type ghFactsReply struct {
	Data struct {
		Viewer     ghLoginObj `json:"viewer"`
		Repository *struct {
			NameWithOwner string     `json:"nameWithOwner"`
			IsFork        *bool      `json:"isFork"`
			IsArchived    *bool      `json:"isArchived"`
			Owner         ghLoginObj `json:"owner"`
			Parent        *struct {
				NameWithOwner string `json:"nameWithOwner"`
			} `json:"parent"`
			DefaultBranchRef *struct {
				Name string `json:"name"`
			} `json:"defaultBranchRef"`
			Forks *struct {
				TotalCount *int `json:"totalCount"`
			} `json:"forks"`
		} `json:"repository"`
	} `json:"data"`
	Errors []json.RawMessage `json:"errors"`
}

func ghOwnerName(info remote.Info) (owner, name string, err error) {
	if strings.Contains(info.Host, ":") {
		return "", "", fmt.Errorf("gh does not support a host with a port (%q)", info.Host)
	}
	parts := strings.Split(info.Path, "/")
	if len(parts) != 2 {
		return "", "", fmt.Errorf("a GitHub repository path has two segments, got %q", info.Path)
	}
	return parts[0], parts[1], nil
}

func (g *Gatherer) githubRepo(ctx context.Context, info remote.Info) (RepoFacts, error) {
	owner, name, err := ghOwnerName(info)
	if err != nil {
		return RepoFacts{}, err
	}
	out, err := g.R.Output(ctx, "gh", "api", "graphql", "--hostname", info.Host,
		"-f", "query="+ghFactsQuery, "-f", "owner="+owner, "-f", "name="+name)
	if err != nil {
		return RepoFacts{}, err
	}
	var r ghFactsReply
	if err := decodeJSON(out, &r); err != nil {
		return RepoFacts{}, fmt.Errorf("parse gh graphql: %w", err)
	}
	repo := r.Data.Repository
	switch {
	case len(r.Errors) > 0:
		return RepoFacts{}, errors.New("gh graphql returned errors")
	case repo == nil:
		return RepoFacts{}, errors.New("repository not found")
	case r.Data.Viewer.Login == "":
		return RepoFacts{}, errors.New("authenticated login unknown")
	case repo.NameWithOwner == "" || repo.Owner.Login == "":
		return RepoFacts{}, errors.New("repository name or owner missing")
	case repo.IsFork == nil || repo.IsArchived == nil:
		return RepoFacts{}, errors.New("isFork or isArchived missing")
	case repo.Forks == nil || repo.Forks.TotalCount == nil:
		return RepoFacts{}, errors.New("forks missing")
	}
	rf := RepoFacts{
		Host: info.Host, Repo: info.Host + "/" + repo.NameWithOwner, Owner: repo.Owner.Login, Forge: forgeGitHub,
		IsFork: *repo.IsFork, Archived: *repo.IsArchived, HasOwnFork: *repo.Forks.TotalCount > 0,
	}
	if repo.DefaultBranchRef != nil {
		rf.DefaultBranch = repo.DefaultBranchRef.Name
	}
	if rf.IsFork {
		if repo.Parent == nil || repo.Parent.NameWithOwner == "" {
			return RepoFacts{}, errors.New("fork without a parent")
		}
		rf.Parent = info.Host + "/" + repo.Parent.NameWithOwner
		rf.OwnFork = sameUser(repo.Owner.Login, r.Data.Viewer.Login)
	}
	return rf, nil
}

// Spike (2026-10-14): GET repos/{o}/{r}/branches/{b} returns {name, protected};
// a branch with a slash works percent-encoded (ci%2Fx), which url.PathEscape does.
func (g *Gatherer) githubProtected(ctx context.Context, info remote.Info, branch string) (bool, error) {
	owner, name, err := ghOwnerName(info)
	if err != nil {
		return false, err
	}
	out, err := g.R.Output(ctx, "gh", "api", "--hostname", info.Host,
		"repos/"+owner+"/"+name+"/branches/"+url.PathEscape(branch))
	if err != nil {
		return false, err
	}
	var b struct {
		Protected *bool `json:"protected"`
	}
	if err := decodeJSON(out, &b); err != nil {
		return false, fmt.Errorf("parse gh branch: %w", err)
	}
	if b.Protected == nil {
		return false, errors.New("protected missing")
	}
	return *b.Protected, nil
}
