package forge

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

const (
	defaultRepoTTL   = 5 * time.Minute
	defaultViewerTTL = time.Hour
	gatherTimeout    = 20 * time.Second
	forgeGitHub      = "github"
	forgeGitLab      = "gitlab"
	githubHost       = "github.com"
)

// RepoFacts are the facts of one repository, as the forge reports them
// (canonical names, so a renamed or redirected repository shows its real name).
type RepoFacts struct {
	Host, Repo, Owner, Forge string
	IsFork                   bool
	Parent                   string // host/owner/name of the parent, "" when not a fork
	OwnFork                  bool   // a fork whose owner is the authenticated login
	HasOwnFork               bool   // the authenticated login owns a fork of this repository
	DefaultBranch            string
	Archived                 bool
}

// FactSource gathers policy facts. An error means "unknown": the policy never
// matches an unknown fact.
type FactSource interface {
	Forge(ctx context.Context, host string) (string, error)
	Repo(ctx context.Context, info remote.Info) (RepoFacts, error)
	Protected(ctx context.Context, info remote.Info, branch string) (bool, error)
	Forget(info remote.Info)
}

type cached[T any] struct {
	v  T
	at time.Time
}

// Gatherer implements FactSource with gh and glab and an in-memory cache.
type Gatherer struct {
	R Runner
	// RepoTTL bounds repository and branch facts (zero: 5 minutes), ViewerTTL
	// the host detection (zero: 1 hour).
	RepoTTL, ViewerTTL time.Duration
	Now                func() time.Time // tests

	mu     sync.Mutex
	repos  map[string]cached[RepoFacts]
	prot   map[string]cached[bool]
	forges map[string]cached[string]
}

func NewGatherer(r Runner) *Gatherer {
	return &Gatherer{
		R:      r,
		repos:  map[string]cached[RepoFacts]{},
		prot:   map[string]cached[bool]{},
		forges: map[string]cached[string]{},
	}
}

func (g *Gatherer) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func (g *Gatherer) repoTTL() time.Duration {
	if g.RepoTTL > 0 {
		return g.RepoTTL
	}
	return defaultRepoTTL
}

func (g *Gatherer) viewerTTL() time.Duration {
	if g.ViewerTTL > 0 {
		return g.ViewerTTL
	}
	return defaultViewerTTL
}

func repoKey(info remote.Info) string { return info.Host + "/" + asciiLower(info.Path) }

func get[T any](g *Gatherer, m map[string]cached[T], key string, ttl time.Duration) (T, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e, ok := m[key]
	if !ok || g.now().Sub(e.at) >= ttl {
		var zero T
		return zero, false
	}
	return e.v, true
}

func put[T any](g *Gatherer, m map[string]cached[T], key string, v T) {
	g.mu.Lock()
	defer g.mu.Unlock()
	m[key] = cached[T]{v: v, at: g.now()}
}

// Forget drops everything cached about info's repository (repository and branch
// facts), so the next lookup asks the forge again. It is used for the re-check
// after an approval.
func (g *Gatherer) Forget(info remote.Info) {
	key := repoKey(info)
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.repos, key)
	for k := range g.prot {
		if strings.HasPrefix(k, key+"#") {
			delete(g.prot, k)
		}
	}
}

// Reset drops every cached fact, including the forge detection. The app calls
// it on a config reload (SIGHUP).
func (g *Gatherer) Reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	clear(g.repos)
	clear(g.prot)
	clear(g.forges)
}

// Forge reports which CLI serves host: github.com is GitHub, any other host is
// the one of gh and glab that is logged in to it.
//
// Spike (2026-10-14): `gh auth status --hostname <gitlab host>` exits 1 and
// `glab auth status --hostname <gitlab host>` exits 0, so gh-first is correct
// for non-github.com hosts and no reversal is needed.
func (g *Gatherer) Forge(ctx context.Context, host string) (string, error) {
	if host == githubHost {
		return forgeGitHub, nil
	}
	if f, ok := get(g, g.forges, host, g.viewerTTL()); ok {
		return f, nil
	}
	ctx, cancel := context.WithTimeout(ctx, gatherTimeout)
	defer cancel()
	name := ""
	if _, err := g.R.Output(ctx, "gh", "auth", "status", "--hostname", host); err == nil {
		name = forgeGitHub
	} else if _, err := g.R.Output(ctx, "glab", "auth", "status", "--hostname", host); err == nil {
		name = forgeGitLab
	}
	if name == "" {
		return "", fmt.Errorf("no authenticated gh or glab login for %s", host)
	}
	put(g, g.forges, host, name)
	return name, nil
}

func (g *Gatherer) Repo(ctx context.Context, info remote.Info) (RepoFacts, error) {
	if err := checkRepo(info); err != nil {
		return RepoFacts{}, err
	}
	key := repoKey(info)
	if rf, ok := get(g, g.repos, key, g.repoTTL()); ok {
		return rf, nil
	}
	fg, err := g.Forge(ctx, info.Host)
	if err != nil {
		return RepoFacts{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, gatherTimeout)
	defer cancel()
	var rf RepoFacts
	switch fg {
	case forgeGitHub:
		rf, err = g.githubRepo(ctx, info)
	case forgeGitLab:
		rf, err = g.gitlabRepo(ctx, info)
	default:
		err = errors.New("unsupported forge " + fg)
	}
	if err != nil {
		return RepoFacts{}, err
	}
	put(g, g.repos, key, rf)
	return rf, nil
}

func (g *Gatherer) Protected(ctx context.Context, info remote.Info, branch string) (bool, error) {
	if branch == "" {
		return false, errors.New("no branch to look up")
	}
	if err := checkRepo(info); err != nil {
		return false, err
	}
	key := repoKey(info) + "#" + branch
	if p, ok := get(g, g.prot, key, g.repoTTL()); ok {
		return p, nil
	}
	fg, err := g.Forge(ctx, info.Host)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, gatherTimeout)
	defer cancel()
	var p bool
	switch fg {
	case forgeGitHub:
		p, err = g.githubProtected(ctx, info, branch)
	case forgeGitLab:
		p, err = g.gitlabProtected(ctx, info, branch)
	default:
		err = errors.New("unsupported forge " + fg)
	}
	if err != nil {
		return false, err
	}
	put(g, g.prot, key, p)
	return p, nil
}
