package forge

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

const (
	defaultRepoTTL   = 5 * time.Minute
	defaultViewerTTL = time.Hour
	defaultFailTTL   = time.Minute

	defaultLookupsPerMinute = 60
	defaultLookupBurst      = 20
	gatherTimeout           = 20 * time.Second
	forgeGitHub             = "github"
	forgeGitLab             = "gitlab"
	githubHost              = "github.com"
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
	// FailTTL is how long a failed repository or branch lookup is remembered
	// as failed (zero: 60 seconds).
	FailTTL time.Duration
	// LookupsPerMinute and LookupBurst size the token bucket every uncached
	// lookup draws from (zero: 60 per minute, burst 20): an agent naming ever
	// new remotes must not use up the host's API quota.
	LookupsPerMinute, LookupBurst int
	Now                           func() time.Time // tests

	mu     sync.Mutex
	repos  map[string]cached[RepoFacts]
	prot   map[string]cached[bool]
	forges map[string]cached[string]
	fails  map[string]cached[error] // keys "repo:<key>" and "prot:<key>#<branch>"
	tokens float64
	filled time.Time // last refill; zero: the bucket is full
}

func NewGatherer(r Runner) *Gatherer {
	return &Gatherer{
		R:      r,
		repos:  map[string]cached[RepoFacts]{},
		prot:   map[string]cached[bool]{},
		forges: map[string]cached[string]{},
		fails:  map[string]cached[error]{},
	}
}

func (g *Gatherer) failTTL() time.Duration {
	if g.FailTTL > 0 {
		return g.FailTTL
	}
	return defaultFailTTL
}

var errLookupBudget = errors.New("forge lookup budget exhausted, try again later")

// ErrNoLogin is Forge's answer for a host both gh and glab say they are not logged in to. Any
// other Forge error (probe cut short, over the lookup budget, an API or start failure) says
// nothing reliable about the host.
var ErrNoLogin = errors.New("no authenticated gh or glab login")

// take draws one token from the lookup bucket, refilling it for the time
// passed since the last draw.
func (g *Gatherer) take() error {
	rate := float64(cmp.Or(g.LookupsPerMinute, defaultLookupsPerMinute)) / 60 // per second
	burst := float64(cmp.Or(g.LookupBurst, defaultLookupBurst))
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if g.filled.IsZero() {
		g.tokens = burst
	} else {
		g.tokens = min(burst, g.tokens+now.Sub(g.filled).Seconds()*rate)
	}
	g.filled = now
	if g.tokens < 1 {
		return errLookupBudget
	}
	g.tokens--
	return nil
}

// lookup runs an uncached lookup for key: a failure remembered within FailTTL
// is returned without calling the forge, then a token is drawn, then fetch
// runs. A failure of fetch is remembered, unless the caller's context ended.
func lookup[T any](g *Gatherer, ctx context.Context, key string, fetch func() (T, error)) (T, error) {
	var zero T
	if err, ok := get(g, g.fails, key, g.failTTL()); ok {
		return zero, err
	}
	if err := g.take(); err != nil {
		return zero, err
	}
	v, err := fetch()
	if err != nil {
		if ctx.Err() == nil {
			put(g, g.fails, key, err, g.failTTL())
		}
		return zero, err
	}
	return v, nil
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

var maxCacheEntries = 4096

func put[T any](g *Gatherer, m map[string]cached[T], key string, v T, ttl time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	for k, e := range m {
		if now.Sub(e.at) >= ttl {
			delete(m, k)
		}
	}
	if _, exists := m[key]; !exists {
		for len(m) >= maxCacheEntries {
			oldest, first := "", true
			var oldestAt time.Time
			for k, e := range m {
				if first || e.at.Before(oldestAt) {
					oldest, oldestAt, first = k, e.at, false
				}
			}
			delete(m, oldest)
		}
	}
	m[key] = cached[T]{v: v, at: now}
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
	delete(g.fails, "repo:"+key)
	for k := range g.fails {
		if strings.HasPrefix(k, "prot:"+key+"#") {
			delete(g.fails, k)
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
	clear(g.fails)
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
	if err, ok := get(g, g.fails, "forge:"+host, g.failTTL()); ok {
		return "", err
	}
	if err := g.take(); err != nil {
		return "", fmt.Errorf("forge detection for %s: %w", host, err)
	}
	ctx, cancel := context.WithTimeout(ctx, gatherTimeout)
	defer cancel()
	_, ghErr := g.R.Output(ctx, "gh", "auth", "status", "--hostname", host)
	if ghErr == nil {
		put(g, g.forges, host, forgeGitHub, g.viewerTTL())
		return forgeGitHub, nil
	}
	_, glabErr := g.R.Output(ctx, "glab", "auth", "status", "--hostname", host)
	if glabErr == nil {
		put(g, g.forges, host, forgeGitLab, g.viewerTTL())
		return forgeGitLab, nil
	}
	if cerr := ctx.Err(); cerr != nil {
		return "", fmt.Errorf("forge detection for %s: %w", host, cerr)
	}
	var err error
	if saysNotLoggedIn(ghErr, "You are not logged into any accounts on "+host) &&
		saysNotLoggedIn(glabErr, host+" has not been authenticated with glab") {
		err = fmt.Errorf("%w for %s", ErrNoLogin, host)
	} else {
		err = fmt.Errorf("forge detection for %s failed: %w; %w", host, ghErr, glabErr)
	}
	put(g, g.fails, "forge:"+host, err, g.failTTL())
	return "", err
}

// saysNotLoggedIn reports whether err is a CLI that ran, exited non-zero and said phrase (the
// CLI's own "not logged in" message, compared with all whitespace runs collapsed, because the
// CLIs wrap long lines). Anything else, such as an API error with an expired token, a missing
// binary or an unexpected message, is not a missing login.
func saysNotLoggedIn(err error, phrase string) bool {
	if _, ok := errors.AsType[*exec.ExitError](err); !ok {
		return false
	}
	return strings.Contains(strings.Join(strings.Fields(err.Error()), " "), phrase)
}

func (g *Gatherer) Repo(ctx context.Context, info remote.Info) (RepoFacts, error) {
	if err := checkRepo(info); err != nil {
		return RepoFacts{}, err
	}
	key := repoKey(info)
	if rf, ok := get(g, g.repos, key, g.repoTTL()); ok {
		return rf, nil
	}
	rf, err := lookup(g, ctx, "repo:"+key, func() (RepoFacts, error) {
		fg, err := g.Forge(ctx, info.Host)
		if err != nil {
			return RepoFacts{}, err
		}
		ctx, cancel := context.WithTimeout(ctx, gatherTimeout)
		defer cancel()
		switch fg {
		case forgeGitHub:
			return g.githubRepo(ctx, info)
		case forgeGitLab:
			return g.gitlabRepo(ctx, info)
		}
		return RepoFacts{}, errors.New("unsupported forge " + fg)
	})
	if err != nil {
		return RepoFacts{}, err
	}
	put(g, g.repos, key, rf, g.repoTTL())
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
	p, err := lookup(g, ctx, "prot:"+key, func() (bool, error) {
		fg, err := g.Forge(ctx, info.Host)
		if err != nil {
			return false, err
		}
		ctx, cancel := context.WithTimeout(ctx, gatherTimeout)
		defer cancel()
		switch fg {
		case forgeGitHub:
			return g.githubProtected(ctx, info, branch)
		case forgeGitLab:
			return g.gitlabProtected(ctx, info, branch)
		}
		return false, errors.New("unsupported forge " + fg)
	})
	if err != nil {
		return false, err
	}
	put(g, g.prot, key, p, g.repoTTL())
	return p, nil
}
