package scratch

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

const (
	defaultMaxDiffBytes   = 4 << 20
	defaultMaxUploadBytes = 64 << 20
	defaultImportTimeout  = 120 * time.Second
	defaultImportMemLimit = 2 << 30
	defaultMaxBundleRefs  = 64
	defaultMaxFetchRefs   = 1000
	defaultMaxRepos       = 256

	defaultMaxTreeEntries = 100000
	entryFootprint        = 4096

	defaultMaxScratchBytes = 2 << 30
	evictIdleFor           = 60 * time.Second
	usageCacheTTL          = 5 * time.Second
)

var maxHaveTips = 256

var (
	ErrTooLarge    = errors.New("too large")
	ErrUnknownHost = errors.New("unknown host")
	ErrNotFound    = errors.New("object not found")
	ErrNoMemLimit  = errors.New("prlimit not found, refusing to run git import without a memory limit")

	ErrTooManyRepos = errors.New("too many scratch repositories for this host")

	ErrQuotaExceeded = errors.New("host storage quota exceeded")
	ErrDailyLimit    = errors.New("daily upload limit reached")
	ErrNoIdentity    = errors.New("no identity is configured for this repository")
)

type TooManyRefsError struct{ Count, Limit int }

func (e *TooManyRefsError) Error() string {
	return fmt.Sprintf("bundle has %d refs, limit is %d", e.Count, e.Limit)
}

func (e *TooManyRefsError) Is(target error) bool { return target == ErrTooLarge }

type TooLargeError struct {
	What        string
	Size, Limit int64
}

func (e *TooLargeError) Error() string {
	return fmt.Sprintf("%s is %d bytes, limit is %d", e.What, e.Size, e.Limit)
}

func (e *TooLargeError) Is(target error) bool { return target == ErrTooLarge }

type Rule struct {
	Match *regexp.Regexp
	Dir   string
}

type Config struct {
	Dir            string
	Rules          []Rule
	MaxUploadBytes int64
	MaxDiffBytes   int64
	ImportTimeout  time.Duration

	ImportMemLimitBytes int64
	MaxBundleRefs       int
	MaxFetchRefs        int
	MaxRepos            int
	MaxScratchBytes     int64
	MaxTreeEntries      int
}

func (c Config) maxTreeEntries() int {
	if c.MaxTreeEntries > 0 {
		return c.MaxTreeEntries
	}
	return defaultMaxTreeEntries
}

func (c Config) maxScratch() int64 {
	if c.MaxScratchBytes > 0 {
		return c.MaxScratchBytes
	}
	return defaultMaxScratchBytes
}

func (c Config) maxRepos() int {
	if c.MaxRepos > 0 {
		return c.MaxRepos
	}
	return defaultMaxRepos
}

func (c Config) importMemLimit() int64 {
	if c.ImportMemLimitBytes > 0 {
		return c.ImportMemLimitBytes
	}
	return defaultImportMemLimit
}

func (c Config) maxBundleRefs() int {
	if c.MaxBundleRefs > 0 {
		return c.MaxBundleRefs
	}
	return defaultMaxBundleRefs
}

func (c Config) maxFetchRefs() int {
	if c.MaxFetchRefs > 0 {
		return c.MaxFetchRefs
	}
	return defaultMaxFetchRefs
}

func (c Config) maxDiff() int64 {
	if c.MaxDiffBytes > 0 {
		return c.MaxDiffBytes
	}
	return defaultMaxDiffBytes
}

func (c Config) maxUpload() int64 {
	if c.MaxUploadBytes > 0 {
		return c.MaxUploadBytes
	}
	return defaultMaxUploadBytes
}

func (c Config) importTimeout() time.Duration {
	if c.ImportTimeout > 0 {
		return c.ImportTimeout
	}
	return defaultImportTimeout
}

type Manager struct {
	db      *sql.DB
	resolve func(host string) (Config, bool)
	mu      sync.Mutex
	locks   map[string]*sync.Mutex
	createM sync.Mutex

	now        func() time.Time
	lastUsed   map[string]time.Time
	pins       map[string]int
	usage      map[string]usageEntry
	reserved   map[string]int64
	roomMu     sync.Mutex
	signMu     sync.Mutex
	signing    map[string]int
	rejections map[string][]time.Time

	lookPath        func(string) (string, error)
	requireMemLimit bool
}

func (m *Manager) SetRequireMemLimit(v bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requireMemLimit = v
}

func (m *Manager) memLimiter() (string, error) {
	m.mu.Lock()
	require := m.requireMemLimit
	m.mu.Unlock()
	path, err := m.lookPath("prlimit")
	if err != nil {
		if require {
			return "", ErrNoMemLimit
		}
		return "", nil
	}
	return path, nil
}

const schema = `
CREATE TABLE IF NOT EXISTS signed_commits_v2 (
	sha     TEXT NOT NULL,
	host    TEXT NOT NULL,
	repo_id TEXT NOT NULL,
	session TEXT NOT NULL,
	at      INTEGER NOT NULL,
	PRIMARY KEY (sha, host, repo_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS signed_commits_v2_host_at ON signed_commits_v2 (host, at);
CREATE TABLE IF NOT EXISTS host_daily (
	host TEXT NOT NULL,
	day  TEXT NOT NULL,
	kind TEXT NOT NULL,
	n    INTEGER NOT NULL,
	PRIMARY KEY (host, day, kind)
) WITHOUT ROWID;
`

const migrateSigned = `
INSERT OR IGNORE INTO signed_commits_v2 (sha, host, repo_id, session, at)
	SELECT sha, host, repo_id, session, at FROM signed_commits;
DROP TABLE signed_commits;
`

func NewManager(stateDir string, resolve func(host string) (Config, bool)) (*Manager, error) {
	if resolve == nil {
		return nil, errors.New("scratch: resolver is required")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(stateDir, "scratch.db")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	dsn := (&url.URL{
		Scheme:   "file",
		Path:     path,
		RawQuery: "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)",
	}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init %s: %w", path, err)
	}
	var legacy int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'signed_commits'`).Scan(&legacy); err != nil {
		_ = db.Close()
		return nil, err
	}
	if legacy > 0 {
		if _, err := db.Exec(migrateSigned); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("migrate %s: %w", path, err)
		}
	}
	return &Manager{
		db: db, resolve: resolve, locks: map[string]*sync.Mutex{}, lookPath: exec.LookPath, requireMemLimit: true,
		now: time.Now, lastUsed: map[string]time.Time{}, pins: map[string]int{}, usage: map[string]usageEntry{}, reserved: map[string]int64{}, signing: map[string]int{},
	}, nil
}

func (m *Manager) Close() error { return m.db.Close() }

func (m *Manager) lockFor(dir string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.locks[dir]
	if !ok {
		l = &sync.Mutex{}
		m.locks[dir] = l
	}
	return l
}

var (
	hostRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	idRegex   = regexp.MustCompile(`^[a-f0-9]{32}$`)
)

type Repo struct {
	Dir    string
	host   string
	repoID string
	cfg    Config
	m      *Manager
	mu     *sync.Mutex
}

func (cfg Config) parentFor(repoURL string) (string, error) {
	if repoURL == "" {
		return cfg.defaultDir()
	}
	info, err := remote.Parse(repoURL)
	if err != nil {
		return "", fmt.Errorf("repo url: %w", err)
	}
	key := info.Host + "/" + info.Path
	for _, rule := range cfg.Rules {
		if rule.Match == nil {
			continue
		}
		if fullMatch(rule.Match, key) {
			return rule.Dir, nil
		}
	}
	return cfg.defaultDir()
}

func (cfg Config) defaultDir() (string, error) {
	if cfg.Dir == "" {
		return "", ErrNoIdentity
	}
	return cfg.Dir, nil
}

func fullMatch(re *regexp.Regexp, key string) bool {
	return re.MatchString(key)
}

func (cfg Config) parents() []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range append([]string{cfg.Dir}, ruleDirs(cfg.Rules)...) {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func ruleDirs(rules []Rule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.Dir)
	}
	return out
}

func (cfg Config) repoDirs(host string) []string {
	var out []string
	for _, p := range cfg.parents() {
		entries, err := os.ReadDir(filepath.Join(p, host))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || !idRegex.MatchString(e.Name()) {
				continue
			}
			dir := filepath.Join(p, host, e.Name())
			if _, err := os.Lstat(filepath.Join(dir, ".git", "HEAD")); err == nil {
				out = append(out, dir)
			}
		}
	}
	return out
}

func (cfg Config) countRepos(host string) int { return len(cfg.repoDirs(host)) }

func checkParent(p string) error {
	if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return fmt.Errorf("scratch parent %q must be an absolute, clean path", p)
	}
	return nil
}

func notSymlink(p string) error {
	fi, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink", p)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", p)
	}
	return nil
}

func (m *Manager) Repo(host, repoID, repoURL string) (*Repo, error) {
	if !hostRegex.MatchString(host) {
		return nil, fmt.Errorf("invalid host name %q", host)
	}
	if !idRegex.MatchString(repoID) {
		return nil, fmt.Errorf("invalid repo id %q", repoID)
	}
	cfg, ok := m.resolve(host)
	if !ok {
		return nil, fmt.Errorf("%w %q", ErrUnknownHost, host)
	}
	parent, err := cfg.parentFor(repoURL)
	if err != nil {
		return nil, err
	}
	if err := checkParent(parent); err != nil {
		return nil, err
	}
	hostDir := filepath.Join(parent, host)
	dir := filepath.Join(hostDir, repoID)
	if err := notSymlink(hostDir); err != nil {
		return nil, err
	}
	if err := notSymlink(dir); err != nil {
		return nil, err
	}
	r := &Repo{Dir: dir, host: host, repoID: repoID, cfg: cfg, m: m, mu: m.lockFor(dir)}
	r.mu.Lock()
	defer r.mu.Unlock()
	m.touch(dir)
	if _, err := os.Lstat(filepath.Join(dir, ".git", "HEAD")); err == nil {
		return r, nil
	}
	m.createM.Lock()
	defer m.createM.Unlock()
	if cfg.countRepos(host) >= cfg.maxRepos() {
		return nil, fmt.Errorf("%w (limit %d)", ErrTooManyRepos, cfg.maxRepos())
	}
	if err := m.ensureRoom(cfg, host, 0, dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(hostDir, 0o700); err != nil {
		return nil, err
	}
	if err := notSymlink(hostDir); err != nil {
		return nil, err
	}
	if err := r.initRepo(context.Background()); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	return r, nil
}

const repoConfig = `[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = false
	symlinks = false
	protectNTFS = true
	protectHFS = true
[gc]
	auto = 0
[transfer]
	fsckObjects = true
`

func (r *Repo) initRepo(ctx context.Context) error {
	if err := os.RemoveAll(r.Dir); err != nil {
		return err
	}
	if err := os.Mkdir(r.Dir, 0o700); err != nil {
		return err
	}
	if _, err := runGit(ctx, r.Dir, runOpts{}, "init", "-q", "--template=", "--initial-branch=work", r.Dir); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(r.gitDir(), "config"), []byte(repoConfig), 0o600)
}

func (r *Repo) Have(ctx context.Context) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	tips, _, err := r.knownTips(ctx)
	return tips, err
}

func (r *Repo) knownTips(ctx context.Context) (tips, all []string, err error) {
	out, err := r.git(ctx, runOpts{}, "for-each-ref", "--sort=-refname", "--sort=-committerdate", "--format=%(refname)", "refs/known/")
	if err != nil {
		return nil, nil, err
	}
	var ordered []string
	for ref := range strings.FieldsSeq(string(out)) {
		sha := strings.TrimPrefix(ref, "refs/known/")
		if checkSHA("known ref", sha) == nil {
			ordered = append(ordered, sha)
		}
	}
	if len(ordered) == 0 {
		return nil, nil, nil
	}
	ind, err := r.git(ctx, runOpts{}, append([]string{"merge-base", "--independent"}, ordered...)...)
	if err != nil {
		return nil, nil, err
	}
	keep := map[string]bool{}
	for sha := range strings.FieldsSeq(string(ind)) {
		keep[sha] = true
	}
	for _, sha := range ordered {
		if keep[sha] && len(tips) < maxHaveTips {
			tips = append(tips, sha)
		}
	}
	return tips, ordered, nil
}

func (r *Repo) pruneKnown(ctx context.Context) error {
	tips, all, err := r.knownTips(ctx)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, sha := range tips {
		keep[sha] = true
	}
	var tx strings.Builder
	for _, sha := range all {
		if !keep[sha] {
			fmt.Fprintf(&tx, "delete refs/known/%s\n", sha)
		}
	}
	if tx.Len() == 0 {
		return nil
	}
	_, err = r.git(ctx, runOpts{stdin: []byte(tx.String())}, "update-ref", "--stdin")
	return err
}

func (r *Repo) ObjectKind(ctx context.Context, sha string) (string, error) {
	if err := checkSHA("object", sha); err != nil {
		return "", err
	}
	out, err := r.git(ctx, runOpts{}, "cat-file", "-t", sha)
	if err != nil {
		if _, ok := errors.AsType[*gitError](err); ok {
			return "", fmt.Errorf("%w: %s", ErrNotFound, sha)
		}
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func (r *Repo) CommitObject(ctx context.Context, sha string) ([]byte, error) {
	kind, err := r.ObjectKind(ctx, sha)
	if err != nil {
		return nil, err
	}
	if kind != "commit" {
		return nil, fmt.Errorf("object %s is a %s, not a commit", sha, kind)
	}
	return r.git(ctx, runOpts{}, "cat-file", "commit", sha)
}

func (r *Repo) RecordSigned(sha, host, session string, at time.Time) error {
	if err := checkSHA("signed commit", sha); err != nil {
		return err
	}
	_, err := r.m.db.Exec(`INSERT OR IGNORE INTO signed_commits_v2 (sha, host, repo_id, session, at) VALUES (?, ?, ?, ?, ?)`,
		sha, host, r.repoID, session, at.Unix())
	return err
}

func (r *Repo) MarkKnown(ctx context.Context, sha string) error {
	if err := checkSHA("known commit", sha); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	kind, err := r.git(ctx, runOpts{}, "cat-file", "-t", sha)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(kind)) != "commit" {
		return fmt.Errorf("object %s is not a commit", sha)
	}
	if _, err := r.git(ctx, runOpts{stdin: []byte("start\nupdate refs/known/" + sha + " " + sha + "\nprepare\ncommit\n")}, "update-ref", "--stdin"); err != nil {
		return err
	}
	return r.pruneKnown(ctx)
}

func (m *Manager) SignedSince(host string, since time.Time) (int, error) {
	var n int
	err := m.db.QueryRow(`SELECT COUNT(*) FROM signed_commits_v2 WHERE host = ? AND at >= ?`, host, since.Unix()).Scan(&n)
	return n, err
}

func (r *Repo) IsSigned(sha, host, repoID string) bool {
	var one int
	err := r.m.db.QueryRow(`SELECT 1 FROM signed_commits_v2 WHERE sha = ? AND host = ? AND repo_id = ?`, sha, host, repoID).Scan(&one)
	return err == nil
}

// ErrSignBudget means a host has no signature left in its window.
var ErrSignBudget = errors.New("signature budget used up")

// ReserveSignature takes one signature of host's budget before it is made: it fails with
// ErrSignBudget when the signatures recorded since `since` plus the reservations of signatures
// still being made reach limit. The check and the reservation are one step, so concurrent pushes
// of one host cannot overshoot. The caller records the signature, then calls release.
func (m *Manager) ReserveSignature(host string, since time.Time, limit int) (release func(), err error) {
	m.signMu.Lock()
	defer m.signMu.Unlock()
	used, err := m.SignedSince(host, since)
	if err != nil {
		return nil, err
	}
	if used+m.signing[host] >= limit {
		return nil, fmt.Errorf("%w: %d signatures in the window, limit %d", ErrSignBudget, used+m.signing[host], limit)
	}
	m.signing[host]++
	var once sync.Once
	return func() {
		once.Do(func() {
			m.signMu.Lock()
			defer m.signMu.Unlock()
			if m.signing[host]--; m.signing[host] <= 0 {
				delete(m.signing, host)
			}
		})
	}, nil
}

// AddRejection records that a push of host was rejected by the push rules.
func (m *Manager) AddRejection(host string) {
	m.signMu.Lock()
	defer m.signMu.Unlock()
	if m.rejections == nil {
		m.rejections = map[string][]time.Time{}
	}
	m.rejections[host] = append(m.rejections[host], m.now())
}

// Rejections counts the rejections of host inside the window and forgets older ones.
func (m *Manager) Rejections(host string, window time.Duration) int {
	m.signMu.Lock()
	defer m.signMu.Unlock()
	now := m.now()
	kept := m.rejections[host][:0]
	for _, t := range m.rejections[host] {
		if now.Sub(t) < window {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(m.rejections, host)
	} else {
		m.rejections[host] = kept
	}
	return len(kept)
}
