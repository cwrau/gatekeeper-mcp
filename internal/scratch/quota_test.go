package scratch

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func quotaMgr(t *testing.T, cfg Config, state string) (*Manager, *clock) {
	t.Helper()
	if state == "" {
		state = filepath.Join(t.TempDir(), "state")
	}
	m, err := NewManager(state, func(string) (Config, bool) { return cfg, true })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	c := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	m.SetClock(c.now)
	return m, c
}

func randomBundle(t *testing.T, size int) string {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	s := newSrc(t)
	s.commit(s.tree(entry{"100644", "f", s.blob(string(data))}))
	return s.bundle("rnd")
}

func repoID(c string) string { return strings.Repeat(c, 32) }

const quotaURL = "https://example.invalid/o/r.git"

func TestRepoWithoutIdentityBindingIsRefused(t *testing.T) {
	special := t.TempDir()
	rules := []Rule{{Match: regexp.MustCompile(`example\.invalid/special/.*`), Dir: special}}
	cases := []struct {
		name string
		cfg  Config
		url  string
		err  bool
	}{
		{"no dir no rule match", Config{Rules: rules}, "https://example.invalid/o/r.git", true},
		{"no dir no rules", Config{}, "https://example.invalid/o/r.git", true},
		{"no dir empty url", Config{Rules: rules}, "", true},
		{"no dir rule match", Config{Rules: rules}, "https://example.invalid/special/r.git", false},
		{"explicit dir unmatched", Config{Dir: t.TempDir(), Rules: rules}, "https://example.invalid/o/r.git", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, _ := quotaMgr(t, c.cfg, "")
			_, err := m.Repo("example-host", testRepoID, c.url)
			if c.err != errors.Is(err, ErrNoIdentity) || (!c.err && err != nil) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestRuleAlternationMatchesTheWholeKey(t *testing.T) {
	special := t.TempDir()
	cfg := Config{Rules: []Rule{{Match: regexp.MustCompile(`^(?:example\.invalid/o|example\.invalid/o/r)$`), Dir: special}}}
	m, _ := quotaMgr(t, cfg, "")
	r, err := m.Repo("example-host", testRepoID, "https://example.invalid/o/r")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(r.Dir, special) {
		t.Fatalf("rule did not apply: %s", r.Dir)
	}
}

func TestImportIsRefusedOverTheHostQuota(t *testing.T) {
	cfg := Config{Dir: t.TempDir(), MaxScratchBytes: 200 << 10}
	m, _ := quotaMgr(t, cfg, "")
	r, err := m.Repo("example-host", testRepoID, quotaURL)
	if err != nil {
		t.Fatal(err)
	}
	err = r.Import(ctx(), randomBundle(t, 300<<10))
	if !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("err = %v", err)
	}
	if err.Error() != "host storage quota exceeded" {
		t.Fatalf("text = %q", err)
	}
}

func TestQuotaEvictsIdleReposLeastRecentlyUsedFirst(t *testing.T) {
	cfg := Config{Dir: t.TempDir(), MaxScratchBytes: 650 << 10}
	m, clk := quotaMgr(t, cfg, "")
	var repos []*Repo
	for _, id := range []string{"a", "b", "c"} {
		r, err := m.Repo("example-host", repoID(id), quotaURL)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Import(ctx(), randomBundle(t, 100<<10)); err != nil {
			t.Fatal(err)
		}
		clk.advance(10 * time.Second)
		repos = append(repos, r)
	}
	if err := repos[0].RecordSigned(strings.Repeat("1", 40), "example-host", "sess", clk.now()); err != nil {
		t.Fatal(err)
	}
	clk.advance(2 * time.Minute)
	if _, err := m.Repo("example-host", repoID("b"), quotaURL); err != nil {
		t.Fatal(err)
	}
	clk.advance(10 * time.Second)
	d, err := m.Repo("example-host", repoID("d"), quotaURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Import(ctx(), randomBundle(t, 200<<10)); err != nil {
		t.Fatalf("import with eviction: %v", err)
	}
	if _, err := os.Stat(repos[0].Dir); !os.IsNotExist(err) {
		t.Fatalf("the least recently used repo was not evicted: %v", err)
	}
	if _, err := os.Stat(repos[1].Dir); err != nil {
		t.Fatalf("a more recently used repo was evicted: %v", err)
	}
	if !repos[1].IsSigned(strings.Repeat("1", 40), "example-host", repoID("a")) {
		t.Fatal("the signed_commits row of the evicted repo was lost")
	}
}

func TestQuotaNeverEvictsBusyRecentOrHeldRepos(t *testing.T) {
	cfg := Config{Dir: t.TempDir(), MaxScratchBytes: 300 << 10}
	m, clk := quotaMgr(t, cfg, "")
	a, err := m.Repo("example-host", repoID("a"), quotaURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Import(ctx(), randomBundle(t, 100<<10)); err != nil {
		t.Fatal(err)
	}
	b, err := m.Repo("example-host", repoID("b"), quotaURL)
	if err != nil {
		t.Fatal(err)
	}
	bundle := randomBundle(t, 200<<10)

	if err := b.Import(ctx(), bundle); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("a repo used a moment ago was evicted or the quota ignored: %v", err)
	}
	clk.advance(2 * time.Minute)
	release := a.Hold()
	if err := b.Import(ctx(), bundle); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("a held repo was evicted: %v", err)
	}
	release()
	clk.advance(2 * time.Minute)
	a.mu.Lock()
	err = b.Import(ctx(), bundle)
	a.mu.Unlock()
	if !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("a locked repo was evicted: %v", err)
	}
	if err := b.Import(ctx(), bundle); err != nil {
		t.Fatalf("idle repo not evicted: %v", err)
	}
}

func TestRepoCreationIsRefusedAtTheQuota(t *testing.T) {
	cfg := Config{Dir: t.TempDir(), MaxScratchBytes: 50 << 10}
	m, _ := quotaMgr(t, cfg, "")
	a, err := m.Repo("example-host", repoID("a"), quotaURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.Dir, "filler"), make([]byte, 60<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	m.Invalidate("example-host")
	if _, err := m.Repo("example-host", repoID("b"), quotaURL); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("err = %v", err)
	}
}

func TestDailyUploadCounterIsPersistedAndResetsPerUTCDay(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	m, clk := quotaMgr(t, Config{Dir: t.TempDir()}, state)
	if err := m.ChargeUpload("example-host", 60, 100); err != nil {
		t.Fatal(err)
	}
	if err := m.ChargeUpload("example-host", 50, 100); !errors.Is(err, ErrDailyLimit) || err.Error() != "daily upload limit reached" {
		t.Fatalf("err = %v", err)
	}
	if err := m.ChargeUpload("other-host", 90, 100); err != nil {
		t.Fatalf("another host shares the counter: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m2, err := NewManager(state, func(string) (Config, bool) { return Config{}, true })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m2.Close() })
	m2.SetClock(clk.now)
	if err := m2.ChargeUpload("example-host", 50, 100); !errors.Is(err, ErrDailyLimit) {
		t.Fatalf("the counter did not survive a restart: %v", err)
	}
	if err := m2.ChargeUpload("example-host", 40, 100); err != nil {
		t.Fatal(err)
	}
	clk.advance(12 * time.Hour)
	if err := m2.ChargeUpload("example-host", 100, 100); err != nil {
		t.Fatalf("a new UTC day must reset the counter: %v", err)
	}
}

func TestDailySessionCounter(t *testing.T) {
	m, _ := quotaMgr(t, Config{Dir: t.TempDir()}, "")
	for range 3 {
		if err := m.ChargeSession("example-host", 3); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.ChargeSession("example-host", 3); !errors.Is(err, ErrDailyLimit) {
		t.Fatalf("err = %v", err)
	}
}

func TestPruneHostDeletesScratchReposButKeepsTheSignedTable(t *testing.T) {
	special := t.TempDir()
	cfg := Config{Dir: t.TempDir(), Rules: []Rule{{Match: regexp.MustCompile(`example\.invalid/s/.*`), Dir: special}}}
	m, clk := quotaMgr(t, cfg, "")
	a, err := m.Repo("example-host", repoID("a"), quotaURL)
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.Repo("example-host", repoID("b"), "https://example.invalid/s/r.git")
	if err != nil {
		t.Fatal(err)
	}
	other, err := m.Repo("other-host", repoID("a"), quotaURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.RecordSigned(strings.Repeat("2", 40), "example-host", "sess", clk.now()); err != nil {
		t.Fatal(err)
	}
	res, err := m.PruneHost("example-host")
	if err != nil {
		t.Fatal(err)
	}
	if res.Removed != 2 || res.Busy != 0 {
		t.Fatalf("result = %+v", res)
	}
	for _, d := range []string{a.Dir, b.Dir} {
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			t.Fatalf("%s not removed: %v", d, err)
		}
	}
	if _, err := os.Stat(other.Dir); err != nil {
		t.Fatalf("another host's repo was removed: %v", err)
	}
	if !a.IsSigned(strings.Repeat("2", 40), "example-host", repoID("a")) {
		t.Fatal("the signed_commits row was deleted")
	}
	if _, err := m.Repo("example-host", repoID("a"), quotaURL); err != nil {
		t.Fatalf("a pruned repo cannot be recreated: %v", err)
	}
}

func TestPruneHostSkipsBusyRepos(t *testing.T) {
	m, _ := quotaMgr(t, Config{Dir: t.TempDir()}, "")
	a, err := m.Repo("example-host", repoID("a"), quotaURL)
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	res, err := m.PruneHost("example-host")
	a.mu.Unlock()
	if err != nil || res.Removed != 0 || res.Busy != 1 {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

func TestStageRefusesATreeThatWouldOverrunTheHostQuota(t *testing.T) {
	cfg := Config{Dir: t.TempDir(), MaxScratchBytes: 300 << 10}
	m, _ := quotaMgr(t, cfg, "")
	r, err := m.Repo("example-host", testRepoID, quotaURL)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 200<<10)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	s := newSrc(t)
	tree := s.tree(entry{"100644", "f", s.blob(string(data))})
	s.commit(tree)
	if err := r.Import(ctx(), s.bundle("big")); err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(ctx(), "", tree); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if files := worktreeFiles(t, r.Dir); len(files) != 0 {
		t.Fatalf("files were checked out: %v", files)
	}
}
