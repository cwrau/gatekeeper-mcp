package scratch

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"
)

type usageEntry struct {
	at    time.Time
	bytes int64
}

type PruneResult struct {
	Removed, Busy int
}

const (
	kindUploadBytes = "upload_bytes"
	kindSessions    = "sessions"
	dailyKeepDays   = 3
)

func (m *Manager) SetClock(now func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = now
}

func (m *Manager) clock() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.now()
}

func (m *Manager) touch(dir string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastUsed[dir] = m.now()
}

func (m *Manager) Invalidate(host string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.usage, host)
}

func (r *Repo) Hold() func() {
	m := r.m
	m.mu.Lock()
	m.pins[r.Dir]++
	m.lastUsed[r.Dir] = m.now()
	m.mu.Unlock()
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.pins[r.Dir]--; m.pins[r.Dir] <= 0 {
			delete(m.pins, r.Dir)
		}
		m.lastUsed[r.Dir] = m.now()
	}
}

func dirSize(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		total += entryFootprint
		if info, err := d.Info(); err == nil {
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				if used := st.Blocks * 512; used > entryFootprint {
					total += used - entryFootprint
				}
			} else if d.Type().IsRegular() && info.Size() > entryFootprint {
				total += info.Size() - entryFootprint
			}
		}
		return nil
	})
	return total
}

func (m *Manager) hostUsage(cfg Config, host string, fresh bool) int64 {
	m.mu.Lock()
	e, ok := m.usage[host]
	now := m.now()
	m.mu.Unlock()
	if ok && !fresh && now.Sub(e.at) < usageCacheTTL && !now.Before(e.at) {
		return e.bytes
	}
	var total int64
	for _, p := range cfg.parents() {
		total += dirSize(filepath.Join(p, host))
	}
	m.mu.Lock()
	m.usage[host] = usageEntry{at: now, bytes: total}
	m.mu.Unlock()
	return total
}

type candidate struct {
	dir  string
	used time.Time
	size int64
}

func (m *Manager) evictionCandidates(cfg Config, host, keep string) []candidate {
	m.mu.Lock()
	now := m.now()
	m.mu.Unlock()
	var out []candidate
	for _, dir := range cfg.repoDirs(host) {
		if dir == keep {
			continue
		}
		m.mu.Lock()
		used, seen := m.lastUsed[dir]
		pinned := m.pins[dir] > 0
		m.mu.Unlock()
		if pinned {
			continue
		}
		if !seen {
			if fi, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
				used = fi.ModTime()
			}
		}
		if now.Sub(used) < evictIdleFor {
			continue
		}
		out = append(out, candidate{dir: dir, used: used})
	}
	slices.SortFunc(out, func(a, b candidate) int { return a.used.Compare(b.used) })
	return out
}

func (m *Manager) removeRepoDir(dir string) bool {
	l := m.lockFor(dir)
	if !l.TryLock() {
		return false
	}
	defer l.Unlock()
	m.mu.Lock()
	pinned := m.pins[dir] > 0
	m.mu.Unlock()
	if pinned {
		return false
	}
	if err := os.RemoveAll(dir); err != nil {
		slog.Warn("scratch repository could not be removed", "dir", dir, "error", err)
		return false
	}
	m.mu.Lock()
	delete(m.lastUsed, dir)
	m.mu.Unlock()
	return true
}

func (m *Manager) reserveRoom(cfg Config, host string, need int64, keep string) (func(), error) {
	m.roomMu.Lock()
	defer m.roomMu.Unlock()
	if err := m.ensureRoom(cfg, host, need, keep); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.reserved[host] += need
	m.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.reserved[host] -= need; m.reserved[host] <= 0 {
				delete(m.reserved, host)
			}
		})
	}, nil
}

func (m *Manager) ensureRoom(cfg Config, host string, need int64, keep string) error {
	if need > 0 {
		m.mu.Lock()
		need += m.reserved[host]
		m.mu.Unlock()
	}
	limit := cfg.maxScratch()
	usage := m.hostUsage(cfg, host, false)
	if usage+need <= limit {
		return nil
	}
	usage = m.hostUsage(cfg, host, true)
	if usage+need <= limit {
		return nil
	}
	for _, c := range m.evictionCandidates(cfg, host, keep) {
		size := dirSize(c.dir)
		if !m.removeRepoDir(c.dir) {
			continue
		}
		slog.Info("evicted an idle scratch repository over the host quota", "host", host, "freed_bytes", size)
		usage -= size
		if usage+need <= limit {
			m.Invalidate(host)
			return nil
		}
	}
	m.Invalidate(host)
	return ErrQuotaExceeded
}

func (m *Manager) PruneHost(host string) (PruneResult, error) {
	var res PruneResult
	if !hostRegex.MatchString(host) {
		return res, fmt.Errorf("invalid host name %q", host)
	}
	cfg, ok := m.resolve(host)
	if !ok {
		return res, ErrUnknownHost
	}
	for _, dir := range cfg.repoDirs(host) {
		if m.removeRepoDir(dir) {
			res.Removed++
		} else {
			res.Busy++
		}
	}
	m.Invalidate(host)
	return res, nil
}

func (m *Manager) ChargeUpload(host string, n, limit int64) error {
	return m.charge(host, kindUploadBytes, n, limit)
}

func (m *Manager) ChargeSession(host string, limit int64) error {
	return m.charge(host, kindSessions, 1, limit)
}

func (m *Manager) charge(host, kind string, n, limit int64) error {
	now := m.clock().UTC()
	day := now.Format("2006-01-02")
	oldest := now.AddDate(0, 0, -dailyKeepDays).Format("2006-01-02")
	tx, err := m.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM host_daily WHERE day < ?`, oldest); err != nil {
		return err
	}
	var cur int64
	err = tx.QueryRow(`SELECT n FROM host_daily WHERE host = ? AND day = ? AND kind = ?`, host, day, kind).Scan(&cur)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if cur+n > limit {
		return ErrDailyLimit
	}
	if _, err := tx.Exec(`INSERT INTO host_daily (host, day, kind, n) VALUES (?, ?, ?, ?)
		ON CONFLICT (host, day, kind) DO UPDATE SET n = n + excluded.n`, host, day, kind, n); err != nil {
		return err
	}
	return tx.Commit()
}
