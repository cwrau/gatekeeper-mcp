// Package session stores registered sandbox sessions and their upstream MCP
// definitions in one SQLite db. Tokens are stored only as SHA-256 hashes.
package session

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

type PathPair struct {
	Container string `json:"container"`
	Host      string `json:"host"`
}

type Session struct {
	ID        string     `json:"id"`
	Label     string     `json:"label"`
	TokenHash string     `json:"token_hash"`
	PathMap   []PathPair `json:"path_map"`
	Profile   string     `json:"profile,omitempty"`
	Host      string     `json:"host,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`

	Unsandboxed bool `json:"-"`

	UpstreamNames []string `json:"upstream_names,omitempty"`
}

// ErrNoSession is returned for an operation on a session id that is not stored.
var ErrNoSession = errors.New("no such session")

// StoredUpstream is one upstream definition as stored. Definition holds the
// canonical JSON of the definition, secrets included; Hash identifies it.
type StoredUpstream struct {
	Name       string
	Definition json.RawMessage
	Hash       string
}

type Store struct {
	db  *sql.DB
	now func() time.Time

	AddHostTTL time.Duration
	// rename moves the imported legacy file aside; tests replace it.
	rename func(oldpath, newpath string) error
	// lastLoadWarn is the unix nano time of the last "session lookup failed"
	// warning, so a broken db logs at most once per loadWarnEvery.
	lastLoadWarn atomic.Int64

	serverKey atomic.Pointer[ed25519.PrivateKey]

	pinKeyMu sync.Mutex
	pinKey   *ecdh.PrivateKey
}

const schema = `
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  profile TEXT NOT NULL DEFAULT '',
  expires_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS session_paths (
  session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  ord INTEGER NOT NULL,
  container TEXT NOT NULL,
  host TEXT NOT NULL,
  PRIMARY KEY (session_id, ord)
);
CREATE TABLE IF NOT EXISTS upstreams (
  session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  definition BLOB NOT NULL,
  definition_hash TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (session_id, name)
);
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS aoe_titles (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL
);
INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', '1');
`

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Open opens (creating it 0600 inside a 0700 directory) the SQLite db at path.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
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
		RawQuery: "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)",
	}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection serializes every statement; the store is small and the
	// write rate is tiny.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init %s: %w", path, err)
	}
	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate %s: %w", path, err)
	}
	return &Store{db: db, now: time.Now, rename: os.Rename}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (s *Store) Register(label, profile string, pm []PathPair, expiresIn time.Duration) (Session, string, error) {
	return s.register(label, profile, pm, expiresIn, false)
}

func (s *Store) register(label, profile string, pm []PathPair, expiresIn time.Duration, unsandboxed bool) (Session, string, error) {
	if label == "" {
		return Session{}, "", errors.New("label is required")
	}
	if len(pm) == 0 {
		return Session{}, "", errors.New("path map must not be empty")
	}
	for _, p := range pm {
		if !filepath.IsAbs(p.Container) || !filepath.IsAbs(p.Host) {
			return Session{}, "", fmt.Errorf("path map entries must be absolute: %+v", p)
		}
	}
	if expiresIn < 0 {
		return Session{}, "", errors.New("expiresIn must not be negative")
	}
	token := randHex(32)
	sess := Session{ID: randHex(8), Label: label, TokenHash: HashToken(token), PathMap: pm, Profile: profile, Unsandboxed: unsandboxed}
	var expires any
	if expiresIn > 0 {
		t := s.now().Add(expiresIn)
		sess.ExpiresAt = &t
		expires = t.UnixNano()
	}
	if err := s.insert(sess, expires); err != nil {
		return Session{}, "", err
	}
	return sess, token, nil
}

func (s *Store) insert(sess Session, expires any) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.insertTx(tx, sess, expires); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) insertTx(tx *sql.Tx, sess Session, expires any) error {
	if _, err := tx.Exec(
		`INSERT INTO sessions (id, label, token_hash, profile, host, upstream_names, sandboxed, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.Label, sess.TokenHash, sess.Profile, sess.Host, encodeNames(sess.UpstreamNames), sandboxedColumn(sess), expires, s.now().UnixNano(),
	); err != nil {
		return err
	}
	for i, p := range sess.PathMap {
		if _, err := tx.Exec(
			`INSERT INTO session_paths (session_id, ord, container, host) VALUES (?, ?, ?, ?)`,
			sess.ID, i, p.Container, p.Host,
		); err != nil {
			return err
		}
	}
	return nil
}

const loadWarnEvery = time.Minute

// warnLoad logs that a session lookup failed for a reason other than the
// session being absent, at most once per loadWarnEvery. Without it a broken db
// refuses every request as "unknown session" with nothing in the log. The log
// carries only the error type: db errors can echo statement text and values.
func (s *Store) warnLoad(err error) {
	now := s.now().UnixNano()
	last := s.lastLoadWarn.Load()
	if last != 0 && now-last < int64(loadWarnEvery) {
		return
	}
	if !s.lastLoadWarn.CompareAndSwap(last, now) {
		return
	}
	slog.Warn("session lookup failed", "error_type", fmt.Sprintf("%T", err))
}

func (s *Store) load(where string, arg any) (Session, bool) {
	var sess Session
	var expires sql.NullInt64
	var names string
	var sandboxed int64
	err := s.db.QueryRow(
		`SELECT id, label, token_hash, profile, host, upstream_names, sandboxed, expires_at FROM sessions WHERE `+where+` = ?`, arg,
	).Scan(&sess.ID, &sess.Label, &sess.TokenHash, &sess.Profile, &sess.Host, &names, &sandboxed, &expires)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			s.warnLoad(err)
		}
		return Session{}, false
	}
	sess.Unsandboxed = sandboxed == 0
	if expires.Valid {
		t := time.Unix(0, expires.Int64)
		sess.ExpiresAt = &t
	}
	if sess.UpstreamNames, err = decodeNames(names); err != nil {
		s.warnLoad(err)
		return Session{}, false
	}
	rows, err := s.db.Query(`SELECT container, host FROM session_paths WHERE session_id = ? ORDER BY ord`, sess.ID)
	if err != nil {
		s.warnLoad(err)
		return Session{}, false
	}
	defer rows.Close()
	for rows.Next() {
		var p PathPair
		if err := rows.Scan(&p.Container, &p.Host); err != nil {
			s.warnLoad(err)
			return Session{}, false
		}
		sess.PathMap = append(sess.PathMap, p)
	}
	if err := rows.Err(); err != nil {
		s.warnLoad(err)
		return Session{}, false
	}
	// The two queries are not atomic: a concurrent Revoke can delete the paths
	// in between. A registered local session always has at least one path pair, so
	// an empty map means it is gone and must not be handed out.
	if len(sess.PathMap) == 0 && sess.Host == "" {
		return Session{}, false
	}
	return sess, true
}

func (s *Store) expired(sess Session) bool {
	return sess.ExpiresAt != nil && !s.now().Before(*sess.ExpiresAt)
}

func (s *Store) Lookup(token string) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	sess, ok := s.load("token_hash", HashToken(token))
	if !ok || sess.Host != "" || s.expired(sess) {
		return Session{}, false
	}
	return sess, true
}

func (s *Store) Get(id string) (Session, bool) { return s.load("id", id) }

// Active reports whether id is a registered, unexpired session.
func (s *Store) Active(id string) bool {
	sess, ok := s.load("id", id)
	return ok && !s.expired(sess)
}

func (s *Store) Revoke(id string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM sessions WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *Store) List() []Session {
	ids, err := queryIDs(s.db, `SELECT id FROM sessions ORDER BY id`)
	if err != nil {
		return nil
	}
	out := make([]Session, 0, len(ids))
	for _, id := range ids {
		if sess, ok := s.load("id", id); ok {
			out = append(out, sess)
		}
	}
	return out
}

// PurgeExpired deletes every expired session (its paths and upstreams go with
// it) and returns their ids.
func (s *Store) PurgeExpired() ([]string, error) {
	ids, err := queryIDs(s.db, `SELECT id FROM sessions WHERE expires_at IS NOT NULL AND expires_at <= ?`, s.now().UnixNano())
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if _, err := s.db.Exec(`DELETE FROM sessions WHERE id = ?`, id); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// SetUpstreams replaces the whole upstream set of a session in one transaction.
func (s *Store) SetUpstreams(sessionID string, defs map[string]StoredUpstream) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var one int
	if err := tx.QueryRow(`SELECT 1 FROM sessions WHERE id = ?`, sessionID).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoSession
		}
		return err
	}
	if _, err := tx.Exec(`DELETE FROM upstreams WHERE session_id = ?`, sessionID); err != nil {
		return err
	}
	now := s.now().UnixNano()
	for name, u := range defs {
		if _, err := tx.Exec(
			`INSERT INTO upstreams (session_id, name, definition, definition_hash, updated_at) VALUES (?, ?, ?, ?, ?)`,
			sessionID, name, []byte(u.Definition), u.Hash, now,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Upstreams returns the stored upstreams of a session sorted by name.
func (s *Store) Upstreams(sessionID string) ([]StoredUpstream, error) {
	var one int
	if err := s.db.QueryRow(`SELECT 1 FROM sessions WHERE id = ?`, sessionID).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNoSession
		}
		return nil, err
	}
	rows, err := s.db.Query(`SELECT name, definition, definition_hash FROM upstreams WHERE session_id = ? ORDER BY name`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredUpstream
	for rows.Next() {
		var u StoredUpstream
		var def []byte
		if err := rows.Scan(&u.Name, &def, &u.Hash); err != nil {
			return nil, err
		}
		u.Definition = json.RawMessage(def)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) UpstreamDefinitions() ([]StoredUpstream, error) {
	rows, err := s.db.Query(`
SELECT name, definition, definition_hash FROM (
  SELECT u.name, u.definition, u.definition_hash, u.updated_at FROM upstreams u JOIN sessions s ON s.id = u.session_id
    WHERE s.expires_at IS NULL OR s.expires_at > ?
  UNION ALL
  SELECT name, definition, definition_hash, updated_at FROM host_upstreams
) GROUP BY name, definition_hash ORDER BY MAX(updated_at) DESC, name, definition_hash`, s.now().UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredUpstream
	for rows.Next() {
		var u StoredUpstream
		var def []byte
		if err := rows.Scan(&u.Name, &def, &u.Hash); err != nil {
			return nil, err
		}
		u.Definition = json.RawMessage(def)
		out = append(out, u)
	}
	return out, rows.Err()
}

// legacyImportedKey is the meta row that marks the legacy sessions.json import
// as done. It is written in the same transaction as the import (or when the db
// already has sessions, or there is no file), so the file can never be
// imported again: counting sessions instead would re-import a leftover file
// after every session was revoked, resurrecting revoked tokens.
const legacyImportedKey = "legacy_imported"

// ImportLegacy imports a sessions.json written by the pre-SQLite store into
// the db, once, and renames the file to <path>.imported. It never deletes the
// file. The import runs only while the legacy_imported meta row is unset; the
// row is set in the same transaction as the import, so a bad entry (empty id,
// token hash or path map, a duplicate id) rejects the whole file and leaves the
// db unchanged and the import retryable. A db that already has sessions, or an
// absent file, only sets the row. Once it is set, a leftover file is never
// imported again; the rename is retried but a failure only logs a warning,
// because the file is inert by then and must not abort startup.
func (s *Store) ImportLegacy(jsonPath string) (int, error) {
	var done int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM meta WHERE key = ?`, legacyImportedKey).Scan(&done); err != nil {
		return 0, err
	}
	if done > 0 {
		s.renameLegacy(jsonPath)
		return 0, nil
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&n); err != nil {
		return 0, err
	}
	if n > 0 {
		return 0, s.markLegacyImported(s.db)
	}
	data, err := os.ReadFile(jsonPath)
	if errors.Is(err, os.ErrNotExist) {
		return 0, s.markLegacyImported(s.db)
	}
	if err != nil {
		return 0, err
	}
	var list []Session
	if err := json.Unmarshal(data, &list); err != nil {
		return 0, fmt.Errorf("parse %s: %w", jsonPath, err)
	}
	for i, sess := range list {
		if sess.ID == "" || sess.TokenHash == "" || len(sess.PathMap) == 0 {
			return 0, fmt.Errorf("invalid legacy session at index %d in %s: id, token_hash and path_map are required", i, jsonPath)
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	for _, sess := range list {
		var expires any
		if sess.ExpiresAt != nil {
			expires = sess.ExpiresAt.UnixNano()
		}
		if err := s.insertTx(tx, sess, expires); err != nil {
			return 0, fmt.Errorf("import session %s: %w", sess.ID, err)
		}
	}
	if err := s.markLegacyImported(tx); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.renameLegacy(jsonPath)
	return len(list), nil
}

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

type querier interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

func queryIDs(q querier, query string, args ...any) ([]string, error) {
	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return ids, nil
}

func (s *Store) markLegacyImported(e execer) error {
	_, err := e.Exec(`INSERT OR IGNORE INTO meta (key, value) VALUES (?, '1')`, legacyImportedKey)
	return err
}

// renameLegacy moves a leftover sessions.json out of the way. It never fails
// the caller: the import is already recorded, so the file is ignored either way.
func (s *Store) renameLegacy(jsonPath string) {
	if _, err := os.Lstat(jsonPath); err != nil {
		return
	}
	if err := s.rename(jsonPath, jsonPath+".imported"); err != nil {
		slog.Warn("could not rename the imported legacy sessions file", "error", err)
	}
}
