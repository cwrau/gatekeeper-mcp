package session

import (
	"crypto/ed25519"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
)

var (
	ErrNoHost       = errors.New("no such host")
	ErrHostExists   = errors.New("host already exists")
	ErrHostDisabled = errors.New("host is disabled")
	ErrEnrollment   = errors.New("enrollment refused")
	ErrKeyInUse     = errors.New("public key already enrolled for another host")
	ErrHostName     = errors.New("host name must match [a-z0-9][a-z0-9-]{0,31}")
)

var hostNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

type Host struct {
	Name      string
	PubKey    ed25519.PublicKey
	Enabled   bool
	CreatedAt time.Time
	LastSeen  time.Time
}

const schemaV2 = `
CREATE TABLE IF NOT EXISTS hosts (
  name TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL,
  pubkey BLOB,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  last_seen INTEGER
);
`

const defaultAddHostTTL = 24 * time.Hour

func migrate(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var version string
	if err := tx.QueryRow(`SELECT value FROM meta WHERE key = 'schema_version'`).Scan(&version); err != nil {
		return err
	}
	switch version {
	case "1":
		if err := migrateV2(tx); err != nil {
			return err
		}
		fallthrough
	case "2":
		if err := migrateV3(tx); err != nil {
			return err
		}
	default:
		return nil
	}
	return tx.Commit()
}

func migrateV3(tx *sql.Tx) error {
	var has int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('hosts') WHERE name = 'token_expires'`).Scan(&has); err != nil {
		return err
	}
	if has == 0 {
		if _, err := tx.Exec(`ALTER TABLE hosts ADD COLUMN token_expires INTEGER`); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE hosts SET token_expires = created_at + ? WHERE token_expires IS NULL`, int64(defaultAddHostTTL)); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE meta SET value = '3' WHERE key = 'schema_version'`)
	return err
}

func migrateV2(tx *sql.Tx) error {
	var hasHost int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('sessions') WHERE name = 'host'`).Scan(&hasHost); err != nil {
		return err
	}
	if hasHost == 0 {
		if _, err := tx.Exec(`ALTER TABLE sessions ADD COLUMN host TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(schemaV2); err != nil {
		return err
	}
	if _, err := tx.Exec(`CREATE INDEX IF NOT EXISTS sessions_host ON sessions(host)`); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE meta SET value = '2' WHERE key = 'schema_version'`)
	return err
}

func (s *Store) AddHost(name string) (string, error) {
	if !hostNameRE.MatchString(name) {
		return "", ErrHostName
	}
	token := randHex(32)
	ttl := s.AddHostTTL
	if ttl <= 0 {
		ttl = defaultAddHostTTL
	}
	created := s.now()
	_, err := s.db.Exec(
		`INSERT INTO hosts (name, token_hash, enabled, created_at, token_expires) VALUES (?, ?, 1, ?, ?)`,
		name, HashToken(token), created.UnixNano(), created.Add(ttl).UnixNano(),
	)
	if err != nil {
		var exists int
		if qerr := s.db.QueryRow(`SELECT COUNT(*) FROM hosts WHERE name = ?`, name).Scan(&exists); qerr == nil && exists > 0 {
			return "", fmt.Errorf("%w: %s", ErrHostExists, name)
		}
		return "", err
	}
	return token, nil
}

func (s *Store) EnrollHost(name, token string, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: public key must be %d bytes", ErrEnrollment, ed25519.PublicKeySize)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var stored string
	var key []byte
	var enabled bool
	var expires sql.NullInt64
	err = tx.QueryRow(`SELECT token_hash, pubkey, enabled, token_expires FROM hosts WHERE name = ?`, name).Scan(&stored, &key, &enabled, &expires)
	missing := errors.Is(err, sql.ErrNoRows)
	if err != nil && !missing {
		return err
	}
	if missing {
		stored = HashToken(randHex(32))
	}
	match := subtle.ConstantTimeCompare([]byte(stored), []byte(HashToken(token))) == 1
	expired := !expires.Valid || s.now().UnixNano() > expires.Int64
	if missing || !match || !enabled || key != nil || expired {
		return ErrEnrollment
	}
	var used int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM hosts WHERE pubkey = ? AND name != ?`, []byte(pub), name).Scan(&used); err != nil {
		return err
	}
	if used > 0 {
		return fmt.Errorf("%w: %w", ErrEnrollment, ErrKeyInUse)
	}
	if _, err := tx.Exec(`UPDATE hosts SET pubkey = ? WHERE name = ? AND pubkey IS NULL`, []byte(pub), name); err != nil {
		return err
	}
	return tx.Commit()
}

func scanHost(sc interface{ Scan(...any) error }) (Host, error) {
	var h Host
	var key []byte
	var created int64
	var seen sql.NullInt64
	if err := sc.Scan(&h.Name, &key, &h.Enabled, &created, &seen); err != nil {
		return Host{}, err
	}
	if len(key) > 0 {
		h.PubKey = ed25519.PublicKey(slices.Clone(key))
	}
	h.CreatedAt = time.Unix(0, created)
	if seen.Valid {
		h.LastSeen = time.Unix(0, seen.Int64)
	}
	return h, nil
}

const hostColumns = `name, pubkey, enabled, created_at, last_seen`

func (s *Store) Host(name string) (Host, bool) {
	h, err := scanHost(s.db.QueryRow(`SELECT `+hostColumns+` FROM hosts WHERE name = ?`, name))
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			s.warnLoad(err)
		}
		return Host{}, false
	}
	return h, true
}

func (s *Store) Hosts() []Host {
	rows, err := s.db.Query(`SELECT ` + hostColumns + ` FROM hosts ORDER BY name`)
	if err != nil {
		s.warnLoad(err)
		return nil
	}
	defer rows.Close()
	var out []Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			s.warnLoad(err)
			return nil
		}
		out = append(out, h)
	}
	return out
}

func (s *Store) TouchHost(name string, at time.Time) {
	if _, err := s.db.Exec(`UPDATE hosts SET last_seen = ? WHERE name = ?`, at.UnixNano(), name); err != nil {
		s.warnLoad(err)
	}
}

func (s *Store) DisableHost(name string) ([]string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(`UPDATE hosts SET enabled = 0 WHERE name = ?`, name)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNoHost, name)
	}
	rows, err := tx.Query(`SELECT id FROM sessions WHERE host = ? ORDER BY id`, name)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM sessions WHERE host = ?`, name); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return ids, nil
}

func (s *Store) RegisterForHost(host, label, profile string, expiresIn time.Duration) (Session, string, error) {
	if label == "" {
		return Session{}, "", errors.New("label is required")
	}
	if expiresIn < 0 {
		return Session{}, "", errors.New("expiresIn must not be negative")
	}
	sess := Session{ID: randHex(8), Label: label, TokenHash: HashToken(randHex(32)), Profile: profile, Host: host}
	var expires any
	if expiresIn > 0 {
		t := s.now().Add(expiresIn)
		sess.ExpiresAt = &t
		expires = t.UnixNano()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return Session{}, "", err
	}
	defer func() { _ = tx.Rollback() }()
	var enabled bool
	if err := tx.QueryRow(`SELECT enabled FROM hosts WHERE name = ?`, host).Scan(&enabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Session{}, "", fmt.Errorf("%w: %s", ErrNoHost, host)
		}
		return Session{}, "", err
	}
	if !enabled {
		return Session{}, "", fmt.Errorf("%w: %s", ErrHostDisabled, host)
	}
	if err := s.insertTx(tx, sess, expires); err != nil {
		return Session{}, "", err
	}
	if err := tx.Commit(); err != nil {
		return Session{}, "", err
	}
	return sess, "", nil
}

func ValidHostName(name string) bool { return hostNameRE.MatchString(name) }
