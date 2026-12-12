package session

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/mcpname"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

var ErrUnknownUpstream = errors.New("unknown upstream")

const maxHostUpstreams = 64

const schemaV4 = `
CREATE TABLE IF NOT EXISTS host_upstreams (
  host TEXT NOT NULL,
  name TEXT NOT NULL,
  definition BLOB NOT NULL,
  definition_hash TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (host, name)
);
`

func migrateV4(tx *sql.Tx) error {
	var has int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('sessions') WHERE name = 'upstream_names'`).Scan(&has); err != nil {
		return err
	}
	if has == 0 {
		if _, err := tx.Exec(`ALTER TABLE sessions ADD COLUMN upstream_names TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(schemaV4); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE meta SET value = '4' WHERE key = 'schema_version'`)
	return err
}

func encodeNames(names []string) string {
	if len(names) == 0 {
		return ""
	}
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	b, err := json.Marshal(sorted)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func decodeNames(s string) ([]string, error) {
	if s == "" {
		return nil, nil
	}
	var names []string
	if err := json.Unmarshal([]byte(s), &names); err != nil {
		return nil, errors.New("invalid stored upstream names")
	}
	return names, nil
}

func validCatalog(defs map[string]StoredUpstream) (map[string]StoredUpstream, error) {
	if defs == nil {
		return nil, errors.New("catalog must not be nil")
	}
	if len(defs) > maxHostUpstreams {
		return nil, fmt.Errorf("at most %d upstreams per host", maxHostUpstreams)
	}
	out := make(map[string]StoredUpstream, len(defs))
	for name, u := range defs {
		if !mcpname.Valid(name) {
			return nil, errors.New("invalid upstream name")
		}
		if u.Name != "" && u.Name != name {
			return nil, errors.New("upstream name does not match its key")
		}
		def, err := upstream.ParseDef(u.Definition)
		if err != nil {
			return nil, fmt.Errorf("upstream %s: %w", name, err)
		}
		out[name] = StoredUpstream{Name: name, Definition: def.Canonical(), Hash: def.Hash()}
	}
	return out, nil
}

func hostEnabledTx(tx *sql.Tx, host string) error {
	var enabled bool
	if err := tx.QueryRow(`SELECT enabled FROM hosts WHERE name = ?`, host).Scan(&enabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrNoHost, host)
		}
		return err
	}
	if !enabled {
		return fmt.Errorf("%w: %s", ErrHostDisabled, host)
	}
	return nil
}

func replaceSessionUpstreamsTx(tx *sql.Tx, sessionID string, defs []StoredUpstream, at int64) error {
	if _, err := tx.Exec(`DELETE FROM upstreams WHERE session_id = ?`, sessionID); err != nil {
		return err
	}
	for _, u := range defs {
		if _, err := tx.Exec(
			`INSERT INTO upstreams (session_id, name, definition, definition_hash, updated_at) VALUES (?, ?, ?, ?, ?)`,
			sessionID, u.Name, []byte(u.Definition), u.Hash, at,
		); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) SetHostUpstreams(host string, defs map[string]StoredUpstream) (map[string]map[string]string, error) {
	catalog, err := validCatalog(defs)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := hostEnabledTx(tx, host); err != nil {
		return nil, err
	}
	now := s.now().UnixNano()
	if _, err := tx.Exec(`DELETE FROM host_upstreams WHERE host = ?`, host); err != nil {
		return nil, err
	}
	for name, u := range catalog {
		if _, err := tx.Exec(
			`INSERT INTO host_upstreams (host, name, definition, definition_hash, updated_at) VALUES (?, ?, ?, ?, ?)`,
			host, name, []byte(u.Definition), u.Hash, now,
		); err != nil {
			return nil, err
		}
	}
	requested, err := requestedUpstreamNames(tx, host, now)
	if err != nil {
		return nil, err
	}
	affected := make(map[string]map[string]string, len(requested))
	for id, names := range requested {
		var kept []StoredUpstream
		hashes := map[string]string{}
		for _, n := range names {
			if u, ok := catalog[n]; ok {
				kept = append(kept, u)
				hashes[n] = u.Hash
			}
		}
		if err := replaceSessionUpstreamsTx(tx, id, kept, now); err != nil {
			return nil, err
		}
		affected[id] = hashes
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return affected, nil
}

func requestedUpstreamNames(q querier, host string, now int64) (map[string][]string, error) {
	rows, err := q.Query(
		`SELECT id, upstream_names FROM sessions WHERE host = ? AND upstream_names != '' AND (expires_at IS NULL OR expires_at > ?) ORDER BY id`,
		host, now,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	requested := map[string][]string{}
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		names, err := decodeNames(raw)
		if err != nil {
			return nil, err
		}
		requested[id] = names
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return requested, nil
}

func (s *Store) HostUpstreams(host string) ([]StoredUpstream, error) {
	var one int
	if err := s.db.QueryRow(`SELECT 1 FROM hosts WHERE name = ?`, host).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: %s", ErrNoHost, host)
		}
		return nil, err
	}
	rows, err := s.db.Query(`SELECT name, definition, definition_hash FROM host_upstreams WHERE host = ? ORDER BY name`, host)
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

func (s *Store) RegisterForHostWithUpstreams(host, label, profile string, expiresIn time.Duration, names []string) (Session, error) {
	if label == "" {
		return Session{}, errors.New("label is required")
	}
	if expiresIn < 0 {
		return Session{}, errors.New("expiresIn must not be negative")
	}
	if len(names) > maxHostUpstreams {
		return Session{}, fmt.Errorf("%w: at most %d upstreams per session", ErrUnknownUpstream, maxHostUpstreams)
	}
	for _, n := range names {
		if !mcpname.Valid(n) {
			return Session{}, fmt.Errorf("%w: invalid name", ErrUnknownUpstream)
		}
	}
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	sess := Session{ID: randHex(8), Label: label, TokenHash: HashToken(randHex(32)), Profile: profile, Host: host, UpstreamNames: sorted}
	var expires any
	if expiresIn > 0 {
		t := s.now().Add(expiresIn)
		sess.ExpiresAt = &t
		expires = t.UnixNano()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return Session{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := hostEnabledTx(tx, host); err != nil {
		return Session{}, err
	}
	copies := make([]StoredUpstream, 0, len(sorted))
	for _, n := range sorted {
		u := StoredUpstream{Name: n}
		var def []byte
		err := tx.QueryRow(`SELECT definition, definition_hash FROM host_upstreams WHERE host = ? AND name = ?`, host, n).Scan(&def, &u.Hash)
		if errors.Is(err, sql.ErrNoRows) {
			return Session{}, fmt.Errorf("%w: %s", ErrUnknownUpstream, n)
		}
		if err != nil {
			return Session{}, err
		}
		u.Definition = json.RawMessage(def)
		copies = append(copies, u)
	}
	if err := s.insertTx(tx, sess, expires); err != nil {
		return Session{}, err
	}
	if err := replaceSessionUpstreamsTx(tx, sess.ID, copies, s.now().UnixNano()); err != nil {
		return Session{}, err
	}
	if err := tx.Commit(); err != nil {
		return Session{}, err
	}
	return sess, nil
}
