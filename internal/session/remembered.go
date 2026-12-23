package session

import (
	"database/sql"
	"errors"
	"time"
)

const schemaV9 = `
CREATE TABLE IF NOT EXISTS remembered_rules (
  id TEXT PRIMARY KEY,
  body BLOB NOT NULL,
  uses INTEGER NOT NULL DEFAULT 0,
  last_used_at INTEGER
);
`

func migrateV9(tx *sql.Tx) error {
	if _, err := tx.Exec(schemaV9); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE meta SET value = '9' WHERE key = 'schema_version'`)
	return err
}

var ErrNoRemembered = errors.New("no such remembered rule")

type RememberedRow struct {
	ID         string
	Body       []byte
	Uses       int64
	LastUsedAt time.Time
}

func (s *Store) PutRemembered(id string, body []byte) error {
	_, err := s.db.Exec(`INSERT INTO remembered_rules (id, body) VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET body = excluded.body`, id, body)
	return err
}

func (s *Store) DeleteRemembered(id string) error {
	res, err := s.db.Exec(`DELETE FROM remembered_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return ErrNoRemembered
	}
	return err
}

func (s *Store) UseRemembered(id string) error {
	_, err := s.db.Exec(`UPDATE remembered_rules SET uses = uses + 1, last_used_at = ? WHERE id = ?`, s.now().UnixNano(), id)
	return err
}

func (s *Store) RememberedRows() ([]RememberedRow, error) {
	rows, err := s.db.Query(`SELECT id, body, uses, last_used_at FROM remembered_rules ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RememberedRow
	for rows.Next() {
		var r RememberedRow
		var used sql.NullInt64
		if err := rows.Scan(&r.ID, &r.Body, &r.Uses, &used); err != nil {
			return nil, err
		}
		if used.Valid {
			r.LastUsedAt = time.Unix(0, used.Int64)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
