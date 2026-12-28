package session

import (
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/urlkey"
)

const schemaV10 = `
CREATE TABLE IF NOT EXISTS oauth_names (
  resource TEXT PRIMARY KEY,
  name TEXT NOT NULL
);
`

func migrateV10(tx *sql.Tx) error {
	if _, err := tx.Exec(schemaV10); err != nil {
		return err
	}
	registered := map[string]map[string]bool{}
	if err := eachRow(tx, `SELECT u.name, u.definition FROM upstreams u JOIN sessions s ON s.id = u.session_id
  WHERE s.expires_at IS NULL OR s.expires_at > ?
UNION ALL SELECT name, definition FROM host_upstreams`, func(name string, def []byte) {
		var d struct {
			URL     string            `json:"url"`
			Auth    string            `json:"auth"`
			Headers map[string]string `json:"headers"`
		}
		if json.Unmarshal(def, &d) != nil || d.URL == "" || d.Auth == "none" {
			return
		}
		for h := range d.Headers {
			if strings.EqualFold(h, "Authorization") {
				return
			}
		}
		key := urlkey.Of(d.URL)
		if registered[key] == nil {
			registered[key] = map[string]bool{}
		}
		registered[key][name] = true
	}, time.Now().UnixNano()); err != nil {
		return err
	}
	var resources []string
	if err := eachRow(tx, `SELECT resource, x'' FROM oauth_tokens`, func(resource string, _ []byte) {
		resources = append(resources, resource)
	}); err != nil {
		return err
	}
	for _, resource := range resources {
		names := registered[urlkey.Of(resource)]
		if len(names) != 1 {
			continue
		}
		for name := range names {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO oauth_names (resource, name) VALUES (?, ?)`, resource, name); err != nil {
				return err
			}
		}
	}
	_, err := tx.Exec(`UPDATE meta SET value = '10' WHERE key = 'schema_version'`)
	return err
}

func eachRow(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, query string, f func(string, []byte), args ...any) error {
	rows, err := q.Query(query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		var b []byte
		if err := rows.Scan(&s, &b); err != nil {
			return err
		}
		f(s, b)
	}
	return rows.Err()
}

func (s *Store) OAuthNames() (map[string]string, error) {
	out := map[string]string{}
	err := eachRow(s.db, `SELECT resource, CAST(name AS BLOB) FROM oauth_names
UNION ALL SELECT resource, x'' FROM oauth_tokens WHERE resource NOT IN (SELECT resource FROM oauth_names)`, func(resource string, name []byte) {
		out[resource] = string(name)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) BindOAuthName(resource, name string) error {
	_, err := s.db.Exec(`INSERT OR REPLACE INTO oauth_names (resource, name) VALUES (?, ?)`, resource, name)
	return err
}

func (s *Store) UnbindOAuthName(resource string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM oauth_names WHERE resource = ?`, resource)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
