package session

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
)

var (
	ErrWebCredentialExists = errors.New("a passkey with this name or credential id already exists")
	ErrNoWebCredential     = errors.New("no such passkey")
)

const webUserIDMeta = "web_user_id"

const schemaV5 = `
CREATE TABLE IF NOT EXISTS web_credentials (
  name TEXT PRIMARY KEY,
  credential_id BLOB NOT NULL UNIQUE,
  credential BLOB NOT NULL,
  aaguid BLOB,
  backup_eligible INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);
`

func migrateV5(tx *sql.Tx) error {
	if _, err := tx.Exec(schemaV5); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE meta SET value = '5' WHERE key = 'schema_version'`)
	return err
}

type WebCredential struct {
	Name           string
	ID             []byte
	Credential     []byte
	AAGUID         []byte
	BackupEligible bool
	CreatedAt      time.Time
	LastUsedAt     time.Time
}

func (s *Store) WebUserID() ([]byte, error) {
	fresh := make([]byte, 32)
	if _, err := rand.Read(fresh); err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(`INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)`, webUserIDMeta, base64.StdEncoding.EncodeToString(fresh)); err != nil {
		return nil, err
	}
	var stored string
	if err := s.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, webUserIDMeta).Scan(&stored); err != nil {
		return nil, err
	}
	id, err := base64.StdEncoding.DecodeString(stored)
	if err != nil || len(id) == 0 || len(id) > 64 {
		return nil, fmt.Errorf("stored web user id is invalid")
	}
	return id, nil
}

func (s *Store) AddWebCredential(c WebCredential) error {
	if !hostNameRE.MatchString(c.Name) {
		return ErrHostName
	}
	if len(c.ID) == 0 || len(c.Credential) == 0 {
		return errors.New("empty passkey")
	}
	be := 0
	if c.BackupEligible {
		be = 1
	}
	_, err := s.db.Exec(
		`INSERT INTO web_credentials (name, credential_id, credential, aaguid, backup_eligible, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		c.Name, c.ID, c.Credential, c.AAGUID, be, s.now().UnixNano(),
	)
	if err != nil {
		var n int
		if qerr := s.db.QueryRow(`SELECT COUNT(*) FROM web_credentials WHERE name = ? OR credential_id = ?`, c.Name, c.ID).Scan(&n); qerr == nil && n > 0 {
			return ErrWebCredentialExists
		}
		return err
	}
	return nil
}

func (s *Store) WebCredentialNameTaken(name string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM web_credentials WHERE name = ?`, name).Scan(&n)
	return n > 0, err
}

func (s *Store) WebCredentials() ([]WebCredential, error) {
	rows, err := s.db.Query(`SELECT name, credential_id, credential, aaguid, backup_eligible, created_at, last_used_at FROM web_credentials ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebCredential
	for rows.Next() {
		var (
			c       WebCredential
			be      int
			created int64
			used    sql.NullInt64
		)
		if err := rows.Scan(&c.Name, &c.ID, &c.Credential, &c.AAGUID, &be, &created, &used); err != nil {
			return nil, err
		}
		c.BackupEligible = be != 0
		c.CreatedAt = time.Unix(0, created)
		if used.Valid {
			c.LastUsedAt = time.Unix(0, used.Int64)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) UpdateWebCredential(id, credential []byte, usedAt time.Time) error {
	res, err := s.db.Exec(`UPDATE web_credentials SET credential = ?, last_used_at = ? WHERE credential_id = ?`, credential, usedAt.UnixNano(), id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrNoWebCredential
	}
	return nil
}

func (s *Store) RevokeWebCredential(name string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM web_credentials WHERE name = ?`, name)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
