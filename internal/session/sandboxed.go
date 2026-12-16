package session

import (
	"database/sql"
	"time"
)

func migrateV6(tx *sql.Tx) error {
	var has int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('sessions') WHERE name = 'sandboxed'`).Scan(&has); err != nil {
		return err
	}
	if has == 0 {
		if _, err := tx.Exec(`ALTER TABLE sessions ADD COLUMN sandboxed INTEGER NOT NULL DEFAULT 1`); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`UPDATE meta SET value = '6' WHERE key = 'schema_version'`)
	return err
}

func (s Session) Sandboxed() bool { return !s.Unsandboxed }

func sandboxedColumn(sess Session) int {
	if sess.Unsandboxed {
		return 0
	}
	return 1
}

func (s *Store) RegisterUnsandboxed(label, profile string, pm []PathPair, expiresIn time.Duration) (Session, string, error) {
	return s.register(label, profile, pm, expiresIn, true)
}
