package session

import (
	"database/sql"
	"errors"
	"fmt"
)

func (s *Store) SetAoETitles(titles map[string]string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM aoe_titles`); err != nil {
		return err
	}
	for id, title := range titles {
		if _, err := tx.Exec(`INSERT INTO aoe_titles (id, title) VALUES (?, ?)`, id, title); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) AoETitle(id string) (string, error) {
	var title string
	err := s.db.QueryRow(`SELECT title FROM aoe_titles WHERE id = ?`, id).Scan(&title)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read aoe session title: %w", err)
	}
	return title, nil
}
