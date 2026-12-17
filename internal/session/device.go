package session

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

var (
	ErrNoDevice       = errors.New("no such device")
	ErrDeviceExists   = errors.New("a device with this name is enrolled")
	ErrDeviceKeyInUse = errors.New("this device key was enrolled before")
)

const schemaV7 = `
CREATE TABLE IF NOT EXISTS devices (
  name TEXT PRIMARY KEY,
  pubkey BLOB NOT NULL,
  confirm_pubkey BLOB,
  push_endpoint TEXT NOT NULL DEFAULT '',
  push_p256dh BLOB,
  push_auth BLOB,
  enrolled_at INTEGER NOT NULL,
  last_seen INTEGER,
  revoked_at INTEGER
);
CREATE TABLE IF NOT EXISTS device_keys_used (
  key_sha256 TEXT PRIMARY KEY
);
`

func migrateV7(tx *sql.Tx) error {
	if _, err := tx.Exec(schemaV7); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE meta SET value = '7' WHERE key = 'schema_version'`)
	return err
}

type DevicePush struct {
	Endpoint string
	P256DH   []byte
	Auth     []byte
}

type Device struct {
	Name       string
	PubKey     []byte
	ConfirmKey []byte
	Push       DevicePush
	EnrolledAt time.Time
	LastSeen   time.Time
	RevokedAt  time.Time
}

func (d Device) Revoked() bool { return !d.RevokedAt.IsZero() }

func keyHash(k []byte) string {
	sum := sha256.Sum256(k)
	return hex.EncodeToString(sum[:])
}

func (s *Store) AddDevice(d Device) error {
	if !hostNameRE.MatchString(d.Name) {
		return ErrHostName
	}
	if len(d.PubKey) == 0 {
		return errors.New("empty device key")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var revoked sql.NullInt64
	err = tx.QueryRow(`SELECT revoked_at FROM devices WHERE name = ?`, d.Name).Scan(&revoked)
	switch {
	case err == nil && !revoked.Valid:
		return ErrDeviceExists
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return err
	}
	keys := []string{keyHash(d.PubKey)}
	if len(d.ConfirmKey) > 0 {
		keys = append(keys, keyHash(d.ConfirmKey))
	}
	if len(keys) == 2 && keys[0] == keys[1] {
		return ErrDeviceKeyInUse
	}
	for _, k := range keys {
		res, err := tx.Exec(`INSERT OR IGNORE INTO device_keys_used (key_sha256) VALUES (?)`, k)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return ErrDeviceKeyInUse
		}
	}
	if _, err := tx.Exec(`DELETE FROM devices WHERE name = ?`, d.Name); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`INSERT INTO devices (name, pubkey, confirm_pubkey, push_endpoint, push_p256dh, push_auth, enrolled_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		d.Name, d.PubKey, nullBytes(d.ConfirmKey), d.Push.Endpoint, nullBytes(d.Push.P256DH), nullBytes(d.Push.Auth), s.now().UnixNano(),
	); err != nil {
		return err
	}
	return tx.Commit()
}

func nullBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

func (s *Store) DeviceNameTaken(name string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM devices WHERE name = ? AND revoked_at IS NULL`, name).Scan(&n)
	return n > 0, err
}

const deviceCols = `name, pubkey, confirm_pubkey, push_endpoint, push_p256dh, push_auth, enrolled_at, last_seen, revoked_at`

func scanDevice(sc interface{ Scan(...any) error }) (Device, error) {
	var (
		d                    Device
		enrolled             int64
		seen, revoked        sql.NullInt64
		confirm, p256dh, aut []byte
	)
	if err := sc.Scan(&d.Name, &d.PubKey, &confirm, &d.Push.Endpoint, &p256dh, &aut, &enrolled, &seen, &revoked); err != nil {
		return Device{}, err
	}
	d.ConfirmKey, d.Push.P256DH, d.Push.Auth = confirm, p256dh, aut
	d.EnrolledAt = time.Unix(0, enrolled)
	if seen.Valid {
		d.LastSeen = time.Unix(0, seen.Int64)
	}
	if revoked.Valid {
		d.RevokedAt = time.Unix(0, revoked.Int64)
	}
	return d, nil
}

func (s *Store) Device(name string) (Device, bool) {
	d, err := scanDevice(s.db.QueryRow(`SELECT `+deviceCols+` FROM devices WHERE name = ?`, name))
	if err != nil {
		return Device{}, false
	}
	return d, true
}

func (s *Store) Devices() ([]Device, error) {
	rows, err := s.db.Query(`SELECT ` + deviceCols + ` FROM devices ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) TouchDevice(name string, at time.Time) {
	_, _ = s.db.Exec(`UPDATE devices SET last_seen = ? WHERE name = ? AND revoked_at IS NULL`, at.UnixNano(), name)
}

func (s *Store) SetDevicePush(name string, p DevicePush) error {
	res, err := s.db.Exec(`UPDATE devices SET push_endpoint = ?, push_p256dh = ?, push_auth = ? WHERE name = ? AND revoked_at IS NULL`,
		p.Endpoint, nullBytes(p.P256DH), nullBytes(p.Auth), name)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrNoDevice
	}
	return nil
}

func (s *Store) DropDevicePush(name, endpoint string) (bool, error) {
	res, err := s.db.Exec(`UPDATE devices SET push_endpoint = '', push_p256dh = NULL, push_auth = NULL WHERE name = ? AND push_endpoint = ? AND push_endpoint != '' AND revoked_at IS NULL`,
		name, endpoint)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) RevokeDevice(name string) (bool, error) {
	res, err := s.db.Exec(`UPDATE devices SET revoked_at = ?, push_endpoint = '', push_p256dh = NULL, push_auth = NULL WHERE name = ? AND revoked_at IS NULL`,
		s.now().UnixNano(), name)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
