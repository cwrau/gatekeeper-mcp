package session

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
)

const pinKeyMeta = "pin_seal_key"

func (s *Store) PINSealKey() (*ecdh.PrivateKey, error) {
	s.pinKeyMu.Lock()
	defer s.pinKeyMu.Unlock()
	if s.pinKey != nil {
		return s.pinKey, nil
	}
	fresh, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(`INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)`, pinKeyMeta, base64.StdEncoding.EncodeToString(fresh.Bytes())); err != nil {
		return nil, fmt.Errorf("store PIN sealing key: %w", err)
	}
	return s.loadPINKeyLocked()
}

func (s *Store) RotatePINSealKey() (*ecdh.PrivateKey, error) {
	s.pinKeyMu.Lock()
	defer s.pinKeyMu.Unlock()
	fresh, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(`INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, pinKeyMeta, base64.StdEncoding.EncodeToString(fresh.Bytes())); err != nil {
		return nil, fmt.Errorf("store PIN sealing key: %w", err)
	}
	s.pinKey = nil
	return s.loadPINKeyLocked()
}

func (s *Store) loadPINKeyLocked() (*ecdh.PrivateKey, error) {
	var stored string
	if err := s.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, pinKeyMeta).Scan(&stored); err != nil {
		return nil, fmt.Errorf("load PIN sealing key: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(stored)
	if err != nil {
		return nil, errors.New("PIN sealing key in the session db is corrupt")
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, errors.New("PIN sealing key in the session db is corrupt")
	}
	s.pinKey = k
	return k, nil
}
