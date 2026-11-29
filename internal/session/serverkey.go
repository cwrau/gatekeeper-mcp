package session

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
)

const serverKeyMeta = "server_key"

func (s *Store) ServerKey() (ed25519.PrivateKey, error) {
	if k := s.serverKey.Load(); k != nil {
		return *k, nil
	}
	_, fresh, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(`INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)`, serverKeyMeta, base64.StdEncoding.EncodeToString(fresh)); err != nil {
		return nil, fmt.Errorf("store server key: %w", err)
	}
	var stored string
	if err := s.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, serverKeyMeta).Scan(&stored); err != nil {
		return nil, fmt.Errorf("load server key: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(stored)
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return nil, errors.New("server key in the session db is corrupt")
	}
	key := ed25519.PrivateKey(raw)
	if !key.Public().(ed25519.PublicKey).Equal(ed25519.NewKeyFromSeed(key.Seed()).Public()) {
		return nil, errors.New("server key in the session db is corrupt")
	}
	s.serverKey.Store(&key)
	return key, nil
}

func (s *Store) ServerKeyFingerprint() (string, error) {
	k, err := s.ServerKey()
	if err != nil {
		return "", err
	}
	return hostauth.Fingerprint(k.Public().(ed25519.PublicKey)), nil
}
