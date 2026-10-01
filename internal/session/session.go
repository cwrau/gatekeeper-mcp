package session

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

type PathPair struct {
	Container string `json:"container"`
	Host      string `json:"host"`
}

type Session struct {
	ID        string     `json:"id"`
	Label     string     `json:"label"`
	TokenHash string     `json:"token_hash"`
	PathMap   []PathPair `json:"path_map"`
	Profile   string     `json:"profile,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

type Store struct {
	mu       sync.Mutex
	path     string
	now      func() time.Time
	sessions map[string]Session
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func Open(path string) (*Store, error) {
	s := &Store{path: path, now: time.Now, sessions: map[string]Session{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var list []Session
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	for _, x := range list {
		s.sessions[x.ID] = x
	}
	return s, nil
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (s *Store) Register(label, profile string, pm []PathPair, expiresIn time.Duration) (Session, string, error) {
	if label == "" {
		return Session{}, "", errors.New("label is required")
	}
	if len(pm) == 0 {
		return Session{}, "", errors.New("path map must not be empty")
	}
	for _, p := range pm {
		if !filepath.IsAbs(p.Container) || !filepath.IsAbs(p.Host) {
			return Session{}, "", fmt.Errorf("path map entries must be absolute: %+v", p)
		}
	}
	if expiresIn < 0 {
		return Session{}, "", errors.New("expiresIn must not be negative")
	}
	token := randHex(32)
	sess := Session{ID: randHex(8), Label: label, TokenHash: HashToken(token), PathMap: pm, Profile: profile}
	if expiresIn > 0 {
		t := s.now().Add(expiresIn)
		sess.ExpiresAt = &t
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[sess.ID] = sess
	if err := s.persistLocked(); err != nil {
		delete(s.sessions, sess.ID)
		return Session{}, "", err
	}
	return sess, token, nil
}

func (s *Store) Lookup(token string) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	h := HashToken(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	var found Session
	ok := false
	for _, sess := range s.sessions {
		if subtle.ConstantTimeCompare([]byte(sess.TokenHash), []byte(h)) == 1 {
			found, ok = sess, true
		}
	}
	if !ok {
		return Session{}, false
	}
	if found.ExpiresAt != nil && !s.now().Before(*found.ExpiresAt) {
		return Session{}, false
	}
	return found, true
}

// Active reports whether id is a registered, unexpired session.
func (s *Store) Active(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	return ok && (sess.ExpiresAt == nil || s.now().Before(*sess.ExpiresAt))
}

func (s *Store) Revoke(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[id]; !ok {
		return false, nil
	}
	sess := s.sessions[id]
	delete(s.sessions, id)
	if err := s.persistLocked(); err != nil {
		s.sessions[id] = sess
		return false, err
	}
	return true, nil
}

func (s *Store) List() []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Session, 0, len(s.sessions))
	for _, x := range s.sessions {
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Store) persistLocked() error {
	list := make([]Session, 0, len(s.sessions))
	for _, x := range s.sessions {
		list = append(list, x)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".sessions-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}
