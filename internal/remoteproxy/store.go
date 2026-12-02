package remoteproxy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

var ErrNoSession = errors.New("no such session")

type Session struct {
	ID        string             `json:"id"`
	Label     string             `json:"label"`
	PathMap   []session.PathPair `json:"path_map"`
	RemoteID  string             `json:"remote_id"`
	TokenHash string             `json:"token_hash"`
	CreatedAt time.Time          `json:"created_at"`
	ExpiresAt *time.Time         `json:"expires_at,omitempty"`
	Upstreams []string           `json:"upstreams,omitempty"`
}

type sessionsFile struct {
	Sessions []Session `json:"sessions"`
}

type Store struct {
	dir string
	Now func() time.Time
	mu  sync.Mutex
}

func OpenStore(dir string) *Store { return &Store{dir: dir} }

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func NewID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Store) load() ([]Session, error) {
	path := filepath.Join(s.dir, SessionsFile)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err := checkPrivate(path); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f sessionsFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, errors.New("sessions file is corrupt")
	}
	return f.Sessions, nil
}

func (s *Store) save(list []Session) error {
	if err := ensureDir(s.dir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(sessionsFile{Sessions: list}, "", "  ")
	if err != nil {
		return err
	}
	return writeReplace(s.dir, SessionsFile, append(data, '\n'))
}

const lockFile = ".lock"

func (s *Store) lockExclusive() (func(), error) {
	if err := ensureDir(s.dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(s.dir, lockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

func (s *Store) Add(sess Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lockExclusive()
	if err != nil {
		return err
	}
	defer unlock()
	list, err := s.load()
	if err != nil {
		return err
	}
	for _, e := range list {
		if e.ID == sess.ID || e.TokenHash == sess.TokenHash {
			return errors.New("duplicate session")
		}
	}
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = s.now()
	}
	return s.save(append(list, sess))
}

func (s *Store) Remove(id string) (Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lockExclusive()
	if err != nil {
		return Session{}, err
	}
	defer unlock()
	list, err := s.load()
	if err != nil {
		return Session{}, err
	}
	for i, e := range list {
		if e.ID == id {
			if err := s.save(append(list[:i:i], list[i+1:]...)); err != nil {
				return Session{}, err
			}
			return e, nil
		}
	}
	return Session{}, ErrNoSession
}

func (s *Store) List() ([]Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

func (s *Store) Lookup(token string) (Session, bool) {
	if token == "" || len(token) > 256 {
		return Session{}, false
	}
	list, err := s.List()
	if err != nil {
		return Session{}, false
	}
	want := HashToken(token)
	for _, e := range list {
		if e.TokenHash != want {
			continue
		}
		if e.ExpiresAt != nil && !s.now().Before(*e.ExpiresAt) {
			return Session{}, false
		}
		return e, true
	}
	return Session{}, false
}

func (s *Store) Roots() []string {
	list, err := s.List()
	if err != nil {
		return nil
	}
	var roots []string
	for _, e := range list {
		for _, p := range e.PathMap {
			roots = append(roots, p.Host)
		}
	}
	return roots
}

// Update changes the session with the given id under the store lock. fn returns the new value;
// ErrNoSession when there is none.
func (s *Store) Update(id string, fn func(Session) (Session, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lockExclusive()
	if err != nil {
		return err
	}
	defer unlock()
	list, err := s.load()
	if err != nil {
		return err
	}
	for i, e := range list {
		if e.ID == id {
			upd, err := fn(e)
			if err != nil {
				return err
			}
			upd.ID, upd.TokenHash, upd.CreatedAt = e.ID, e.TokenHash, e.CreatedAt
			list[i] = upd
			return s.save(list)
		}
	}
	return ErrNoSession
}
