package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "state", "sessions.json")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	return s, p
}

var pm = []PathPair{{Container: "/workspace", Host: "/home/u/proj"}}

func TestRegisterLookup(t *testing.T) {
	s, _ := newStore(t)
	sess, tok, err := s.Register("a", "default", pm, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s.Lookup(tok)
	if !ok || got.ID != sess.ID || got.Label != "a" {
		t.Fatalf("lookup failed: %+v %v", got, ok)
	}
	if _, ok := s.Lookup(tok + "x"); ok {
		t.Fatal("wrong token accepted")
	}
	if _, ok := s.Lookup(""); ok {
		t.Fatal("empty token accepted")
	}
}

func TestTokenNotStoredInPlaintext(t *testing.T) {
	s, p := newStore(t)
	_, tok, _ := s.Register("a", "", pm, 0)
	data, _ := os.ReadFile(p)
	if strings.Contains(string(data), tok) {
		t.Fatal("plaintext token on disk")
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("perm = %v", fi.Mode().Perm())
	}
}

func TestRevokeAndPersistence(t *testing.T) {
	s, p := newStore(t)
	sess, tok, _ := s.Register("a", "", pm, 0)
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.Lookup(tok); !ok {
		t.Fatal("not persisted")
	}
	if !s.Revoke(sess.ID) || s.Revoke(sess.ID) {
		t.Fatal("revoke semantics wrong")
	}
	if _, ok := s.Lookup(tok); ok {
		t.Fatal("revoked token accepted")
	}
}

func TestExpiry(t *testing.T) {
	s, _ := newStore(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	_, tok, _ := s.Register("a", "", pm, time.Minute)
	if _, ok := s.Lookup(tok); !ok {
		t.Fatal("fresh token rejected")
	}
	s.now = func() time.Time { return now.Add(2 * time.Minute) }
	if _, ok := s.Lookup(tok); ok {
		t.Fatal("expired token accepted")
	}
}

func TestRegisterValidation(t *testing.T) {
	s, _ := newStore(t)
	if _, _, err := s.Register("", "", pm, 0); err == nil {
		t.Fatal("empty label accepted")
	}
	if _, _, err := s.Register("a", "", nil, 0); err == nil {
		t.Fatal("empty path map accepted")
	}
	if _, _, err := s.Register("a", "", []PathPair{{Container: "rel", Host: "/x"}}, 0); err == nil {
		t.Fatal("relative container path accepted")
	}
	if _, _, err := s.Register("a", "", []PathPair{{Container: "/w", Host: "rel"}}, 0); err == nil {
		t.Fatal("relative host path accepted")
	}
}
