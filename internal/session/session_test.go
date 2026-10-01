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
	ok, err := s.Revoke(sess.ID)
	if !ok || err != nil {
		t.Fatal("revoke failed:", err)
	}
	ok, err = s.Revoke(sess.ID)
	if ok || err != nil {
		t.Fatal("revoke not-found should return (false, nil)")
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

func TestRevokePersisted(t *testing.T) {
	s, p := newStore(t)
	sess, tok, _ := s.Register("a", "", pm, 0)
	ok, err := s.Revoke(sess.ID)
	if !ok || err != nil {
		t.Fatal("revoke failed:", err)
	}
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.Lookup(tok); ok {
		t.Fatal("revoked token found after reopen")
	}
}

func TestTokenNotStoredInPlaintextEnhanced(t *testing.T) {
	s, p := newStore(t)
	sess, tok, err := s.Register("a", "", pm, 0)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), tok) {
		t.Fatal("plaintext token on disk")
	}
	if !strings.Contains(string(data), HashToken(tok)) {
		t.Fatal("token hash not found in file")
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("perm = %v", fi.Mode().Perm())
	}

	ok, err := s.Revoke(sess.ID)
	if !ok || err != nil {
		t.Fatal("revoke failed:", err)
	}
	fi, err = os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("perm after revoke = %v", fi.Mode().Perm())
	}
}

func TestNegativeExpiresInRejected(t *testing.T) {
	s, _ := newStore(t)
	_, _, err := s.Register("a", "", pm, -1*time.Minute)
	if err == nil {
		t.Fatal("negative expiresIn accepted")
	}
}

func TestCorruptJSONFailsOpen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state", "sessions.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("{invalid json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Open(p)
	if err == nil {
		t.Fatal("corrupt JSON did not fail Open")
	}
}

func TestRegisterRollbackOnPersistFailure(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping: running as root")
	}
	p := filepath.Join(t.TempDir(), "state", "sessions.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(p)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}()

	_, _, err = s.Register("a", "", pm, 0)
	if err == nil {
		t.Fatal("register should have failed with read-only dir")
	}

	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	list := s.List()
	if len(list) > 0 {
		t.Fatal("register did not roll back on persist failure")
	}
}

func TestRevokeErrorKeepsSessionValid(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping: running as root")
	}
	p := filepath.Join(t.TempDir(), "state", "sessions.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	sess, tok, _ := s.Register("a", "", pm, 0)

	dir := filepath.Dir(p)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}()

	ok, err := s.Revoke(sess.ID)
	if ok || err == nil {
		t.Fatal("revoke should return (false, err) on persist failure")
	}

	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	if _, ok := s.Lookup(tok); !ok {
		t.Fatal("session should still be valid in memory after revoke failure")
	}
}

func TestActive(t *testing.T) {
	s, _ := newStore(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	forever, _, err := s.Register("a", "", pm, 0)
	if err != nil {
		t.Fatal(err)
	}
	short, _, err := s.Register("b", "", pm, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Active(forever.ID) || !s.Active(short.ID) {
		t.Fatal("fresh sessions inactive")
	}
	if s.Active("") || s.Active("nope") {
		t.Fatal("unknown session active")
	}
	s.now = func() time.Time { return now.Add(time.Minute) }
	if s.Active(short.ID) || !s.Active(forever.ID) {
		t.Fatal("expiry not applied")
	}
	if ok, err := s.Revoke(forever.ID); !ok || err != nil {
		t.Fatalf("Revoke = %v, %v", ok, err)
	}
	if s.Active(forever.ID) {
		t.Fatal("revoked session active")
	}
}
