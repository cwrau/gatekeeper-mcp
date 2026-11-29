package session

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
)

func TestServerKeyGeneratedOnceAndStable(t *testing.T) {
	s, p := newStore(t)
	k1, err := s.ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(k1) != ed25519.PrivateKeySize {
		t.Fatalf("key length %d", len(k1))
	}
	k2, err := s.ServerKey()
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("second call differs: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	k3, err := s2.ServerKey()
	if err != nil || !bytes.Equal(k1, k3) {
		t.Fatalf("key not persisted: %v", err)
	}
}

func TestServerKeyFingerprint(t *testing.T) {
	s, _ := newStore(t)
	k, err := s.ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	fp, err := s.ServerKeyFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if want := hostauth.Fingerprint(k.Public().(ed25519.PublicKey)); fp != want {
		t.Fatalf("fingerprint %q, want %q", fp, want)
	}
}

func TestServerKeyDiffersPerStore(t *testing.T) {
	a, _ := newStore(t)
	b, _ := newStore(t)
	ka, _ := a.ServerKey()
	kb, _ := b.ServerKey()
	if bytes.Equal(ka, kb) {
		t.Fatal("two stores share a server key")
	}
}

func TestServerKeyCorruptRowIsAnError(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.db.Exec(`INSERT INTO meta (key, value) VALUES ('server_key', 'not-base64!')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ServerKey(); err == nil {
		t.Fatal("corrupt server key accepted")
	}
}
