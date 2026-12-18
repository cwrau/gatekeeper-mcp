package session

import (
	"path/filepath"
	"testing"
)

func TestPINSealKeyPersistsAndRotates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	k1, err := s.PINSealKey()
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := s.PINSealKey(); !again.Equal(k1) {
		t.Fatal("key changed without rotation")
	}
	srv, _ := s.ServerKey()
	if len(k1.Bytes()) != 32 || string(k1.Bytes()) == string(srv.Seed()) {
		t.Fatal("PIN key must be its own X25519 key")
	}
	_ = s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	k2, err := s.PINSealKey()
	if err != nil || !k2.Equal(k1) {
		t.Fatalf("not persisted: %v", err)
	}
	k3, err := s.RotatePINSealKey()
	if err != nil || k3.Equal(k1) {
		t.Fatalf("rotate: %v", err)
	}
	if k4, _ := s.PINSealKey(); !k4.Equal(k3) {
		t.Fatal("rotated key not used")
	}
}
