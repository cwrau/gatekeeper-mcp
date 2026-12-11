package session

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestWebUserIDIsStable(t *testing.T) {
	s, p := newStore(t)
	a, err := s.WebUserID()
	if err != nil || len(a) != 32 {
		t.Fatalf("id %x, err %v", a, err)
	}
	b, err := s.WebUserID()
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("second id differs: %x %v", b, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	c, err := s2.WebUserID()
	if err != nil || !bytes.Equal(a, c) {
		t.Fatalf("id after reopen differs: %x %v", c, err)
	}
}

func TestWebCredentialLifecycle(t *testing.T) {
	s, _ := newStore(t)
	cred := WebCredential{Name: "yubikey", ID: []byte{1, 2, 3}, Credential: []byte(`{"x":1}`), AAGUID: []byte{9}, BackupEligible: true}
	if err := s.AddWebCredential(cred); err != nil {
		t.Fatal(err)
	}
	if err := s.AddWebCredential(WebCredential{Name: "yubikey", ID: []byte{4}, Credential: []byte("{}")}); !errors.Is(err, ErrWebCredentialExists) {
		t.Fatalf("duplicate name: %v", err)
	}
	if err := s.AddWebCredential(WebCredential{Name: "phone", ID: []byte{1, 2, 3}, Credential: []byte("{}")}); !errors.Is(err, ErrWebCredentialExists) {
		t.Fatalf("duplicate credential id: %v", err)
	}
	if err := s.AddWebCredential(WebCredential{Name: "Bad Name", ID: []byte{5}, Credential: []byte("{}")}); err == nil {
		t.Fatal("invalid name accepted")
	}
	if taken, err := s.WebCredentialNameTaken("yubikey"); err != nil || !taken {
		t.Fatalf("taken %v %v", taken, err)
	}
	used := time.Unix(1700000000, 0)
	if err := s.UpdateWebCredential([]byte{1, 2, 3}, []byte(`{"x":2}`), used); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateWebCredential([]byte{7}, []byte(`{}`), used); !errors.Is(err, ErrNoWebCredential) {
		t.Fatalf("update of unknown: %v", err)
	}
	list, err := s.WebCredentials()
	if err != nil || len(list) != 1 {
		t.Fatalf("list %+v %v", list, err)
	}
	if got := list[0]; got.Name != "yubikey" || string(got.Credential) != `{"x":2}` || !got.BackupEligible || !got.LastUsedAt.Equal(used) {
		t.Fatalf("stored %+v", got)
	}
	if ok, err := s.RevokeWebCredential("yubikey"); err != nil || !ok {
		t.Fatalf("revoke %v %v", ok, err)
	}
	if ok, err := s.RevokeWebCredential("yubikey"); err != nil || ok {
		t.Fatalf("second revoke %v %v", ok, err)
	}
	if list, err := s.WebCredentials(); err != nil || len(list) != 0 {
		t.Fatalf("after revoke %+v %v", list, err)
	}
}
