package session

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestDeviceLifecycle(t *testing.T) {
	s, p := newStore(t)
	push := DevicePush{Endpoint: "https://push.example.com/up1", P256DH: bytes.Repeat([]byte{4}, 65), Auth: bytes.Repeat([]byte{7}, 16)}
	if err := s.AddDevice(Device{Name: "phone", PubKey: []byte("key-1"), ConfirmKey: []byte("confirm-1"), Push: push}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddDevice(Device{Name: "phone", PubKey: []byte("key-2")}); !errors.Is(err, ErrDeviceExists) {
		t.Fatalf("duplicate name: %v", err)
	}
	if err := s.AddDevice(Device{Name: "tablet", PubKey: []byte("key-1")}); !errors.Is(err, ErrDeviceKeyInUse) {
		t.Fatalf("duplicate key: %v", err)
	}
	if err := s.AddDevice(Device{Name: "tablet", PubKey: []byte("confirm-1")}); !errors.Is(err, ErrDeviceKeyInUse) {
		t.Fatalf("confirm key reused as request key: %v", err)
	}
	if err := s.AddDevice(Device{Name: "Bad Name", PubKey: []byte("key-3")}); !errors.Is(err, ErrHostName) {
		t.Fatalf("bad name: %v", err)
	}
	if err := s.AddDevice(Device{Name: "empty"}); err == nil {
		t.Fatal("empty key accepted")
	}
	d, ok := s.Device("phone")
	if !ok || !bytes.Equal(d.PubKey, []byte("key-1")) || !bytes.Equal(d.ConfirmKey, []byte("confirm-1")) || d.Push.Endpoint != push.Endpoint || !bytes.Equal(d.Push.P256DH, push.P256DH) || !bytes.Equal(d.Push.Auth, push.Auth) || d.Revoked() {
		t.Fatalf("device %+v %v", d, ok)
	}
	if d.EnrolledAt.IsZero() || !d.LastSeen.IsZero() {
		t.Fatalf("times %+v", d)
	}
	seen := time.Unix(1700000000, 0)
	s.TouchDevice("phone", seen)
	next := DevicePush{Endpoint: "https://push.example.com/up2", P256DH: bytes.Repeat([]byte{5}, 65), Auth: bytes.Repeat([]byte{8}, 16)}
	if err := s.SetDevicePush("phone", next); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDevicePush("nobody", next); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("push for unknown: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	d, ok = s.Device("phone")
	if !ok || !d.LastSeen.Equal(seen) || d.Push.Endpoint != next.Endpoint {
		t.Fatalf("after reopen %+v %v", d, ok)
	}
	if ok, err := s.RevokeDevice("phone"); err != nil || !ok {
		t.Fatalf("revoke %v %v", ok, err)
	}
	if ok, err := s.RevokeDevice("phone"); err != nil || ok {
		t.Fatalf("second revoke %v %v", ok, err)
	}
	d, ok = s.Device("phone")
	if !ok || !d.Revoked() || d.Push.Endpoint != "" {
		t.Fatalf("revoked device %+v", d)
	}
	if err := s.SetDevicePush("phone", next); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("push for revoked: %v", err)
	}
	if err := s.AddDevice(Device{Name: "phone", PubKey: []byte("key-1")}); !errors.Is(err, ErrDeviceKeyInUse) {
		t.Fatalf("revoked key reused: %v", err)
	}
	if err := s.AddDevice(Device{Name: "phone", PubKey: []byte("key-9")}); err != nil {
		t.Fatalf("re-add after revoke: %v", err)
	}
	if err := s.AddDevice(Device{Name: "tablet", PubKey: []byte("key-1")}); !errors.Is(err, ErrDeviceKeyInUse) {
		t.Fatalf("key of a replaced revoked device reused: %v", err)
	}
	if err := s.AddDevice(Device{Name: "tablet", PubKey: []byte("confirm-1")}); !errors.Is(err, ErrDeviceKeyInUse) {
		t.Fatalf("confirm key of a replaced revoked device reused: %v", err)
	}
	if n, err := s.DeviceNameTaken("phone"); err != nil || !n {
		t.Fatalf("taken %v %v", n, err)
	}
	list, err := s.Devices()
	if err != nil || len(list) != 1 || list[0].Name != "phone" || list[0].Revoked() {
		t.Fatalf("list %+v", list)
	}
}

func TestDeviceMigrationFromV6(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.db.Exec(`DROP TABLE devices`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP TABLE device_keys_used`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE meta SET value = '6' WHERE key = 'schema_version'`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(s.db); err != nil {
		t.Fatal(err)
	}
	if err := s.AddDevice(Device{Name: "phone", PubKey: []byte("k")}); err != nil {
		t.Fatal(err)
	}
}

func TestDropDevicePushOnlyDropsTheGivenEndpoint(t *testing.T) {
	s, _ := newStore(t)
	push := DevicePush{Endpoint: "https://push.example.com/up1", P256DH: bytes.Repeat([]byte{4}, 65), Auth: bytes.Repeat([]byte{7}, 16)}
	if err := s.AddDevice(Device{Name: "phone", PubKey: []byte("key-1"), Push: push}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.DropDevicePush("phone", "https://push.example.com/other"); err != nil || ok {
		t.Fatalf("drop of another endpoint: %v %v", ok, err)
	}
	if d, _ := s.Device("phone"); d.Push.Endpoint != push.Endpoint {
		t.Fatalf("endpoint changed: %+v", d.Push)
	}
	if ok, err := s.DropDevicePush("phone", push.Endpoint); err != nil || !ok {
		t.Fatalf("drop: %v %v", ok, err)
	}
	if d, _ := s.Device("phone"); d.Push.Endpoint != "" || d.Push.P256DH != nil || d.Push.Auth != nil {
		t.Fatalf("endpoint kept: %+v", d.Push)
	}
}
