package admin

import (
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/devices"
	"github.com/cwrau/gatekeeper-mcp/internal/pinremote"
)

type fakeDevices struct {
	created, revoked []string
	err              error
	rotateErr        error
	rotated          int
}

func (f *fakeDevices) CreateEnrollment(name string) (devices.Enrollment, error) {
	if f.err != nil {
		return devices.Enrollment{}, f.err
	}
	f.created = append(f.created, name)
	return devices.Enrollment{Name: name, Origin: "https://gate.example.com", Token: "t", ServerKeySHA256: "ff", ExpiresAt: time.Unix(1700000000, 0)}, nil
}

func (f *fakeDevices) Devices() ([]devices.View, error) {
	return []devices.View{{Name: "phone", KeySHA256: "aa"}}, nil
}

func (f *fakeDevices) Revoke(name string) (bool, error) {
	if name != "phone" {
		return false, nil
	}
	f.revoked = append(f.revoked, name)
	return true, nil
}

func (f *fakeDevices) RotatePINKey() (devices.PINKeyView, error) {
	if f.rotateErr != nil {
		return devices.PINKeyView{}, f.rotateErr
	}
	f.rotated++
	return devices.PINKeyView{PINKey: "a2V5", PINKeySHA256: "bb"}, nil
}

func TestDevicePINKeyRotate(t *testing.T) {
	store, _ := openStore(t)
	fd := &fakeDevices{}
	srv := httptest.NewServer((&API{Sessions: store, Devices: fd}).Handler())
	t.Cleanup(srv.Close)
	c := &Client{Base: srv.URL, HTTP: srv.Client()}
	v, err := c.DevicePINKeyRotate()
	if err != nil || v.PINKey != "a2V5" || v.PINKeySHA256 != "bb" || fd.rotated != 1 {
		t.Fatalf("%+v %v", v, err)
	}
	var ae *Error
	fd.rotateErr = pinremote.ErrNotApplicable
	if _, err := c.DevicePINKeyRotate(); !errors.As(err, &ae) || ae.Status != 409 {
		t.Fatalf("not set up: %v", err)
	}
	fd.rotateErr = errors.New("db gone")
	if _, err := c.DevicePINKeyRotate(); !errors.As(err, &ae) || ae.Status != 500 {
		t.Fatalf("store error: %v", err)
	}
	none := httptest.NewServer((&API{Sessions: store}).Handler())
	t.Cleanup(none.Close)
	if _, err := (&Client{Base: none.URL, HTTP: none.Client()}).DevicePINKeyRotate(); !errors.As(err, &ae) || ae.Status != 409 {
		t.Fatalf("without devices: %v", err)
	}
}

func TestDeviceAdminRoutes(t *testing.T) {
	store, _ := openStore(t)
	fd := &fakeDevices{}
	srv := httptest.NewServer((&API{Sessions: store, Devices: fd}).Handler())
	t.Cleanup(srv.Close)
	c := &Client{Base: srv.URL, HTTP: srv.Client()}
	e, err := c.DeviceAdd("phone")
	if err != nil || e.Token != "t" || e.Origin != "https://gate.example.com" || len(fd.created) != 1 {
		t.Fatalf("%+v %v", e, err)
	}
	if _, err := c.DeviceAdd("Bad Name"); err == nil {
		t.Fatal("bad name accepted")
	}
	list, err := c.Devices()
	if err != nil || len(list) != 1 || list[0].Name != "phone" {
		t.Fatalf("%+v %v", list, err)
	}
	if err := c.DeviceRevoke("phone"); err != nil || len(fd.revoked) != 1 {
		t.Fatalf("revoke %v", err)
	}
	var ae *Error
	if err := c.DeviceRevoke("tablet"); !errors.As(err, &ae) || ae.Status != 404 {
		t.Fatalf("unknown: %v", err)
	}
	fd.err = devices.ErrNameTaken
	if _, err := c.DeviceAdd("phone"); !errors.As(err, &ae) || ae.Status != 409 {
		t.Fatalf("taken: %v", err)
	}
	none := httptest.NewServer((&API{Sessions: store}).Handler())
	t.Cleanup(none.Close)
	nc := &Client{Base: none.URL, HTTP: none.Client()}
	if _, err := nc.DeviceAdd("phone"); !errors.As(err, &ae) || ae.Status != 409 {
		t.Fatalf("without devices: %v", err)
	}
	if l, err := nc.Devices(); err != nil || len(l) != 0 {
		t.Fatalf("%v %v", l, err)
	}
}
