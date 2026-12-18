package cli

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/devices"
)

func (f *fakeClient) DeviceAdd(name string) (devices.Enrollment, error) {
	f.calls = append(f.calls, "device-add "+name)
	return devices.Enrollment{Name: name, Origin: "https://gate.example.com", Token: strings.Repeat("ab", 32), ServerKeySHA256: strings.Repeat("cd", 32), ExpiresAt: time.Unix(1700000000, 0).UTC()}, f.err
}

func (f *fakeClient) Devices() ([]devices.View, error) {
	f.calls = append(f.calls, "device-list")
	return []devices.View{{Name: "phone", KeySHA256: "aa"}}, f.err
}

func (f *fakeClient) DeviceRevoke(name string) error {
	f.calls = append(f.calls, "device-revoke "+name)
	return f.err
}

func (f *fakeClient) DevicePINKeyRotate() (devices.PINKeyView, error) {
	f.calls = append(f.calls, "device-rotate-pin-key")
	return devices.PINKeyView{PINKey: "a2V5", PINKeySHA256: "bb"}, f.err
}

func TestDeviceRotatePINKeyAsks(t *testing.T) {
	h := newHarness()
	if got := h.run("device", "rotate-pin-key"); got != ExitError || len(h.client.calls) != 0 {
		t.Fatalf("without terminal: %d %q", got, h.client.calls)
	}
	h = newHarness()
	h.tty, h.stdin = true, "n\n"
	if got := h.run("device", "rotate-pin-key"); got != ExitError || len(h.client.calls) != 0 {
		t.Fatalf("declined: %d %q", got, h.client.calls)
	}
	h = newHarness()
	h.tty, h.stdin = true, "y\n"
	if got := h.run("device", "rotate-pin-key"); got != ExitOK || !reflect.DeepEqual(h.client.calls, []string{"device-rotate-pin-key"}) || !strings.Contains(h.stdout.String(), `"pin_key_sha256": "bb"`) {
		t.Fatalf("rotate: %d %q %q", got, h.client.calls, h.stdout.String())
	}
	h = newHarness()
	if got := h.run("device", "rotate-pin-key", "-yes"); got != ExitOK || !reflect.DeepEqual(h.client.calls, []string{"device-rotate-pin-key"}) {
		t.Fatalf("-yes: %d %q", got, h.client.calls)
	}
	if got := newHarness().run("device", "rotate-pin-key", "extra"); got != ExitUsage {
		t.Fatalf("extra arg: %d", got)
	}
}

func TestDeviceAddNeedsATerminalAndPrintsAQRCode(t *testing.T) {
	h := newHarness()
	if got := h.run("device", "add", "phone"); got != ExitError || !strings.Contains(h.stderr.String(), "terminal") || len(h.client.calls) != 0 {
		t.Fatalf("exit %d calls %q stderr %q", got, h.client.calls, h.stderr.String())
	}
	h = newHarness()
	h.tty = true
	if got := h.run("device", "add", "Bad Name"); got != ExitUsage {
		t.Fatalf("bad name: %d", got)
	}
	h = newHarness()
	h.tty = true
	if got := h.run("device", "add", "phone"); got != ExitOK || !reflect.DeepEqual(h.client.calls, []string{"device-add phone"}) {
		t.Fatalf("exit %d calls %q stderr %q", got, h.client.calls, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "▀") || !strings.Contains(h.stderr.String(), "█") {
		t.Fatalf("no QR code on stderr: %q", h.stderr.String())
	}
	var out devices.Enrollment
	decodeStdout(t, h, &out)
	if out.Token != strings.Repeat("ab", 32) || out.Origin != "https://gate.example.com" {
		t.Fatalf("stdout %+v", out)
	}
	b, _ := json.Marshal(DeviceQR{V: 1, Origin: out.Origin, Name: "phone", Token: out.Token, ServerKeySHA256: out.ServerKeySHA256})
	if len(b) > 300 {
		t.Fatalf("QR payload too long: %d", len(b))
	}
	var code string
	for line := range strings.SplitSeq(h.stderr.String(), "\n") {
		if strings.HasPrefix(line, "gk1:") {
			code = line
		}
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, "gk1:"))
	if code == "" || err != nil || string(raw) != string(b) {
		t.Fatalf("typed code %q decodes to %q (%v), want the QR payload %s", code, raw, err, b)
	}
}

func TestDeviceListAndRevoke(t *testing.T) {
	h := newHarness()
	if got := h.run("device", "list"); got != ExitOK || !strings.Contains(h.stdout.String(), `"key_sha256": "aa"`) {
		t.Fatalf("list: %d %q", got, h.stdout.String())
	}
	h = newHarness()
	if got := h.run("device", "revoke", "phone"); got != ExitError || reflect.DeepEqual(h.client.calls, []string{"device-list", "device-revoke phone"}) {
		t.Fatalf("revoke without terminal: %d %q", got, h.client.calls)
	}
	h = newHarness()
	h.tty, h.stdin = true, "y\n"
	if got := h.run("device", "revoke", "phone"); got != ExitOK || !reflect.DeepEqual(h.client.calls, []string{"device-list", "device-revoke phone"}) {
		t.Fatalf("revoke: %d %q %q", got, h.client.calls, h.stderr.String())
	}
	h = newHarness()
	if got := h.run("device", "revoke", "-yes", "phone"); got != ExitOK || !reflect.DeepEqual(h.client.calls, []string{"device-list", "device-revoke phone"}) {
		t.Fatalf("revoke -yes: %d %q", got, h.client.calls)
	}
	h = newHarness()
	if got := h.run("device", "revoke", "-yes", "tablet"); got != ExitError {
		t.Fatalf("unknown: %d", got)
	}
}

func TestQRCodeIsSquare(t *testing.T) {
	var b strings.Builder
	if err := writeQR(&b, `{"v":1}`); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	w := len([]rune(lines[0]))
	for _, l := range lines {
		if len([]rune(l)) != w {
			t.Fatalf("ragged QR output")
		}
	}
	if w < 2*len(lines)-2 || w > 2*len(lines)+1 {
		t.Fatalf("%d columns for %d lines", w, len(lines))
	}
}
