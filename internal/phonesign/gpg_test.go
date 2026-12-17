package phonesign

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

type gpgFixture struct {
	home, primary, sub string
}

func gpgCmd(t *testing.T, home string, stdin []byte, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("gpg", append([]string{"--homedir", home, "--batch"}, args...)...)
	cmd.Stdin = bytes.NewReader(stdin)
	out, err := cmd.Output()
	if err != nil {
		var stderr []byte
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			stderr = ee.Stderr
		}
		t.Fatalf("gpg %v: %v\n%s", args, err, stderr)
	}
	return out
}

func newGPGFixture(t *testing.T) gpgFixture {
	t.Helper()
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not installed")
	}
	home, err := os.MkdirTemp("", "gk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run()
		_ = os.RemoveAll(home)
	})
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	gpgCmd(t, home, nil, "--passphrase", "", "--quick-generate-key", "Test <t@example.com>", "ed25519", "cert", "0")
	var f gpgFixture
	f.home = home
	for l := range strings.SplitSeq(string(gpgCmd(t, home, nil, "--with-colons", "--list-keys")), "\n") {
		if strings.HasPrefix(l, "fpr:") {
			f.primary = strings.Split(l, ":")[9]
			break
		}
	}
	gpgCmd(t, home, nil, "--passphrase", "", "--quick-add-key", f.primary, "ed25519", "sign", "0")
	sub := false
	for l := range strings.SplitSeq(string(gpgCmd(t, home, nil, "--with-colons", "--with-subkey-fingerprint", "--list-keys")), "\n") {
		if strings.HasPrefix(l, "sub:") {
			sub = true
		}
		if sub && strings.HasPrefix(l, "fpr:") {
			f.sub = strings.Split(l, ":")[9]
			break
		}
	}
	return f
}

func (f gpgFixture) gpg(cards ...string) *GPG {
	return &GPG{Env: []string{"GNUPGHOME=" + f.home, "PATH=" + os.Getenv("PATH")}, CardKeys: func() []string { return cards }}
}

func TestGPGKeysFindsTheCardSubkeyOfTheSigningKey(t *testing.T) {
	f := newGPGFixture(t)
	g := f.gpg(f.sub)
	keys, err := g.Keys(context.Background(), f.primary)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || strings.ToUpper(hex.EncodeToString(keys[0].Fingerprint)) != f.sub || len(keys[0].Public) != 32 {
		t.Fatalf("keys %+v", keys)
	}
	if keys, err := g.Keys(context.Background(), "t@example.com"); err != nil || len(keys) != 1 {
		t.Fatalf("by email: %+v %v", keys, err)
	}
	if keys, err := f.gpg("0000000000000000000000000000000000000000").Keys(context.Background(), f.primary); err != nil || len(keys) != 0 {
		t.Fatalf("other card: %+v %v", keys, err)
	}
	if keys, err := f.gpg().Keys(context.Background(), f.primary); err != nil || len(keys) != 0 {
		t.Fatalf("no card keys: %+v %v", keys, err)
	}
	if keys, err := g.Keys(context.Background(), "nobody@example.com"); err != nil || len(keys) != 0 {
		t.Fatalf("unknown key: %+v %v", keys, err)
	}
	if keys, err := g.Keys(context.Background(), "--help"); err != nil || len(keys) != 0 {
		t.Fatalf("option-like key: %+v %v", keys, err)
	}
}

func TestGPGVerify(t *testing.T) {
	f := newGPGFixture(t)
	payload := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor T <t@example.com> 1 +0000\ncommitter T <t@example.com> 1 +0000\n\nm\n")
	armor := string(gpgCmd(t, f.home, payload, "--armor", "--detach-sign", "--pinentry-mode", "loopback", "--passphrase", "", "-u", f.sub+"!"))
	if err := f.gpg(f.sub).Verify(context.Background(), armor, payload); err != nil {
		t.Fatalf("good signature: %v", err)
	}
	if err := f.gpg(f.sub).Verify(context.Background(), armor, append(payload, 'x')); err == nil {
		t.Fatal("other payload verified")
	}
	if err := f.gpg("0000000000000000000000000000000000000000").Verify(context.Background(), armor, payload); err == nil {
		t.Fatal("signature by a key that is not a card key verified")
	}
}
