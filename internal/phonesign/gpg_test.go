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

func TestPINTriesReadsPW1FromTheCard(t *testing.T) {
	dir := t.TempDir()
	agent := dir + "/agent"
	if err := os.WriteFile(agent, []byte("#!/bin/sh\n[ \"$1\" = --no-autostart ] || exit 9\nshift\nfor c; do case $c in\n\"SCD SERIALNO\"|\"SCD GETINFO card_list\"|SCD\\ SWITCHCARD\\ *|\"SCD GETATTR SERIALNO\") echo 'S SERIALNO D2760001240103040006123456780000'; echo OK ;;\n\"SCD GETATTR CHV-STATUS\") echo 'S CHV-STATUS +1+127+127+127+2+0+3'; echo OK ;;\n/bye) exit 0 ;;\n*) exit 9 ;;\nesac; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	g := &GPG{AgentProgram: agent}
	for _, serial := range []string{"12345678", "D2760001240103040006123456780000"} {
		if n, err := g.PINTries(context.Background(), serial); err != nil || n != 2 {
			t.Fatalf("%s: tries %d %v", serial, n, err)
		}
	}
	for _, serial := range []string{"87654321", ""} {
		if _, err := g.PINTries(context.Background(), serial); err == nil {
			t.Fatalf("other card %q accepted", serial)
		}
	}
	for _, out := range []string{"OK\n", "S CHV-STATUS +1+127+127\n", "S CHV-STATUS +1+127+127+127+x+0+3\n", "S CHV-STATUS +1+127+127+127+-1+0+3\n", "ERR 100663406 Card removed\n"} {
		if n, err := parseCHVStatus(out); err == nil {
			t.Errorf("%q parsed as %d", out, n)
		}
	}
	if n, err := parseCHVStatus("S PROGRESS x\nS CHV-STATUS 1+127+127+127+0+0+3\nOK\n"); err != nil || n != 0 {
		t.Errorf("no leading plus: %d %v", n, err)
	}
	if _, err := (&GPG{AgentProgram: dir + "/missing"}).PINTries(context.Background(), "12345678"); err == nil {
		t.Error("missing program")
	}
}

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

const twoCardsAgent = `#!/bin/sh
[ "$1" = --no-autostart ] || exit 9
shift
a=D2760001240103040006111111110000
b=D2760001240103040006222222220000
cur=$b
for c; do
	case $c in
	"SCD SERIALNO") echo "S SERIALNO $cur"; echo OK ;;
	"SCD GETINFO card_list") echo "S SERIALNO $a"; echo "S SERIALNO $b"; echo OK ;;
	"SCD SWITCHCARD $a") cur=$a; echo "S SERIALNO $cur"; echo OK ;;
	"SCD SWITCHCARD $b") cur=$b; echo "S SERIALNO $cur"; echo OK ;;
	"SCD GETATTR SERIALNO") echo "S SERIALNO $cur"; echo OK ;;
	"SCD GETATTR CHV-STATUS") if [ $cur = $a ]; then echo "S CHV-STATUS +1+127+127+127+2+0+3"; else echo "S CHV-STATUS +1+127+127+127+3+0+3"; fi; echo OK ;;
	/bye) exit 0 ;;
	*) exit 9 ;;
	esac
done
`

func TestPINTriesReadsTheCardThatAskedNotTheCurrentOne(t *testing.T) {
	agent := t.TempDir() + "/agent"
	if err := os.WriteFile(agent, []byte(twoCardsAgent), 0o700); err != nil {
		t.Fatal(err)
	}
	g := &GPG{AgentProgram: agent}
	for serial, want := range map[string]int{"11111111": 2, "22222222": 3, "D2760001240103040006111111110000": 2} {
		if n, err := g.PINTries(context.Background(), serial); err != nil || n != want {
			t.Errorf("%s: tries %d, %v; want %d", serial, n, err, want)
		}
	}
	if _, err := g.PINTries(context.Background(), "33333333"); err == nil {
		t.Error("a card that is not plugged in")
	}
}
