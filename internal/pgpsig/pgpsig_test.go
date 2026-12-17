package pgpsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	cardPayload = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"author W0a Spike <w0a@example.com> 1797465600 +0000\n" +
		"committer W0a Spike <w0a@example.com> 1797465600 +0000\n\n" +
		"w0a: phone-signed test commit\n"
	cardFpr    = "3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7"
	cardPub    = "b1ae2f3cbcc58f73298745da5b3055af648f569903a1d850484c824b2ba9e682"
	cardDigest = "ff7fabed86577fcc1acefee6eb2e5ecc3eb12b5e9fc53fd7e224499bd892b0467c6abc30d5b436bd2ff2402491285e93a1010bd12fce4dc2754f6073ce94ab83"
	cardSig    = "0754dd92e001782d42a24d0583c46793c9c351ce8c97984b240a9221600dd767f98e76716a01488af766b0c5315514cbc7fdc27d8a5726d3ac1ab78f4d01260c"
	cardTime   = 1797545729
	cardArmor  = "-----BEGIN PGP SIGNATURE-----\n\n" +
		"wnUEABYKAB0WIQQ2F+V6pLfNNjepPc2A7Jmn+bG79wUCayRfAQAKCRCA7Jmn+bG7\n" +
		"9/9/APsHVN2S4AF4LUKiTQWDxGeTycNRzoyXmEskCpIhYA3XZwEA+Y52cWoBSIr3\n" +
		"ZrDFMVUUy8f9wn2KVybTrBq3j00BJgw=\n" +
		"=/erv\n" +
		"-----END PGP SIGNATURE-----\n"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCardSignatureFromThePhoneSpike(t *testing.T) {
	fpr := unhex(t, cardFpr)
	h, err := Hashed(fpr, time.Unix(cardTime, 0))
	if err != nil {
		t.Fatal(err)
	}
	d := Digest([]byte(cardPayload), h)
	if got := hex.EncodeToString(d); got != cardDigest {
		t.Fatalf("digest = %s", got)
	}
	key := Key{Fingerprint: fpr, Public: unhex(t, cardPub)}
	sig := unhex(t, cardSig)
	armor, err := Assemble(key, h, []byte(cardPayload), sig)
	if err != nil {
		t.Fatal(err)
	}
	if armor != cardArmor {
		t.Fatalf("armor =\n%s", armor)
	}
	sig[10] ^= 1
	if _, err := Assemble(key, h, []byte(cardPayload), sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered signature: err = %v", err)
	}
	if _, err := Assemble(key, h, []byte(cardPayload+"x"), unhex(t, cardSig)); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("other payload: err = %v", err)
	}
}

func TestSignedCommitMatchesTheIDGitComputed(t *testing.T) {
	obj, err := SignedCommit([]byte(cardPayload), cardArmor)
	if err != nil {
		t.Fatal(err)
	}
	if got := CommitID(obj); got != "4d9df2446ce202b8091d906aaed6ac0f6d7ed370" {
		t.Fatalf("commit id = %s\n%s", got, obj)
	}
	if _, err := SignedCommit([]byte("tree x\n"), cardArmor); err == nil {
		t.Fatal("payload without a message separator accepted")
	}
}

func TestStatusLine(t *testing.T) {
	got := StatusLine(unhex(t, cardFpr), time.Unix(cardTime, 0))
	want := "[GNUPG:] SIG_CREATED D 22 10 00 1797545729 3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7\n"
	if got != want {
		t.Fatalf("status = %q", got)
	}
}

func TestHashedRefusesBadInput(t *testing.T) {
	if _, err := Hashed(make([]byte, 19), time.Unix(1, 0)); err == nil {
		t.Fatal("short fingerprint accepted")
	}
	if _, err := Hashed(make([]byte, 20), time.Unix(0, 0)); err == nil {
		t.Fatal("zero time accepted")
	}
}

func TestAssembleRefusesBadShapes(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	fpr := bytes.Repeat([]byte{7}, 20)
	h, _ := Hashed(fpr, time.Unix(cardTime, 0))
	d := Digest([]byte("p"), h)
	good := ed25519.Sign(priv, d)
	for name, k := range map[string]Key{
		"short fingerprint": {Fingerprint: fpr[:19], Public: pub},
		"short key":         {Fingerprint: fpr, Public: pub[:31]},
	} {
		if _, err := Assemble(k, h, []byte("p"), good); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	other := bytes.Repeat([]byte{8}, 20)
	h2, _ := Hashed(other, time.Unix(cardTime, 0))
	if _, err := Assemble(Key{Fingerprint: fpr, Public: pub}, h2, []byte("p"), ed25519.Sign(priv, Digest([]byte("p"), h2))); err == nil {
		t.Error("hashed part for another key accepted")
	}
	if _, err := Assemble(Key{Fingerprint: fpr, Public: pub}, h, []byte("p"), good[:63]); !errors.Is(err, ErrBadSignature) {
		t.Errorf("short signature: err = %v", err)
	}
}

func TestMPIStripsLeadingZeros(t *testing.T) {
	cases := []struct {
		in   []byte
		want string
	}{
		{[]byte{0x00, 0x00, 0x01}, "000101"},
		{[]byte{0x80, 0x00}, "00108000"},
		{[]byte{0x00, 0x7f, 0xff}, "000f7fff"},
		{[]byte{0x00}, "0000"},
	}
	for _, c := range cases {
		if got := hex.EncodeToString(mpi(c.in)); got != c.want {
			t.Errorf("mpi(%x) = %s, want %s", c.in, got, c.want)
		}
	}
}

func gpgHome(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not installed")
	}
	d, err := os.MkdirTemp("", "gk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("gpgconf", "--homedir", d, "--kill", "all").Run()
		_ = os.RemoveAll(d)
	})
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func gpgRun(t *testing.T, home string, stdin []byte, args ...string) []byte {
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

func subkeyFingerprint(t *testing.T, home string) string {
	t.Helper()
	out := gpgRun(t, home, nil, "--with-colons", "--with-subkey-fingerprint", "--list-keys")
	sub := false
	for l := range strings.SplitSeq(string(out), "\n") {
		switch {
		case strings.HasPrefix(l, "sub:"):
			sub = true
		case strings.HasPrefix(l, "fpr:") && sub:
			return strings.Split(l, ":")[9]
		}
	}
	t.Fatal("no subkey fingerprint")
	return ""
}

func secretSeed(t *testing.T, exported []byte, fpr []byte) ed25519.PrivateKey {
	t.Helper()
	pkts, err := packets(exported)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pkts {
		if p.tag != 5 && p.tag != 7 {
			continue
		}
		pubLen := 1 + 4 + 1 + 1 + 9 + 2 + 33
		if len(p.body) < pubLen+1+2+32 || p.body[pubLen] != 0 {
			continue
		}
		if !bytes.Equal(fingerprint(p.body[:pubLen]), fpr) {
			continue
		}
		m := p.body[pubLen+1:]
		bits := int(m[0])<<8 | int(m[1])
		raw := m[2 : 2+(bits+7)/8]
		seed := make([]byte, 32)
		copy(seed[32-len(raw):], raw)
		return ed25519.NewKeyFromSeed(seed)
	}
	t.Fatal("no unprotected secret key for the fingerprint")
	return nil
}

func TestGPGAndGitAcceptAssembledSignatures(t *testing.T) {
	home := gpgHome(t)
	gpgRun(t, home, nil, "--passphrase", "", "--quick-generate-key", "Test <t@example.com>", "ed25519", "cert", "0")
	primary := strings.Split(strings.Split(string(gpgRun(t, home, nil, "--with-colons", "--list-keys")), "fpr:")[1], ":")[8]
	gpgRun(t, home, nil, "--passphrase", "", "--quick-add-key", primary, "ed25519", "sign", "0")
	fprHex := subkeyFingerprint(t, home)
	fpr := unhex(t, fprHex)
	pubExport := gpgRun(t, home, nil, "--export", primary)
	key, err := FindKey(pubExport, fpr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FindKey(pubExport, bytes.Repeat([]byte{1}, 20)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown fingerprint: err = %v", err)
	}
	priv := secretSeed(t, gpgRun(t, home, nil, "--pinentry-mode", "loopback", "--passphrase", "", "--export-secret-subkeys", fprHex+"!"), fpr)
	if !bytes.Equal(priv.Public().(ed25519.PublicKey), key.Public) {
		t.Fatal("parsed public key does not match the secret key")
	}

	verifyHome := gpgHome(t)
	gpgRun(t, verifyHome, pubExport, "--import")
	dir := t.TempDir()
	payloadFile := filepath.Join(dir, "payload")
	sigFile := filepath.Join(dir, "sig.asc")
	payload := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor T <t@example.com> 1797465600 +0000\ncommitter T <t@example.com> 1797465600 +0000\n\nmsg\n")
	h, err := Hashed(fpr, time.Now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	armor, err := Assemble(key, h, payload, ed25519.Sign(priv, Digest(payload, h)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(payloadFile, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigFile, []byte(armor), 0o600); err != nil {
		t.Fatal(err)
	}
	status := string(gpgRun(t, verifyHome, nil, "--status-fd", "1", "--verify", sigFile, payloadFile))
	if !strings.Contains(status, "[GNUPG:] VALIDSIG "+fprHex+" ") {
		t.Fatalf("gpg status:\n%s", status)
	}

	repo := filepath.Join(dir, "repo")
	git := func(stdin []byte, args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), "GNUPGHOME="+verifyHome, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		cmd.Stdin = bytes.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("git", "init", "-q", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	git(nil, "hash-object", "-t", "tree", "-w", "--stdin")
	head, body, _ := strings.Cut(string(payload), "\n\n")
	signed := head + "\ngpgsig " + strings.ReplaceAll(strings.TrimSuffix(armor, "\n"), "\n", "\n ") + "\n\n" + body
	sha := git([]byte(signed), "hash-object", "-t", "commit", "-w", "--stdin")
	git(nil, "verify-commit", sha)
}

func TestFindKeyIgnoresOtherPackets(t *testing.T) {
	if _, err := FindKey([]byte{0xff}, make([]byte, 20)); err == nil {
		t.Fatal("garbage accepted")
	}
	if _, err := FindKey(nil, make([]byte, 20)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty export: err = %v", err)
	}
}
