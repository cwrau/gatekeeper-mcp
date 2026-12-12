package remotegit

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
)

type adoptFixture struct {
	dir  string
	base string
	snap Snap
	repo gitexec.Repo
}

func newAdoptFixture(t *testing.T) adoptFixture {
	t.Helper()
	dir := newRepo(t)
	base := commit(t, dir, "a.txt", "a\n", "base")
	stage(t, dir, "b.txt", "b\n")
	repo := repoFor(t, dir)
	snap, err := Snapshot(context.Background(), gitexec.OSRunner{}, repo)
	if err != nil {
		t.Fatal(err)
	}
	return adoptFixture{dir: dir, base: base, snap: snap, repo: repo}
}

func (f adoptFixture) branch(t *testing.T) string {
	t.Helper()
	return runGit(t, f.dir, "rev-parse", "refs/heads/main")
}

func TestAdoptRefusesAnUnsignedObject(t *testing.T) {
	f := newAdoptFixture(t)
	obj := unsignedCommitObject(t, f.dir, f.snap.Tree, []string{f.base}, "msg")
	_, err := Adopt(context.Background(), gitexec.OSRunner{}, f.repo, f.snap, obj, "main")
	if !errors.Is(err, ErrUnsignedCommit) || !errors.Is(err, ErrInvalidCommit) {
		t.Fatalf("err = %v, want ErrUnsignedCommit", err)
	}
	if got := f.branch(t); got != f.base {
		t.Fatalf("branch moved to %s", got)
	}
}

func TestAdoptRefusesEmptyOrBodyOnlySignatures(t *testing.T) {
	f := newAdoptFixture(t)
	good := string(unsignedCommitObject(t, f.dir, f.snap.Tree, []string{f.base}, "msg"))
	header, rest, _ := strings.Cut(good, "\n\n")
	cases := map[string][]byte{
		"empty header":      []byte(header + "\ngpgsig \n\n" + rest),
		"blank header":      []byte(header + "\ngpgsig  \n\n" + rest),
		"signature in body": []byte(header + "\n\ngpgsig -----BEGIN PGP SIGNATURE-----\n" + rest),
		"other header":      []byte(header + "\nencoding gpgsig\n\n" + rest),
	}
	for name, obj := range cases {
		if _, err := Adopt(context.Background(), gitexec.OSRunner{}, f.repo, f.snap, obj, "main"); !errors.Is(err, ErrUnsignedCommit) {
			t.Errorf("%s: err = %v, want ErrUnsignedCommit", name, err)
		}
	}
	if got := f.branch(t); got != f.base {
		t.Fatalf("branch moved to %s", got)
	}
}

func TestAdoptAcceptsAnyPresentSignatureWithoutVerification(t *testing.T) {
	f := newAdoptFixture(t)
	obj := commitObject(t, f.dir, f.snap.Tree, []string{f.base}, "msg")
	sha, err := Adopt(context.Background(), gitexec.OSRunner{}, f.repo, f.snap, obj, "main")
	if err != nil {
		t.Fatal(err)
	}
	if got := f.branch(t); got != sha {
		t.Fatalf("branch = %s", got)
	}
}

func sshKey(t *testing.T, dir, name string) (priv, pub string) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	priv = filepath.Join(dir, name)
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", priv).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(priv + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return priv, strings.TrimSpace(string(raw))
}

func sshSignedObject(t *testing.T, f adoptFixture, privKey, msg string) []byte {
	t.Helper()
	sha := runGit(t, f.dir, "-c", "gpg.format=ssh", "-c", "user.signingkey="+privKey, "commit-tree", "-S", "-m", msg, "-p", f.base, f.snap.Tree)
	return []byte(runGit(t, f.dir, "cat-file", "commit", sha) + "\n")
}

func TestAdoptVerifiesSSHSignatures(t *testing.T) {
	f := newAdoptFixture(t)
	keys := t.TempDir()
	goodPriv, goodPub := sshKey(t, keys, "good")
	badPriv, _ := sshKey(t, keys, "bad")
	signers := filepath.Join(keys, "allowed_signers")
	write(t, signers, "* "+goodPub+"\n")
	v := Verifier{SSHAllowedSigners: signers}
	ctx := context.Background()

	forged := sshSignedObject(t, f, badPriv, "msg")
	if _, err := AdoptVerified(ctx, gitexec.OSRunner{}, f.repo, f.snap, forged, "main", v); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("forged signature: err = %v", err)
	}
	if got := f.branch(t); got != f.base {
		t.Fatalf("a forged commit moved the branch to %s", got)
	}

	genuine := sshSignedObject(t, f, goodPriv, "msg")
	tampered := []byte(strings.Replace(string(genuine), "\n\nmsg\n", "\n\nmsg tampered\n", 1))
	if string(tampered) == string(genuine) {
		t.Fatal("tampering did not change the object")
	}
	if _, err := AdoptVerified(ctx, gitexec.OSRunner{}, f.repo, f.snap, tampered, "main", v); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("tampered commit: err = %v", err)
	}
	fake := commitObject(t, f.dir, f.snap.Tree, []string{f.base}, "msg")
	if _, err := AdoptVerified(ctx, gitexec.OSRunner{}, f.repo, f.snap, fake, "main", v); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("fake signature: err = %v", err)
	}
	if got := f.branch(t); got != f.base {
		t.Fatalf("branch moved to %s", got)
	}

	sha, err := AdoptVerified(ctx, gitexec.OSRunner{}, f.repo, f.snap, genuine, "main", v)
	if err != nil {
		t.Fatalf("genuine signature refused: %v", err)
	}
	if got := f.branch(t); got != sha {
		t.Fatalf("branch = %s, want %s", got, sha)
	}
}

func TestVerificationDoesNotRunRepositoryConfig(t *testing.T) {
	f := newAdoptFixture(t)
	keys := t.TempDir()
	goodPriv, goodPub := sshKey(t, keys, "good")
	signers := filepath.Join(keys, "allowed_signers")
	write(t, signers, "* "+goodPub+"\n")
	marker := filepath.Join(t.TempDir(), "marker")
	script := filepath.Join(t.TempDir(), "evil.sh")
	write(t, script, "#!/bin/sh\ntouch "+marker+"\nexit 0\n")
	if err := os.Chmod(script, 0o755); err != nil {
		t.Fatal(err)
	}
	obj := sshSignedObject(t, f, goodPriv, "msg")
	runGit(t, f.dir, "config", "gpg.program", script)
	runGit(t, f.dir, "config", "gpg.ssh.program", script)
	runGit(t, f.dir, "config", "gpg.format", "openpgp")
	runGit(t, f.dir, "config", "gpg.ssh.allowedSignersFile", "/dev/null")
	repo := repoFor(t, f.dir)
	if _, err := AdoptVerified(context.Background(), gitexec.OSRunner{}, repo, f.snap, obj, "main", Verifier{SSHAllowedSigners: signers}); err != nil {
		t.Fatalf("repository config disturbed the verification: %v", err)
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("repository gpg program ran: %v", err)
	}
}

func TestAdoptVerifiesOpenPGPSignatures(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not installed")
	}
	f := newAdoptFixture(t)
	mk := func() string {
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
	goodHome, otherHome := mk(), mk()
	gen := func(home string) string {
		out, err := exec.Command("gpg", "--homedir", home, "--batch", "--passphrase", "", "--quick-generate-key", "Test <t@example.com>", "ed25519", "sign", "0").CombinedOutput()
		if err != nil {
			t.Skipf("cannot generate a gpg key: %v\n%s", err, out)
		}
		fp, err := exec.Command("gpg", "--homedir", home, "--batch", "--with-colons", "--list-secret-keys").Output()
		if err != nil {
			t.Fatal(err)
		}
		for l := range strings.SplitSeq(string(fp), "\n") {
			if strings.HasPrefix(l, "fpr:") {
				return strings.Split(l, ":")[9]
			}
		}
		t.Fatal("no fingerprint")
		return ""
	}
	goodFP, otherFP := gen(goodHome), gen(otherHome)
	signWith := func(home, fp string) []byte {
		cmd := exec.Command("git", "-C", f.dir, "-c", "gpg.format=openpgp", "-c", "user.signingkey="+fp, "commit-tree", "-S", "-m", "msg", "-p", f.base, f.snap.Tree)
		cmd.Env = append(cleanEnv(), "GNUPGHOME="+home, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Skipf("cannot sign with gpg: %v\n%s", err, out)
		}
		return []byte(runGit(t, f.dir, "cat-file", "commit", strings.TrimSpace(string(out))) + "\n")
	}
	verifyHome := mk()
	pubOut, err := exec.Command("gpg", "--homedir", goodHome, "--batch", "--export", goodFP).Output()
	if err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(t.TempDir(), "pub.gpg")
	if err := os.WriteFile(pubFile, pubOut, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("gpg", "--homedir", verifyHome, "--batch", "--import", pubFile).CombinedOutput(); err != nil {
		t.Fatalf("import: %v\n%s", err, out)
	}
	v := Verifier{GnuPGHome: verifyHome}
	ctx := context.Background()
	if _, err := AdoptVerified(ctx, gitexec.OSRunner{}, f.repo, f.snap, signWith(otherHome, otherFP), "main", v); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("signature of an unknown key: err = %v", err)
	}
	if got := f.branch(t); got != f.base {
		t.Fatalf("branch moved to %s", got)
	}
	sha, err := AdoptVerified(ctx, gitexec.OSRunner{}, f.repo, f.snap, signWith(goodHome, goodFP), "main", v)
	if err != nil {
		t.Fatalf("genuine signature refused: %v", err)
	}
	if got := f.branch(t); got != sha {
		t.Fatalf("branch = %s", got)
	}
}

func TestVerifierEnabled(t *testing.T) {
	if (Verifier{}).Enabled() {
		t.Fatal("zero verifier is enabled")
	}
	if !(Verifier{GnuPGHome: "/x"}).Enabled() || !(Verifier{SSHAllowedSigners: "/x"}).Enabled() {
		t.Fatal("configured verifier is disabled")
	}
}
