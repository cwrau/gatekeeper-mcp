package sshagent

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh/agent"

	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

const stubPinentry = `#!/bin/sh
printf '%s\n' "${PINENTRY_USER_DATA-unset}" >>"$0.log"
echo "OK ready"
while read -r cmd rest; do
  case "$cmd" in
    GETPIN) if [ -e "$0.cancel" ]; then echo "ERR 83886179 canceled"; else echo "D secret"; echo OK; fi ;;
    BYE) echo OK; exit 0 ;;
    *) echo OK ;;
  esac
done
`

func TestARealGPGAgentPassesTheTagToThePinentry(t *testing.T) {
	for _, p := range []string{"gpg", "gpg-agent", "gpgconf", "gpg-connect-agent"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skipf("%s is not installed", p)
		}
	}
	home, err := os.MkdirTemp("", "gk-gpg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	stub := filepath.Join(home, "pinentry-stub")
	write := func(path, content string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(stub, stubPinentry, 0o700)
	write(filepath.Join(home, "gpg-agent.conf"), "pinentry-program "+stub+"\ndisable-scdaemon\nenable-ssh-support\nallow-loopback-pinentry\n", 0o600)
	env := []string{"HOME=" + home, "GNUPGHOME=" + home, "PATH=" + os.Getenv("PATH")}
	run := func(name string, args ...string) string {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Env = env
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s %v: %v", name, args, err)
		}
		return string(out)
	}
	t.Cleanup(func() {
		cmd := exec.Command("gpgconf", "--kill", "gpg-agent")
		cmd.Env = env
		_ = cmd.Run()
	})
	run("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "secret", "--quick-gen-key", "test@example.com", "ed25519", "auth", "never")
	grip := ""
	for l := range strings.Lines(run("gpg", "--batch", "--with-colons", "--with-keygrip", "--list-secret-keys")) {
		if f := strings.Split(l, ":"); f[0] == "grp" && len(f) > 9 {
			grip = f[9]
		}
	}
	write(filepath.Join(home, "sshcontrol"), grip+" 0\n", 0o600)
	run("gpgconf", "--kill", "gpg-agent")
	run("gpg-connect-agent", "/bye")
	sock := strings.TrimSpace(run("gpgconf", "--list-dirs", "agent-ssh-socket"))

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	keys, err := agent.NewClient(conn).List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys %v %v", keys, err)
	}
	data := authData("session-1", "git", keys[0])
	msg := appendString([]byte{msgSignRequest}, keys[0].Marshal())
	msg = append(appendString(msg, data), 0, 0, 0, 0)

	svc := New(Options{Upstream: sock, Handles: pinunlock.NewHandles()})
	defer svc.Stop()
	const handle = "00112233445566778899aabbccddeeff"
	write(stub+".cancel", "", 0o600)
	resp, err := svc.tagged(handle, msg)
	if err != nil || signed(resp) {
		t.Fatalf("a canceled prompt must fail: %x %v", resp, err)
	}
	if err := os.Remove(stub + ".cancel"); err != nil {
		t.Fatal(err)
	}
	if resp, err = svc.tagged(handle, msg); err != nil || !signed(resp) {
		t.Fatalf("answer %x %v", resp, err)
	}
	run("gpgconf", "--reload", "gpg-agent")
	if resp, err = svc.forward(msg, dialogTimeout); err != nil || !signed(resp) {
		t.Fatalf("untagged answer %x %v", resp, err)
	}
	log, err := os.ReadFile(stub + ".log")
	if err != nil {
		t.Fatal(err)
	}
	tag := "gatekeeper:" + handle + "\n"
	if string(log) != tag+tag+"unset\n" {
		t.Fatalf("the pinentry saw %q", log)
	}
}
