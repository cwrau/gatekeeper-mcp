package pinunlock

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/agentid"
)

const wrapperHelperEnv = "GATEKEEPER_TEST_WRAPPER"

func TestHelperPinentryWrapper(t *testing.T) {
	if os.Getenv(wrapperHelperEnv) == "" {
		t.Skip("runs only as the pinentry of the gpg-agent test")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	os.Exit(RunWrapper(WrapperEnv{
		Environ: os.Environ(), Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Self: exe, PID: os.Getpid(),
		Exec: func(string, []string, []string) error { return os.ErrPermission },
	}))
}

func TestARealGPGAgentSignsThroughTheProxy(t *testing.T) {
	for _, p := range []string{"gpg", "gpg-agent", "gpgconf"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skipf("%s is not installed", p)
		}
	}
	home, err := os.MkdirTemp("", "gk-gpg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(home, "d.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	log := filepath.Join(home, "log")
	stub := filepath.Join(home, "real-pinentry")
	wrapper := filepath.Join(home, "wrapper")
	for path, body := range map[string]string{
		stub: "cat /proc/$PPID/comm >>" + log + "\necho OK hi\nwhile read -r l; do\n" +
			"case $l in GETPIN) echo GETPIN >>" + log + "; echo 'D secret'; echo OK;; BYE) echo OK; exit 0;; *) echo OK;; esac\ndone\n",
		wrapper: "exec '" + exe + "' -test.run='^TestHelperPinentryWrapper$' -- \"$@\"\n",
	} {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "gpg-agent.conf"), []byte("pinentry-program "+wrapper+"\ndisable-scdaemon\nallow-loopback-pinentry\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := []string{
		"HOME=" + home, "GNUPGHOME=" + home, "PATH=" + os.Getenv("PATH"), "LC_ALL=C",
		wrapperHelperEnv + "=1", agentid.Env + "=0", RealPinentry + "=" + stub, SocketEnv + "=" + socket,
	}
	run := func(name string, args ...string) {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Env, cmd.Dir = env, home
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v %s", name, args, err, out)
		}
	}
	t.Cleanup(func() {
		cmd := exec.Command("gpgconf", "--kill", "gpg-agent")
		cmd.Env = env
		_ = cmd.Run()
	})
	run("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "secret", "--quick-gen-key", "test@example.com", "ed25519", "sign", "never")
	run("gpgconf", "--kill", "gpg-agent")
	run("gpg", "--batch", "--local-user", "test@example.com", "--output", "data.sig", "--detach-sign", "gpg-agent.conf")
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(b); !strings.Contains(got, "GETPIN") || strings.Contains(got, "gpg-agent") {
		t.Fatalf("the real pinentry was not proxied: %q", got)
	}
}
