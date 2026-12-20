package signer

import (
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/agentid"
)

func script(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHelperPassesArgsAndStreamsAndExitCode(t *testing.T) {
	dir := t.TempDir()
	script(t, dir, "fakegpg", `echo "args:$*"; cat; echo "env:$`+ProgramEnv+`" >&2; exit 3`)
	var out, errb bytes.Buffer
	code := RunHelper(HelperEnv{
		Args: []string{"--status-fd=2", "-bsau", "KEY"}, Environ: []string{"PATH=" + dir + ":/usr/bin:/bin", ProgramEnv + "=fakegpg"},
		Stdin: strings.NewReader("payload"), Stdout: &out, Stderr: &errb, Self: "/nonexistent",
	})
	if code != 3 || out.String() != "args:--status-fd=2 -bsau KEY\npayload" || errb.String() != "env:\n" {
		t.Fatalf("code %d out %q err %q", code, out.String(), errb.String())
	}
}

func TestHelperStopsGPGAtTheBoundAndReportsATimeout(t *testing.T) {
	dir := t.TempDir()
	gpg := script(t, dir, "hanginggpg", "exec cat")
	stdin, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close(); _ = stdin.Close() }()
	var dialed []string
	dial := func(s string) (net.Conn, error) {
		dialed = append(dialed, s)
		c1, c2 := net.Pipe()
		go func() {
			b := make([]byte, 512)
			n, _ := c2.Read(b)
			dialed = append(dialed, string(b[:n]))
			_, _ = c2.Write([]byte("{}\n"))
			_ = c2.Close()
		}()
		return c1, nil
	}
	h := strings.Repeat("ab", 16)
	var errb bytes.Buffer
	start := time.Now()
	code := RunHelper(HelperEnv{
		Environ: []string{ProgramEnv + "=" + gpg, "PINENTRY_USER_DATA=gatekeeper:" + h, "XDG_RUNTIME_DIR=/run/x"},
		Stdin:   stdin, Stdout: io.Discard, Stderr: &errb, Self: "/nonexistent", Bound: 200 * time.Millisecond, Dial: dial,
	})
	if code != 2 || time.Since(start) > 5*time.Second || !strings.Contains(errb.String(), "did not finish") {
		t.Fatalf("code %d err %q", code, errb.String())
	}
	if len(dialed) != 2 || dialed[0] != "/run/x/gatekeeper/pinentry.sock" || !strings.Contains(dialed[1], `"event":"timeout"`) || !strings.Contains(dialed[1], h) {
		t.Fatalf("dialed %q", dialed)
	}
}

func TestSessionHelperOnlyChangesSigning(t *testing.T) {
	dir := t.TempDir()
	script(t, dir, "gpg", `echo "args:$*"; cat; exit "${RC:-0}"`)
	for _, c := range []struct {
		name, rc, out string
		args          []string
		hint          bool
	}{
		{"signed", "0", "args:--pinentry-mode=cancel --status-fd=2 -bsau KEY\npayload", []string{"--status-fd=2", "-bsau", "KEY"}, false},
		{"not signed", "2", "args:--pinentry-mode=cancel --status-fd=2 -bsau KEY\npayload", []string{"--status-fd=2", "-bsau", "KEY"}, true},
		{"verify fails", "1", "args:--status-fd=1 --verify sig -\npayload", []string{"--status-fd=1", "--verify", "sig", "-"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			code := RunHelper(HelperEnv{
				Args: c.args, Environ: []string{"PATH=" + dir + ":/usr/bin:/bin", "RC=" + c.rc, agentid.Env + "=1"},
				Stdin: strings.NewReader("payload"), Stdout: &out, Stderr: &errb, Self: "/nonexistent",
			})
			if strconv.Itoa(code) != c.rc || out.String() != c.out || strings.Contains(errb.String(), "git_commit") != c.hint {
				t.Fatalf("code %d out %q err %q", code, out.String(), errb.String())
			}
		})
	}
}

func TestYourOwnGitRunsGPGUnchanged(t *testing.T) {
	dir := t.TempDir()
	gpg := script(t, dir, "gpg", "exit 0")
	env := []string{"PATH=" + dir, agentid.Env + "=0", "CLAUDECODE=1"}
	var path string
	var argv, got []string
	code := RunHelper(HelperEnv{
		Args: []string{"--status-fd=2", "-bsau", "KEY"}, Environ: env, Stderr: io.Discard, Self: "/nonexistent",
		Exec: func(p string, a, e []string) error { path, argv, got = p, a, e; return nil },
	})
	if code != 0 || path != gpg || !slices.Equal(argv, []string{gpg, "--status-fd=2", "-bsau", "KEY"}) || !slices.Equal(got, env) {
		t.Fatalf("code %d path %q argv %q env %q", code, path, argv, got)
	}
}

const helperModeEnv = "GK_SIGNER_TEST_HELPER"

func TestMain(m *testing.M) {
	if os.Getenv(helperModeEnv) == "1" {
		os.Exit(RunHelper(HelperEnv{Args: os.Args[1:], Environ: os.Environ(), Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Self: os.Args[0]}))
	}
	os.Exit(m.Run())
}

func TestAPlainCommitInASessionFailsWithoutADialog(t *testing.T) {
	for _, p := range []string{"git", "gpg", "gpg-agent", "gpgconf"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skipf("%s is not installed", p)
		}
	}
	home, err := os.MkdirTemp("", "gk-gpg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	dialogs := filepath.Join(home, "dialogs")
	stub := script(t, home, "pinentry-stub", "echo opened >>"+dialogs+"; exit 1")
	if err := os.WriteFile(filepath.Join(home, "gpg-agent.conf"), []byte("pinentry-program "+stub+"\ndisable-scdaemon\nallow-loopback-pinentry\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env := []string{
		"HOME=" + home, "GNUPGHOME=" + home, "PATH=" + os.Getenv("PATH"), "LC_ALL=C", "GIT_CONFIG_NOSYSTEM=1", helperModeEnv + "=1",
		agentid.Env + "=1",
	}
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[gpg]\n\tprogram = "+exe+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(name string, args ...string) (string, error) {
		cmd := exec.Command(name, args...)
		cmd.Env, cmd.Dir = env, home
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	must := func(name string, args ...string) {
		t.Helper()
		if out, err := run(name, args...); err != nil {
			t.Fatalf("%s %v: %v %s", name, args, err, out)
		}
	}
	t.Cleanup(func() { _, _ = run("gpgconf", "--kill", "gpg-agent") })
	must("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "secret", "--quick-gen-key", "test@example.com", "ed25519", "sign", "never")
	must("gpgconf", "--kill", "gpg-agent")
	must("git", "init", "-q", "repo")
	commit := []string{"-C", "repo", "-c", "user.name=T", "-c", "user.email=test@example.com", "-c", "user.signingkey=test@example.com", "commit", "-q", "-S", "--allow-empty", "-m", "x"}
	out, err := run("git", commit...)
	if err == nil || !strings.Contains(out, "git_commit tool of the gatekeeper MCP server") {
		t.Fatalf("locked key: %v %s", err, out)
	}
	if _, err := os.Stat(dialogs); !os.IsNotExist(err) {
		t.Fatalf("a PIN dialog was opened: %v", err)
	}
	session := env
	env = append(slices.Clone(env), agentid.Env+"=0")
	if out, err := run("git", commit...); err == nil || strings.Contains(out, "gatekeeper MCP server") {
		t.Fatalf("your own commit with a cancelled dialog: %v %s", err, out)
	}
	if _, err := os.Stat(dialogs); err != nil {
		t.Fatalf("your own commit opened no PIN dialog: %v", err)
	}
	env = session
	if err := os.WriteFile(filepath.Join(home, "data"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	must("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "secret", "-bsa", "data")
	must("git", commit...)
	must("git", "-C", "repo", "verify-commit", "HEAD")
}

func TestHelperRefusesToRunWithoutAProgramOrItself(t *testing.T) {
	dir := t.TempDir()
	self := script(t, dir, "gpg", "exit 0")
	for name, env := range map[string][]string{
		"unset":    {"PATH=" + dir},
		"itself":   {"PATH=" + dir, ProgramEnv + "=gpg"},
		"relative": {ProgramEnv + "=bin/gpg"},
		"missing":  {"PATH=" + dir, ProgramEnv + "=gpg2"},
	} {
		var errb bytes.Buffer
		if code := RunHelper(HelperEnv{Environ: env, Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: &errb, Self: self}); code != 2 {
			t.Errorf("%s: code %d", name, code)
		}
	}
}

func signDial(t *testing.T, answer string, got *[]string) func(string) (net.Conn, error) {
	t.Helper()
	return func(string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			buf := make([]byte, 0, 1<<16)
			b := make([]byte, 4096)
			for {
				n, err := c2.Read(b)
				buf = append(buf, b[:n]...)
				if err != nil || bytes.IndexByte(buf, '\n') >= 0 {
					break
				}
			}
			*got = append(*got, string(buf))
			_, _ = c2.Write([]byte(answer + "\n"))
			_ = c2.Close()
		}()
		return c1, nil
	}
}

func phoneEnv(dir, gpg string) []string {
	return []string{"PATH=" + dir + ":/usr/bin:/bin", ProgramEnv + "=" + gpg, "PINENTRY_USER_DATA=gatekeeper:" + strings.Repeat("ab", 16), "XDG_RUNTIME_DIR=/run/x"}
}

func TestHelperSignsOnThePhoneWhenGPGFails(t *testing.T) {
	dir := t.TempDir()
	gpg := script(t, dir, "failgpg", `cat >/dev/null; echo "[GNUPG:] FAILURE sign 1" >&2; exit 2`)
	var got []string
	var out, errb bytes.Buffer
	code := RunHelper(HelperEnv{
		Args: []string{"--status-fd=2", "-bsau", "KEY"}, Environ: phoneEnv(dir, gpg),
		Stdin: strings.NewReader("tree x\n\nmsg\n"), Stdout: &out, Stderr: &errb, Self: "/nonexistent",
		Dial: signDial(t, `{"armor":"ARMOR\n","status":"[GNUPG:] SIG_CREATED D\n"}`, &got),
	})
	if code != 0 || out.String() != "ARMOR\n" || errb.String() != "[GNUPG:] SIG_CREATED D\n" {
		t.Fatalf("code %d out %q err %q", code, out.String(), errb.String())
	}
	if len(got) != 1 || !strings.Contains(got[0], `"event":"sign"`) || !strings.Contains(got[0], `"key":"KEY"`) {
		t.Fatalf("asked %q", got)
	}
}

func TestHelperKeepsGPGOutputOnFallbackAndPhoneErrors(t *testing.T) {
	dir := t.TempDir()
	gpg := script(t, dir, "failgpg", `cat >/dev/null; echo out; echo "[GNUPG:] FAILURE sign 1" >&2; exit 2`)
	for name, tc := range map[string]struct{ answer, wantErr string }{
		"fallback":    {`{"fallback":true}`, "[GNUPG:] FAILURE sign 1\n"},
		"phone error": {`{"error":"the phone did not sign in time"}`, "[GNUPG:] FAILURE sign 1\n" + HelperName + ": signing on the phone failed: the phone did not sign in time\n"},
		"no answer":   {`not json`, "[GNUPG:] FAILURE sign 1\n"},
	} {
		var got []string
		var out, errb bytes.Buffer
		code := RunHelper(HelperEnv{
			Args: []string{"--status-fd=2", "-bsau", "KEY"}, Environ: phoneEnv(dir, gpg),
			Stdin: strings.NewReader("tree x\n\nmsg\n"), Stdout: &out, Stderr: &errb, Self: "/nonexistent",
			Dial: signDial(t, tc.answer, &got),
		})
		if code != 2 || out.String() != "out\n" || errb.String() != tc.wantErr {
			t.Errorf("%s: code %d out %q err %q", name, code, out.String(), errb.String())
		}
	}
}

func TestHelperSuccessDoesNotAskThePhone(t *testing.T) {
	dir := t.TempDir()
	gpg := script(t, dir, "okgpg", `cat; echo "[GNUPG:] SIG_CREATED" >&2`)
	var got []string
	var out, errb bytes.Buffer
	code := RunHelper(HelperEnv{
		Args: []string{"--status-fd=2", "-bsau", "KEY"}, Environ: phoneEnv(dir, gpg),
		Stdin: strings.NewReader("payload"), Stdout: &out, Stderr: &errb, Self: "/nonexistent",
		Dial: signDial(t, `{}`, &got),
	})
	if code != 0 || out.String() != "payload" || errb.String() != "[GNUPG:] SIG_CREATED\n" || len(got) != 0 {
		t.Fatalf("code %d out %q err %q asked %q", code, out.String(), errb.String(), got)
	}
}

func TestHelperRetriesGPGWithThePhonePINAndReportsTheResult(t *testing.T) {
	dir := t.TempDir()
	retry := strings.Repeat("cd", 16)
	for name, tc := range map[string]struct {
		second   string
		code     int
		out, res string
	}{
		"unlocked":  {`cat >/dev/null; echo SIG; echo "[GNUPG:] SIG_CREATED D" >&2; exit 0`, 0, "SIG\n", `"result":{"ok":true}`},
		"bad pin":   {`cat >/dev/null; echo "[GNUPG:] SC_OP_FAILURE 2" >&2; exit 2`, 2, "", `"result":{"bad_pin":true}`},
		"other err": {`cat >/dev/null; echo "[GNUPG:] SC_OP_FAILURE 1" >&2; exit 2`, 2, "", `"result":{}`},
	} {
		gpg := script(t, dir, "gpg-"+strings.ReplaceAll(name, " ", "-"), `if [ "$PINENTRY_USER_DATA" = "gatekeeper:`+retry+`" ]; then `+tc.second+`; fi; cat >/dev/null; echo first >&2; exit 2`)
		var got []string
		dial := func(s string) (net.Conn, error) {
			answer := `{}`
			if len(got) == 0 {
				answer = `{"retry":"` + retry + `"}`
			}
			return signDial(t, answer, &got)(s)
		}
		var out, errb bytes.Buffer
		code := RunHelper(HelperEnv{
			Args: []string{"--status-fd=2", "-bsau", "KEY"}, Environ: phoneEnv(dir, gpg),
			Stdin: strings.NewReader("tree x\n\nmsg\n"), Stdout: &out, Stderr: &errb, Self: "/nonexistent", Dial: dial,
		})
		if code != tc.code || out.String() != tc.out || strings.Contains(errb.String(), "first") {
			t.Errorf("%s: code %d out %q err %q", name, code, out.String(), errb.String())
		}
		if len(got) != 2 || !strings.Contains(got[0], `"event":"sign"`) || !strings.Contains(got[1], `"event":"result"`) || !strings.Contains(got[1], retry) || !strings.Contains(got[1], tc.res) {
			t.Errorf("%s: asked %q", name, got)
		}
	}
}
