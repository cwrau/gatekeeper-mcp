package signer

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
