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
