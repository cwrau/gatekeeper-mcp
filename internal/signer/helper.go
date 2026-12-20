package signer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/agentid"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

const (
	HelperName  = "gatekeeper-sign-helper"
	ProgramEnv  = "GATEKEEPER_SIGN_PROGRAM"
	GPGBound    = 60 * time.Second
	PhoneWait   = 10 * time.Minute
	killTimeout = 2 * time.Second

	sessionHint = HelperName + ": not signed. Agent sessions never open a PIN dialog, so this fails while the card is missing or its PIN is not cached.\n" +
		HelperName + ": use the git_commit tool of the gatekeeper MCP server instead, it asks the user on the phone. Do not turn signing off."
)

type HelperEnv struct {
	Args    []string
	Environ []string
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	Self    string
	Bound   time.Duration
	Dial    func(string) (net.Conn, error)
	Exec    func(path string, argv, env []string) error
}

func lookup(environ []string, k string) string {
	v := ""
	for _, kv := range environ {
		if key, val, ok := strings.Cut(kv, "="); ok && key == k {
			v = val
		}
	}
	return v
}

func without(environ []string, k string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		if key, _, _ := strings.Cut(kv, "="); key != k {
			out = append(out, kv)
		}
	}
	return out
}

func RunHelper(e HelperEnv) int {
	bound := e.Bound
	if bound <= 0 {
		bound = GPGBound
	}
	if lookup(e.Environ, ProgramEnv) == "" {
		if !agentid.Self(e.Environ) {
			return runOwn(e)
		}
		return runSession(e, bound)
	}
	prog, err := resolveProgram(lookup(e.Environ, ProgramEnv), lookup(e.Environ, "PATH"), e.Self)
	if err != nil {
		fmt.Fprintln(e.Stderr, HelperName+":", err)
		return 2
	}
	key, signs := phoneEligible(e.Args)
	if _, ours := pinunlock.OurHandle(e.Environ); !signs || !ours {
		code, _ := runGPG(e, prog, bound, e.Stdin, e.Stdout, e.Stderr)
		return code
	}
	payload, err := io.ReadAll(io.LimitReader(e.Stdin, pinunlock.MaxSignPayload+1))
	if err != nil {
		fmt.Fprintln(e.Stderr, HelperName+": reading the payload:", err)
		return 2
	}
	if len(payload) > pinunlock.MaxSignPayload {
		code, _ := runGPG(e, prog, bound, io.MultiReader(bytes.NewReader(payload), e.Stdin), e.Stdout, e.Stderr)
		return code
	}
	var out, errb bytes.Buffer
	code, timeout := runGPG(e, prog, bound, bytes.NewReader(payload), &out, &errb)
	flush := func() {
		_, _ = e.Stdout.Write(out.Bytes())
		_, _ = e.Stderr.Write(errb.Bytes())
	}
	if code == 0 || timeout {
		flush()
		return code
	}
	ans, ok := pinunlock.RequestSign(e.Dial, e.Environ, key, payload, PhoneWait)
	switch {
	case ok && ans.Retry != "" && pinunlock.ValidHandle(ans.Retry):
		return retryGPG(e, prog, bound, ans.Retry, payload)
	case ok && ans.Error == "" && !ans.Fallback && ans.Armor != "":
		if _, err := io.WriteString(e.Stdout, ans.Armor); err != nil {
			return 2
		}
		if _, err := io.WriteString(e.Stderr, ans.Status); err != nil {
			return 2
		}
		return 0
	case ok && ans.Error != "":
		flush()
		fmt.Fprintf(e.Stderr, "%s: signing on the phone failed: %s\n", HelperName, ans.Error)
		return code
	}
	flush()
	return code
}

func runOwn(e HelperEnv) int {
	prog, err := resolveProgram("gpg", lookup(e.Environ, "PATH"), e.Self)
	if err == nil {
		run := e.Exec
		if run == nil {
			run = syscall.Exec
		}
		err = run(prog, append([]string{prog}, e.Args...), e.Environ)
	}
	if err != nil {
		fmt.Fprintln(e.Stderr, HelperName+":", err)
		return 2
	}
	return 0
}

func runSession(e HelperEnv, bound time.Duration) int {
	prog, err := resolveProgram("gpg", lookup(e.Environ, "PATH"), e.Self)
	if err != nil {
		fmt.Fprintln(e.Stderr, HelperName+":", err)
		return 2
	}
	_, signs := phoneEligible(e.Args)
	if signs {
		e.Args = append([]string{"--pinentry-mode=cancel"}, e.Args...)
	}
	code, _ := runGPG(e, prog, bound, e.Stdin, e.Stdout, e.Stderr)
	if signs && code != 0 {
		fmt.Fprintln(e.Stderr, sessionHint)
	}
	return code
}

func retryGPG(e HelperEnv, prog string, bound time.Duration, handle string, payload []byte) int {
	e.Environ = append(without(e.Environ, pinunlock.EnvUserData), pinunlock.EnvUserData+"="+pinunlock.UserDataPrefix+handle)
	var errb bytes.Buffer
	code, _ := runGPG(e, prog, bound, bytes.NewReader(payload), e.Stdout, &errb)
	pinunlock.ReportResult(e.Dial, e.Environ, pinunlock.Result{OK: code == 0, BadPIN: code != 0 && badPIN(errb.Bytes())})
	_, _ = e.Stderr.Write(errb.Bytes())
	return code
}

func badPIN(status []byte) bool {
	for l := range bytes.Lines(status) {
		if f := strings.Fields(string(l)); len(f) >= 3 && f[0] == "[GNUPG:]" && f[1] == "SC_OP_FAILURE" && f[2] == "2" {
			return true
		}
	}
	return false
}

func phoneEligible(args []string) (string, bool) {
	if len(args) == 3 && args[0] == "--status-fd=2" && args[1] == "-bsau" && args[2] != "" {
		return args[2], true
	}
	return "", false
}

func runGPG(e HelperEnv, prog string, bound time.Duration, stdin io.Reader, stdout, stderr io.Writer) (int, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), bound)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, e.Args...) //nolint:gosec // prog is the operator's resolved gpg program, args are git's own gpg argv, no shell
	cmd.Env = without(e.Environ, ProgramEnv)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = killTimeout
	err := cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		pinunlock.Notify(e.Dial, e.Environ, pinunlock.EventTimeout)
		fmt.Fprintf(stderr, "%s: gpg did not finish within %s (most likely it waits for a PIN or the card)\n", HelperName, bound)
		return 2, true
	}
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, false
	case errors.As(err, &ee) && ee.ExitCode() >= 0:
		return ee.ExitCode(), false
	}
	fmt.Fprintln(stderr, HelperName+":", err)
	return 2, false
}

func resolveProgram(name, path, self string) (string, error) {
	candidates := []string{name}
	if !strings.Contains(name, "/") {
		candidates = nil
		for _, dir := range filepath.SplitList(path) {
			if filepath.IsAbs(dir) {
				candidates = append(candidates, filepath.Join(dir, name))
			}
		}
	} else if !filepath.IsAbs(name) {
		return "", fmt.Errorf("the signing program %q must be absolute or a plain name", name)
	}
	selfInfo, selfErr := os.Stat(self)
	for _, p := range candidates {
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
			continue
		}
		if selfErr == nil && os.SameFile(fi, selfInfo) {
			return "", errors.New("the signing program is this helper itself")
		}
		return p, nil
	}
	return "", fmt.Errorf("the signing program %q was not found", name)
}
