package signer

import (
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

	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

const (
	HelperName  = "gatekeeper-sign-helper"
	ProgramEnv  = "GATEKEEPER_SIGN_PROGRAM"
	GPGBound    = 60 * time.Second
	killTimeout = 2 * time.Second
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
	prog, err := resolveProgram(lookup(e.Environ, ProgramEnv), lookup(e.Environ, "PATH"), e.Self)
	if err != nil {
		fmt.Fprintln(e.Stderr, HelperName+":", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), bound)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, e.Args...)
	cmd.Env = without(e.Environ, ProgramEnv)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = e.Stdin, e.Stdout, e.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = killTimeout
	err = cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		pinunlock.Notify(e.Dial, e.Environ, pinunlock.EventTimeout)
		fmt.Fprintf(e.Stderr, "%s: gpg did not finish within %s (most likely it waits for a PIN or the card)\n", HelperName, bound)
		return 2
	}
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee) && ee.ExitCode() >= 0:
		return ee.ExitCode()
	}
	fmt.Fprintln(e.Stderr, HelperName+":", err)
	return 2
}

func resolveProgram(name, path, self string) (string, error) {
	if name == "" {
		return "", errors.New(ProgramEnv + " is not set; this helper only runs under gatekeeper")
	}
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
