package browserrelay

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	HelperName      = "gatekeeper-browser-open"
	SocketEnv       = "GATEKEEPER_BROWSER_SOCKET"
	SavedDisplay    = "GATEKEEPER_BROWSER_DISPLAY"
	SavedWayland    = "GATEKEEPER_BROWSER_WAYLAND_DISPLAY"
	SavedDesktop    = "GATEKEEPER_BROWSER_DESKTOP"
	dialTimeout     = 2 * time.Second
	answerTimeout   = 10 * time.Second
	envBrowser      = "BROWSER"
	envDesktop      = "XDG_CURRENT_DESKTOP"
	envOverrideDE   = "XDG_UTILS_OVERRIDE_DE"
	envDisplay      = "DISPLAY"
	envWayland      = "WAYLAND_DISPLAY"
	genericDesktop  = "X-Generic"
	genericOverride = "generic"
)

type HelperEnv struct {
	Args    []string
	Environ []string
	Stderr  io.Writer
	Run     func(path string, args, env []string) int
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

func DefaultSocket(environ []string) string {
	if s := lookup(environ, SocketEnv); s != "" {
		return s
	}
	if d := lookup(environ, "XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "gatekeeper", "browser.sock")
	}
	return ""
}

func RunHelper(e HelperEnv) int {
	if e.Run == nil {
		e.Run = runCommand
	}
	if lookup(e.Environ, LocalEnv) == "1" {
		fmt.Fprintln(e.Stderr, HelperName+": called from gatekeeper's own local opener; refusing to loop")
		return 1
	}
	if len(e.Args) != 1 || e.Args[0] == "" {
		fmt.Fprintln(e.Stderr, "usage: "+HelperName+" URL")
		return 2
	}
	u := e.Args[0]
	sock := DefaultSocket(e.Environ)
	if sock == "" || len(u) > maxURL {
		return fallback(e, u)
	}
	conn, err := net.DialTimeout("unix", sock, dialTimeout)
	if err != nil {
		return fallback(e, u)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(answerTimeout))
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(request{V: protoVersion, URL: u}); err != nil {
		return 1
	}
	if _, err := conn.Write(b.Bytes()); err != nil {
		return fallback(e, u)
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 1024)).ReadSlice('\n')
	if err != nil {
		fmt.Fprintln(e.Stderr, HelperName+": gatekeeper did not answer")
		return 1
	}
	var resp response
	if err := json.Unmarshal(line, &resp); err != nil {
		return 1
	}
	if resp.Handled {
		return 0
	}
	return fallback(e, u)
}

func fallback(e HelperEnv, u string) int {
	disp, wl, desk := lookup(e.Environ, SavedDisplay), lookup(e.Environ, SavedWayland), lookup(e.Environ, SavedDesktop)
	if disp == "" && wl == "" {
		fmt.Fprintln(e.Stderr, HelperName+": gatekeeper is not reachable or did not take the URL, and no display was saved to fall back to")
		return 1
	}
	drop := map[string]bool{envBrowser: true, envDesktop: true, envOverrideDE: true, envDisplay: true, envWayland: true, SocketEnv: true, SavedDisplay: true, SavedWayland: true, SavedDesktop: true}
	var env []string
	for _, kv := range e.Environ {
		if k, _, _ := strings.Cut(kv, "="); !drop[k] {
			env = append(env, kv)
		}
	}
	if disp != "" {
		env = append(env, envDisplay+"="+disp)
	}
	if wl != "" {
		env = append(env, envWayland+"="+wl)
	}
	if desk != "" {
		env = append(env, envDesktop+"="+desk)
	}
	path, err := lookPath("xdg-open", lookup(env, "PATH"))
	if err != nil {
		fmt.Fprintln(e.Stderr, HelperName+": xdg-open not found for the fallback")
		return 1
	}
	return e.Run(path, []string{u}, env)
}

func lookPath(name, path string) (string, error) {
	for _, dir := range filepath.SplitList(path) {
		if !filepath.IsAbs(dir) {
			continue
		}
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

func runCommand(path string, args, env []string) int {
	cmd := exec.Command(path, args...)
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok { //nolint:errorlint // Run returns *exec.ExitError unwrapped
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}

func StdioEnv(helper, socket string) []string {
	return []string{
		envBrowser + "=" + helper,
		envDesktop + "=" + genericDesktop,
		envOverrideDE + "=" + genericOverride,
		SocketEnv + "=" + socket,
	}
}

func ReservedEnv(k string) bool {
	switch k {
	case envBrowser, envDesktop, envOverrideDE:
		return true
	}
	return strings.HasPrefix(k, "GATEKEEPER_BROWSER_")
}
