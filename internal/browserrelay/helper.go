package browserrelay

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/agentid"
)

const (
	HelperName      = "gatekeeper-browser-open"
	SocketEnv       = "GATEKEEPER_BROWSER_SOCKET"
	RealEnv         = "GATEKEEPER_BROWSER_REAL"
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
	Self    string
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
		e.Run = execCommand
	}
	if e.Self == "" {
		e.Self, _ = os.Executable()
	}
	switch {
	case lookup(e.Environ, LocalEnv) == "1":
		if lookup(e.Environ, RealEnv) == "" {
			fmt.Fprintln(e.Stderr, HelperName+": called from gatekeeper's own local opener; refusing to loop (set "+RealEnv+" to your browser)")
			return 1
		}
		return openLocal(e, false)
	case !routed(e.Environ):
		return openLocal(e, false)
	case len(e.Args) != 1 || !isWebURL(e.Args[0]):
		return openLocal(e, true)
	}
	u := e.Args[0]
	sock := DefaultSocket(e.Environ)
	if sock == "" || len(u) > maxURL {
		return openLocal(e, true)
	}
	conn, err := net.DialTimeout("unix", sock, dialTimeout)
	if err != nil {
		return openLocal(e, true)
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
		return openLocal(e, true)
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
	return openLocal(e, true)
}

func isWebURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https")
}

func routed(environ []string) bool {
	return lookup(environ, envDesktop) == genericDesktop || agentid.Self(environ)
}

func openLocal(e HelperEnv, agent bool) int {
	browser := lookup(e.Environ, RealEnv)
	if browser == "" && (len(e.Args) != 1 || e.Args[0] == "") {
		fmt.Fprintln(e.Stderr, "usage: "+HelperName+" URL")
		return 2
	}
	env, display := localEnv(e.Environ)
	if !display && (agent || browser == "") {
		fmt.Fprintln(e.Stderr, HelperName+": gatekeeper is not reachable or did not take the URL, and there is no display to open it on")
		return 1
	}
	name := browser
	if name == "" {
		name = "xdg-open"
	} else {
		env = append(env, envBrowser+"="+browser)
	}
	path, err := resolveBrowser(name, lookup(env, "PATH"), e.Self)
	if err != nil {
		fmt.Fprintln(e.Stderr, HelperName+":", err)
		return 1
	}
	return e.Run(path, e.Args, append(env, LocalEnv+"=1"))
}

func localEnv(environ []string) ([]string, bool) {
	disp, wl, desk := lookup(environ, SavedDisplay), lookup(environ, SavedWayland), lookup(environ, SavedDesktop)
	saved := disp != "" || wl != ""
	drop := map[string]bool{envBrowser: true, LocalEnv: true}
	if saved {
		for _, k := range []string{envDesktop, envOverrideDE, envDisplay, envWayland, SocketEnv, SavedDisplay, SavedWayland, SavedDesktop} {
			drop[k] = true
		}
	}
	var env []string
	for _, kv := range environ {
		if k, _, _ := strings.Cut(kv, "="); !drop[k] {
			env = append(env, kv)
		}
	}
	if !saved {
		return env, lookup(env, envDisplay) != "" || lookup(env, envWayland) != ""
	}
	for _, kv := range [][2]string{{envDisplay, disp}, {envWayland, wl}, {envDesktop, desk}} {
		if kv[1] != "" {
			env = append(env, kv[0]+"="+kv[1])
		}
	}
	return env, true
}

func resolveBrowser(name, path, self string) (string, error) {
	p := name
	if !filepath.IsAbs(name) {
		var err error
		if p, err = lookPath(name, path); err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
	}
	a, errA := os.Stat(p)
	b, errB := os.Stat(self)
	if errA == nil && errB == nil && os.SameFile(a, b) {
		return "", fmt.Errorf("%s points back at this helper", RealEnv)
	}
	return p, nil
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

func execCommand(path string, args, env []string) int {
	err := syscall.Exec(path, append([]string{path}, args...), env) //nolint:gosec // the operator's configured browser or xdg-open, no shell
	fmt.Fprintln(os.Stderr, HelperName+":", err)
	return 1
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
