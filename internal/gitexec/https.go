package gitexec

import (
	"errors"
	"fmt"
	neturl "net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

// HTTPS pushes (policy git_https). A network call whose remote host is a key of Repo.HTTPS never
// goes over ssh: the URL is rewritten in Go to https://<host>/<path> (scp-style and ssh:// forms,
// path case kept, user name dropped), git gets -c protocol.ssh.allow=never so that a host
// insteadOf or pushInsteadOf rule pointing back to ssh fails instead of reaching the ssh agent,
// SSH_AUTH_SOCK is not passed, and the shadow config resets the credential helper list
// (credential.helper = "", which also drops every helper of the host's global config, such as
// credential.helper = store) before naming the forge CLI as the only helper for that host. The
// host's other url rewrites still apply to the https URL. Fail closed: while Repo.HTTPS is set, a
// URL remote.Parse refuses and a URL of a listed host with a non-default port are refused, and the
// CLI must pass the same location and ownership checks as a host hook executable.

const (
	HTTPSHelperGH   = "gh"
	HTTPSHelperGlab = "glab"
)

// ErrHTTPSHelper means the forge CLI named for an https host is unknown, missing, installed at a
// path that cannot be used in a credential helper command, or fails the executable checks. git
// did not start.
var ErrHTTPSHelper = errors.New("the forge CLI for an https remote is not usable")

var (
	lookPath       = exec.LookPath
	safeHelperPath = regexp.MustCompile(`^/[A-Za-z0-9/._+-]+$`)
)

// SetLookPathForTesting is for tests in other packages only and must never be called by
// production code: it replaces how the forge CLI of an https host is found. Call restore to undo it.
func SetLookPathForTesting(f func(name string) (string, error)) (restore func()) {
	prev := lookPath
	lookPath = f
	return func() { lookPath = prev }
}

type httpsRoute struct{ host, helper string }

// routeURL checks url and returns what git is given for it, with the https route when its host
// is in repo.HTTPS.
func (repo Repo) routeURL(url string) (string, *httpsRoute, error) {
	if err := checkURL(url); err != nil {
		return url, nil, err
	}
	if len(repo.HTTPS) == 0 {
		return url, nil, nil
	}
	info, err := remote.Parse(url)
	if err != nil {
		return url, nil, fmt.Errorf("%w: remote URL is not a supported forge URL while https routing is set", ErrInvalidArgument)
	}
	cli, ok := repo.HTTPS[info.Host]
	if !ok {
		if name, _, hasPort := strings.Cut(info.Host, ":"); hasPort {
			if _, listed := repo.HTTPS[name]; listed {
				return url, nil, fmt.Errorf("%w: %s goes over https (git_https), so a URL with a non-default port for it is refused", ErrInvalidArgument, name)
			}
		}
		return url, nil, nil
	}
	if strings.Contains(info.Host, ":") && !strings.HasPrefix(url, "https://") {
		return url, nil, fmt.Errorf("%w: an ssh URL with a non-default port has no https form", ErrInvalidArgument)
	}
	if cli != HTTPSHelperGH && cli != HTTPSHelperGlab {
		return url, nil, fmt.Errorf("%w: %q for %s is neither %s nor %s", ErrHTTPSHelper, cli, info.Host, HTTPSHelperGH, HTTPSHelperGlab)
	}
	path, err := helperPath(cli)
	if err != nil {
		return url, nil, fmt.Errorf("%w: %s for %s: %w", ErrHTTPSHelper, cli, info.Host, err)
	}
	if err := checkExecutable("forge CLI "+cli, path, mappedRoots(repo)); err != nil {
		return url, nil, fmt.Errorf("%w: %w", ErrHTTPSHelper, err)
	}
	return httpsForm(url, info.Host), &httpsRoute{host: info.Host, helper: path}, nil
}

// helperPath finds cli and refuses a path a credential helper command cannot hold verbatim.
func helperPath(cli string) (string, error) {
	path, err := lookPath(cli)
	if err != nil {
		return "", osCause(err)
	}
	if !filepath.IsAbs(path) || !safeHelperPath.MatchString(path) {
		return "", errors.New("resolves to a path with characters a credential helper command cannot hold")
	}
	return path, nil
}

// HTTPSGuardPaths are the directories gh and glab run from (as found now, and resolved), so a
// session must not map them: the CLI runs as the host user with its token.
func HTTPSGuardPaths() []string {
	var out []string
	add := func(p string) {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, cli := range []string{HTTPSHelperGH, HTTPSHelperGlab} {
		path, err := helperPath(cli)
		if err != nil {
			continue
		}
		add(filepath.Dir(path))
		if rp, err := filepath.EvalSymlinks(path); err == nil {
			add(filepath.Dir(rp))
		}
	}
	slices.Sort(out)
	return out
}

// httpsForm rewrites a url that remote.Parse accepted with host (no port) to https://host/<path>.
func httpsForm(url, host string) string {
	_, path, _ := strings.Cut(url, ":")
	if strings.Contains(url, "://") {
		if u, err := neturl.Parse(url); err == nil {
			path = u.Path
		}
	}
	return "https://" + host + "/" + strings.TrimPrefix(path, "/")
}

func (rt *httpsRoute) args() []string {
	if rt == nil {
		return nil
	}
	return []string{"-c", "protocol.ssh.allow=never"}
}

func (rt *httpsRoute) config() [][2]string {
	if rt == nil {
		return nil
	}
	key := "credential.https://" + rt.host + ".helper"
	return [][2]string{
		{"credential.helper", ""},
		{key, ""},
		{key, "!" + rt.helper + " auth git-credential"},
	}
}

// env drops SSH_AUTH_SOCK from an https route's environment.
func (rt *httpsRoute) env(env []string) []string {
	if rt == nil {
		return env
	}
	out := env[:0:0]
	for _, kv := range env {
		if !strings.HasPrefix(kv, "SSH_AUTH_SOCK=") {
			out = append(out, kv)
		}
	}
	return out
}
