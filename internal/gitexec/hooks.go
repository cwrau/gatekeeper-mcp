package gitexec

// Host hooks.
//
// Commit and Push can run the host user's own git hooks: the global and system config's hook.*
// entries (config-based hooks, git >= 2.54) and a core.hooksPath set there. Nothing the repository
// controls ever runs from gatekeeper's side: the shadow config is generated, repo-level hook.* and
// core.hooksPath are refused or ignored (see gitsafe), and the hooks dir passed to git comes from
// the host config only.
//
// What must not be in a host hook. git runs a hook with the work tree as its working directory
// (git forces that; gatekeeper cannot give a hook a neutral one), and the work tree, the real
// index and any file in them are written by the sandbox. A host hook that dispatches to anything
// repo-local (the pre-commit framework and .pre-commit-config.yaml, husky, .githooks, lefthook,
// ./scripts/..., make, linters or formatters that read repo config or plugins) therefore runs
// sandbox-controlled code as the host user, with the hook environment below. Gatekeeper cannot make
// such a hook safe; use git_hooks: none for dispatcher setups. A hook must also treat its
// arguments as data: pre-push gets the remote NAME and URL (pushes run by name while hooks are
// active, see PushRemote; the URL is validated, but the sandbox influences which remote is pushed
// to) as $1 and $2, and its stdin lines are computed by git (pushed commit id and
// refs/heads/<branch>).
//
// The hook is code, so it must be unreachable and unwritable for the sandbox. discoverHooks fails
// closed (ErrHooks, before any git starts) when:
//   - a hook.<name> that can run (enabled, with an event and a command) has a command that is not
//     exactly one token: a plain absolute or ~/ path with NO arguments (no quotes in the path, no
//     $, backtick, ; | & < > ( ) anywhere, no env prefix, no wrapper such as env, exec or sh -c:
//     see parseHookCommand), or its executable resolves to an interpreter, wrapper or
//     dispatcher (sh, env, python*, perl, ruby, node, awk, git, java, ...: see interpreters);
//     a hook definition is any hook.<name> subsection with a command or event key, whatever its
//     name (git itself refuses an event name as friendly name, gatekeeper still validates it);
//   - core.hooksPath is relative, missing, a symlink loop, not a directory, writable by group or
//     other, or owned by someone else;
//   - any hook file the hooks dir holds under a name from githooks(5), or a command's executable,
//     is writable by group or other or owned by someone but you or root;
//   - the hooks dir, such a file, an executable or any symlink component on the way to one lies
//     inside a mapped session root (the hooks dir also when it lies above one), checked on the
//     lexical path and on every symlink resolution;
//   - any ancestor directory of the hooks dir or of a resolved executable or hook file, up to /,
//     is writable by group or other (a sticky bit, as on /tmp, is accepted) or owned by someone
//     but you or root.
// The admin API refuses to map these directories in the first place (HostHookGuardPaths).
// Disabled hooks and hooks without event or command are inert: they are neither checked, carried
// into the shadow, nor do they drop --no-verify. Only keys of a validated, runnable hook are
// carried into the shadow, plus the known event-level settings (hook.jobs, hook.<event>.enabled,
// hook.<event>.jobs) when at least one such hook exists; any other key is never carried.
//
// The hook environment is git's: the SafeEnv allowlist (PATH, HOME, USER, LOGNAME, LANG,
// SSH_AUTH_SOCK, GNUPGHOME, GPG_TTY, XDG_RUNTIME_DIR, XDG_CONFIG_HOME, DBUS_SESSION_BUS_ADDRESS,
// DISPLAY, WAYLAND_DISPLAY), GIT_CONFIG_NOSYSTEM=1, GIT_TERMINAL_PROMPT=0, GIT_PROTOCOL_FROM_USER=0
// and the GIT_DIR (the shadow), GIT_WORK_TREE and GIT_INDEX_FILE git sets itself. No token or
// credential variable of gatekeeper's own environment reaches a hook. `git config --local` in a
// hook reads the shadow config. Hook output is bounded and scrubbed like any other git output.
// With a hook active, git runs in its own process group, which is killed as a whole when the
// context ends, and a commit or push is capped at hookTimeout (10 minutes) so a hung hook cannot
// hold the per-repository lock forever.
//
// The host config is re-read on every Commit and Push (one `git config --list` in a neutral
// directory), so a change takes effect on the next call and a SIGHUP reload is not needed.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
)

// ErrHooks means the host's hook setup was refused (or too large to carry); nothing ran.
var ErrHooks = errors.New("host git hooks refused")

const (
	maxHookEntries   = 256
	maxHookValue     = 8 << 10
	maxHostConfig    = 1 << 20
	maxCopiedEntries = 64
	maxCopiedKey     = 256
	maxCopiedValue   = 4 << 10
	devNull          = "/dev/null"
)

var (
	// testDiscoveryEnv is appended to the environment of the host config read; tests use it to
	// point GIT_CONFIG_SYSTEM at a fixture. Production never sets it.
	testDiscoveryEnv []string
	// getuid is a variable so tests can simulate a hooks dir owned by someone else.
	getuid = os.Getuid
	// hookTimeout caps a commit or push while a host hook is active; a variable for tests.
	hookTimeout = 10 * time.Minute
)

// killGroupKey marks a context whose git run gets its own process group, killed as a whole.
type killGroupKey struct{}

// hookEvents are the hook names of githooks(5). A hook file under one of these names in the hooks
// dir is checked, and a config key hook.<event>.enabled is an event-level setting, not a hook.
var hookEvents = []string{
	"applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit",
	"prepare-commit-msg", "commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge",
	"pre-push", "pre-receive", "update", "proc-receive", "post-receive", "post-update",
	"reference-transaction", "push-to-checkout", "pre-auto-gc", "post-rewrite", "sendemail-validate",
	"fsmonitor-watchman", "post-index-change", "p4-changelist", "p4-prepare-changelist",
	"p4-post-changelist", "p4-pre-submit",
}

// interpreters are programs that run an arbitrary command line, script or code given as an
// argument or read from the work tree: a hook whose executable is one of them is a wrapper or a
// dispatcher in disguise. Names match case-insensitively on the resolved basename, exactly or
// with a version suffix of digits and dots that starts with a digit (python3, python3.12, node18).
var interpreters = []string{
	"env", "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox", "exec", "command",
	"builtin", "eval", "xargs", "nohup", "nice", "timeout", "sudo", "doas", "make", "time",
	"python", "python2", "python3", "pypy", "perl", "ruby", "node", "nodejs", "deno", "bun", "php",
	"lua", "luajit", "awk", "gawk", "mawk", "tclsh", "wish", "git", "java", "jshell", "osascript",
	"rscript", "pwsh", "powershell",
}

func isInterpreter(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	return slices.ContainsFunc(interpreters, func(n string) bool {
		rest, ok := strings.CutPrefix(base, n)
		return ok && (rest == "" || (rest[0] >= '0' && rest[0] <= '9' && strings.Trim(rest, "0123456789.") == ""))
	})
}

// firstWordRe is the command's first word: an absolute or ~/ path of plain characters.
var firstWordRe = regexp.MustCompile(`^~?/[A-Za-z0-9._+@%,:=/-]+$`)

const metaChars = ";|&$<>`()\n\r\x00"

// hostHooks is what discovery found in the host's global and system config.
type hostHooks struct {
	// path is the absolute, checked core.hooksPath ("" when none or /dev/null).
	path string
	// kv are the carried hook.* entries in config order; multi-valued keys repeat.
	kv [][2]string
}

// active reports whether any hook can run: --no-verify is dropped exactly then.
func (h hostHooks) active() bool { return h.path != "" || len(h.kv) > 0 }

type hostEntry struct {
	scope, key, value string
	hasValue          bool
}

func envValue(environ []string, key string) string {
	for _, kv := range slices.Backward(environ) {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			return v
		}
	}
	return ""
}

// hostConfig lists the host's effective global and system config (includes followed) in a
// neutral directory, so no repository config is in scope. GIT_* variables of the process are not
// passed (SafeEnv's allowlist), so GIT_CONFIG_PARAMETERS and GIT_CONFIG_COUNT cannot inject
// command-scope entries; entries of any scope but system and global are dropped anyway.
// includeIf conditions are evaluated against the neutral directory: a hook defined only in a
// conditional include is not seen here (git itself, which reads the global config natively, does
// see it and runs it unchecked).
func hostConfig(ctx context.Context) ([]hostEntry, error) {
	dir, err := os.MkdirTemp("", "gk-hostcfg-")
	if err != nil {
		return nil, fmt.Errorf("%w: neutral directory: %w", ErrHooks, osCause(err))
	}
	defer os.RemoveAll(dir)
	env := append(passthrough(osEnviron()), testDiscoveryEnv...)
	env = append(env, "GIT_TERMINAL_PROMPT=0", "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir))
	cmd := exec.CommandContext(ctx, "git", "config", "--list", "--null", "--show-scope")
	cmd.Dir = dir
	cmd.Env = env
	var stderr capped
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, fmt.Errorf("%w: read the host git config: %w", ErrHooks, cerr)
		}
		return nil, fmt.Errorf("%w: read the host git config: %w: %s", ErrHooks, err, strings.TrimSpace(stderr.String()))
	}
	if len(out) > maxHostConfig {
		return nil, fmt.Errorf("%w: the host git config is larger than %d bytes", ErrHooks, maxHostConfig)
	}
	if len(out) == 0 {
		return nil, nil
	}
	toks := bytes.Split(bytes.TrimSuffix(out, []byte{0}), []byte{0})
	if len(toks)%2 != 0 {
		return nil, fmt.Errorf("%w: unexpected git config output", ErrHooks)
	}
	var ents []hostEntry
	for i := 0; i < len(toks); i += 2 {
		k, v, has := strings.Cut(string(toks[i+1]), "\n")
		ents = append(ents, hostEntry{scope: string(toks[i]), key: k, value: v, hasValue: has})
	}
	return ents, nil
}

func hostScope(e hostEntry) bool { return e.scope == "system" || e.scope == "global" }

// expandHome expands a leading ~ or ~/ against home; any other ~ form is not supported.
func expandHome(p, home string) (string, bool) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home == "" {
			return "", false
		}
		return home + p[1:], true
	}
	return p, !strings.HasPrefix(p, "~")
}

// parseHookCommand returns the executable of a hook command, or refuses a command that is not
// exactly one token: a plain absolute (or ~/) path with no arguments. git runs the command through
// sh -c, so anything more than one plain path could do more than start the one executable
// gatekeeper checks, and arguments are how a program is turned into a dispatcher or interpreter
// (`/abs/python3 /abs/script`, `/abs/tool relative/path`).
func parseHookCommand(name, command, home string) (string, error) {
	words := strings.Fields(command)
	if len(words) == 0 || (!strings.HasPrefix(words[0], "/") && !strings.HasPrefix(words[0], "~/")) {
		return "", fmt.Errorf("%w: hook %q: the command must start with a plain absolute or ~/ path (no quotes, variables, env prefix, shell wrapper or PATH lookup)", ErrHooks, name)
	}
	if strings.ContainsAny(command, metaChars) {
		return "", fmt.Errorf("%w: hook %q: the command contains a shell metacharacter (one of ; | & $ < > ` ( ) or a line break)", ErrHooks, name)
	}
	if !firstWordRe.MatchString(words[0]) {
		return "", fmt.Errorf("%w: hook %q: the command must start with a plain absolute or ~/ path (no quotes, globs or escapes)", ErrHooks, name)
	}
	p, ok := expandHome(words[0], home)
	if !ok {
		return "", fmt.Errorf("%w: hook %q: cannot expand ~ without HOME", ErrHooks, name)
	}
	p = filepath.Clean(p)
	if isInterpreter(p) {
		return "", fmt.Errorf("%w: hook %q: the command runs an interpreter or wrapper (%s), not a hook program", ErrHooks, name, filepath.Base(p))
	}
	if len(words) != 1 {
		return "", fmt.Errorf("%w: hook %q: the command must be exactly one token, a plain absolute or ~/ path with no arguments (it has %d words)", ErrHooks, name, len(words))
	}
	return p, nil
}

// hookDef is everything the host config says about one hook.<name> subsection.
type hookDef struct {
	events  []string
	command string
	enabled bool
	// isDef: the subsection carries a command or event key, so it is a hook definition whatever
	// its name (even an event name, which git itself refuses as a friendly name).
	isDef bool
}

func (d hookDef) runnable() bool { return d.isDef && d.enabled && len(d.events) > 0 && d.command != "" }

type hookKey struct{ key, value, name, variable string }

// splitHookKey splits hook.<name>.<variable>; name is "" for a key like hook.jobs.
func splitHookKey(key string) (name, variable string) {
	rest := key[len("hook."):]
	if before, after, ok := strings.CutLast(rest, "."); ok {
		return before, strings.ToLower(after)
	}
	return "", strings.ToLower(rest)
}

func gitBool(v string) bool {
	switch strings.ToLower(v) {
	case "false", "no", "off", "0", "":
		return false
	}
	return true
}

// eventLevel reports whether a key of a subsection that is not a hook definition is one of the
// known event-level or global settings: hook.jobs, hook.<event>.enabled, hook.<event>.jobs.
func eventLevel(k hookKey) bool {
	if k.name == "" {
		return k.variable == "jobs"
	}
	return slices.Contains(hookEvents, strings.ToLower(k.name)) && (k.variable == "enabled" || k.variable == "jobs")
}

// hooksSetup is the parsed host hook config; nothing about the repository.
type hooksSetup struct {
	rawPath string
	kv      [][2]string
	// execs are the lexical executables of the commands that can run.
	execs []string
	// remoteKeys are the host's own remote.<name>.<variable> keys (system and global scope).
	remoteKeys []string
}

// checkRemote refuses a host config that defines any remote.<name>.* for the remote about to be
// pushed to by name: another url would add a second destination, fetch would let git update
// tracking refs in the sandbox-shared refs, pushurl, push, mirror, proxy, receivepack, vcs and
// the rest could redirect or reshape the push. url.<x>.insteadOf rewrites stay allowed: they
// apply to the verified URL exactly as they do when git is given the URL itself.
func (s hooksSetup) checkRemote(name string) error {
	for _, k := range s.remoteKeys {
		if i := strings.LastIndex(k, "."); i > 0 && k[:i] == name {
			return fmt.Errorf("%w: the host git config defines remote.%s.%s; a push by remote name needs a remote the host config leaves alone (remove it or use git_hooks: none)", ErrHooks, name, k[i+1:])
		}
	}
	return nil
}

// loadSetup reads and parses the host's hook config and applies the command strictness. A
// subsection is a hook definition when it carries a command or event key (whatever its name);
// only definitions that can run are validated and carried, with all their keys. Keys of no
// validated hook are carried only when they are a known event-level setting and at least one
// hook can run; anything else is dropped, never carried free-standing.
func loadSetup(ctx context.Context) (hooksSetup, error) {
	ents, err := hostConfig(ctx)
	if err != nil {
		return hooksSetup{}, err
	}
	home := envValue(osEnviron(), "HOME")
	var s hooksSetup
	var keys []hookKey
	defs := map[string]*hookDef{}
	var order []string
	for _, e := range ents {
		if !hostScope(e) {
			continue
		}
		lk := strings.ToLower(e.key)
		switch {
		case strings.HasPrefix(lk, "remote."):
			// subsection is case-sensitive: keep the original key text after "remote."
			s.remoteKeys = append(s.remoteKeys, e.key[len("remote."):])
		case lk == "core.hookspath":
			s.rawPath = e.value
		case strings.HasPrefix(lk, "hook."):
			if len(keys) >= maxHookEntries || len(e.value) > maxHookValue {
				return hooksSetup{}, fmt.Errorf("%w: the host's hook.* config has more than %d entries or a value over %d bytes", ErrHooks, maxHookEntries, maxHookValue)
			}
			v := e.value
			if !e.hasValue {
				v = "true" // a bare boolean key
			}
			name, variable := splitHookKey(e.key)
			keys = append(keys, hookKey{e.key, v, name, variable})
			d := defs[name]
			if d == nil {
				d = &hookDef{enabled: true}
				defs[name] = d
				order = append(order, name)
			}
			switch variable {
			case "event":
				d.isDef = true
				if v == "" {
					d.events = nil
				} else {
					d.events = append(d.events, v)
				}
			case "command":
				d.isDef = true
				d.command = v
			case "enabled":
				d.enabled = gitBool(v)
			}
		}
	}
	anyRunnable := false
	for _, name := range order {
		d := defs[name]
		if name == "" || !d.runnable() {
			continue
		}
		anyRunnable = true
		exe, err := parseHookCommand(name, d.command, home)
		if err != nil {
			return hooksSetup{}, err
		}
		s.execs = append(s.execs, exe)
	}
	if anyRunnable {
		for _, k := range keys {
			d := defs[k.name]
			switch {
			case k.name != "" && d.isDef:
				if d.runnable() {
					s.kv = append(s.kv, [2]string{k.key, k.value})
				}
			case eventLevel(k):
				s.kv = append(s.kv, [2]string{k.key, k.value})
			}
		}
	}
	return s, nil
}

// discoverHooks reads the host's hook setup and refuses anything unsafe or reachable by the
// sandbox. It only reads the host config and files, never the repo.
func discoverHooks(ctx context.Context, repo Repo, remoteName string) (hostHooks, error) {
	s, err := loadSetup(ctx)
	if err != nil {
		return hostHooks{}, err
	}
	if remoteName != "" {
		if err := s.checkRemote(remoteName); err != nil {
			return hostHooks{}, err
		}
	}
	home := envValue(osEnviron(), "HOME")
	roots := mappedRoots(repo)
	h := hostHooks{kv: s.kv}
	if s.rawPath != "" {
		p, err := checkHooksDir(s.rawPath, home, roots)
		if err != nil {
			return hostHooks{}, err
		}
		h.path = p
		if p != "" {
			if err := checkHookFiles(p, roots); err != nil {
				return hostHooks{}, err
			}
		}
	}
	for _, exe := range s.execs {
		if err := checkExecutable("hook executable", exe, roots); err != nil {
			return hostHooks{}, err
		}
	}
	return h, nil
}

// mappedRoots are the resolved roots of the call that nothing the host runs may live in.
func mappedRoots(repo Repo) []string {
	var out []string
	for _, r := range slices.Concat(repo.MappedRoots, []string{repo.Root, repo.WorkTree, repo.GitDir, repo.CommonDir}) {
		if r == "" {
			continue
		}
		out = append(out, filepath.Clean(r))
		if rr, err := filepath.EvalSymlinks(r); err == nil {
			out = append(out, rr)
		}
	}
	return out
}

func ownerOK(fi fs.FileInfo, allowRoot bool) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && (int(st.Uid) == getuid() || (allowRoot && st.Uid == 0))
}

func checkMode(what, p string, fi fs.FileInfo, allowRoot bool) error {
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s %q is writable by group or other (mode %v)", ErrHooks, what, p, fi.Mode().Perm())
	}
	if !ownerOK(fi, allowRoot) {
		return fmt.Errorf("%w: %s %q is not owned by the current user", ErrHooks, what, p)
	}
	return nil
}

// checkAncestorDir checks a directory on the way to the hook code: owned by you or root, and not
// writable by group or other unless sticky (like /tmp: others cannot replace entries of ours).
func checkAncestorDir(p string) error {
	fi, err := os.Stat(p)
	if err != nil {
		return fmt.Errorf("%w: directory %q does not resolve: %w", ErrHooks, p, osCause(err))
	}
	if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0 {
		return fmt.Errorf("%w: directory %q on the way to the hooks is writable by group or other (mode %v)", ErrHooks, p, fi.Mode().Perm())
	}
	if !ownerOK(fi, true) {
		return fmt.Errorf("%w: directory %q on the way to the hooks is not owned by the current user or root", ErrHooks, p)
	}
	return nil
}

// checkAncestors checks every directory above an already resolved path, up to /.
func checkAncestors(resolved string) error {
	for d := filepath.Dir(resolved); ; d = filepath.Dir(d) {
		if err := checkAncestorDir(d); err != nil {
			return err
		}
		if d == "/" {
			return nil
		}
	}
}

func insideRoot(roots []string, p string) bool {
	return slices.ContainsFunc(roots, func(r string) bool { return within(r, p) })
}

// checkChain validates the way to p and returns its resolved path: p itself, every symlink
// component's resolution and the final resolved path must be outside the mapped roots, every
// symlink must be owned by you or root and sit in a directory others cannot write, and every
// ancestor directory of the resolved path must pass checkAncestorDir.
func checkChain(what, p string, roots []string) (string, error) {
	p = filepath.Clean(p)
	if insideRoot(roots, p) {
		return "", fmt.Errorf("%w: %s %q lies inside a mapped session root", ErrHooks, what, p)
	}
	cur := "/"
	for c := range strings.SplitSeq(strings.TrimPrefix(p, "/"), "/") {
		cur = filepath.Join(cur, c)
		fi, err := os.Lstat(cur)
		if err != nil {
			return "", fmt.Errorf("%w: %s %q does not resolve: %w", ErrHooks, what, p, osCause(err))
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			continue
		}
		if !ownerOK(fi, true) {
			return "", fmt.Errorf("%w: symlink %q on the way to the %s is not owned by the current user or root", ErrHooks, cur, what)
		}
		res, err := filepath.EvalSymlinks(cur)
		if err != nil {
			return "", fmt.Errorf("%w: %s %q does not resolve: %w", ErrHooks, what, p, osCause(err))
		}
		if insideRoot(roots, res) {
			return "", fmt.Errorf("%w: %s %q links into a mapped session root", ErrHooks, what, p)
		}
		parent, err := filepath.EvalSymlinks(filepath.Dir(cur))
		if err != nil {
			return "", fmt.Errorf("%w: %s %q does not resolve: %w", ErrHooks, what, p, osCause(err))
		}
		if err := checkAncestorDir(parent); err != nil {
			return "", err
		}
		if err := checkAncestors(parent); err != nil {
			return "", err
		}
	}
	rp, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("%w: %s %q does not resolve: %w", ErrHooks, what, p, osCause(err))
	}
	if insideRoot(roots, rp) {
		return "", fmt.Errorf("%w: %s %q lies inside a mapped session root", ErrHooks, what, rp)
	}
	if err := checkAncestors(rp); err != nil {
		return "", err
	}
	return rp, nil
}

// checkHooksDir validates the host's core.hooksPath and returns its resolved path; "/dev/null"
// and an empty value mean no hooks dir.
func checkHooksDir(raw, home string, roots []string) (string, error) {
	p, ok := expandHome(raw, home)
	if !ok || !filepath.IsAbs(p) {
		return "", fmt.Errorf("%w: core.hooksPath %q is relative or uses an unsupported ~ form, it must be absolute", ErrHooks, raw)
	}
	if filepath.Clean(p) == devNull {
		return "", nil
	}
	rp, err := checkChain("hooks directory", p, roots)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(rp)
	if err != nil {
		return "", fmt.Errorf("%w: core.hooksPath %q does not resolve: %w", ErrHooks, raw, osCause(err))
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%w: core.hooksPath %q is not a directory", ErrHooks, raw)
	}
	if err := checkMode("hooks directory", rp, fi, false); err != nil {
		return "", err
	}
	if slices.ContainsFunc(roots, func(r string) bool { return within(rp, r) }) {
		return "", fmt.Errorf("%w: hooks directory %q lies above a mapped session root", ErrHooks, rp)
	}
	return rp, nil
}

// checkExecutable validates a hook command's executable or a hook file.
func checkExecutable(what, p string, roots []string) error {
	rp, err := checkChain(what, p, roots)
	if err != nil {
		return err
	}
	if isInterpreter(rp) {
		return fmt.Errorf("%w: %s %q resolves to an interpreter or wrapper (%s)", ErrHooks, what, p, filepath.Base(rp))
	}
	fi, err := os.Stat(rp)
	if err != nil {
		return fmt.Errorf("%w: %s %q does not resolve: %w", ErrHooks, what, p, osCause(err))
	}
	return checkMode(what, rp, fi, true)
}

// hookFiles are the entries of dir that git would run as a hook (githooks(5) names), existing.
func hookFiles(dir string) ([]string, error) {
	var out []string
	for _, n := range hookEvents {
		p := filepath.Join(dir, n)
		if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, fmt.Errorf("%w: hook file %q: %w", ErrHooks, p, osCause(err))
		}
		out = append(out, p)
	}
	return out, nil
}

// checkHookFiles checks every hook file of the hooks dir like an executable.
func checkHookFiles(dir string, roots []string) error {
	files, err := hookFiles(dir)
	if err != nil {
		return err
	}
	for _, f := range files {
		if err := checkExecutable("hook file", f, roots); err != nil {
			return err
		}
	}
	return nil
}

// HostHookGuardPaths are the directories the host's hooks run code from, so a session must not
// map them, an ancestor or a descendant: the hooks dir of the global or system core.hooksPath, the
// resolved parent directory of each hook file in it, and the directory of each runnable hook
// command's executable (lexical and resolved). It does no safety checks, so a broken setup is
// still guarded, but it refuses what discovery refuses at the parsing level (a command that is not
// a plain path): a setup that cannot be understood must not be guarded by a guess. An error
// means the caller must refuse the registration.
func HostHookGuardPaths(ctx context.Context) ([]string, error) {
	s, err := loadSetup(ctx)
	if err != nil {
		return nil, err
	}
	home := envValue(osEnviron(), "HOME")
	var out []string
	add := func(p string) {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	addBoth := func(p string) {
		add(p)
		if rp, err := filepath.EvalSymlinks(p); err == nil {
			add(rp)
		}
	}
	if p, ok := expandHome(s.rawPath, home); s.rawPath != "" && ok && filepath.IsAbs(p) && filepath.Clean(p) != devNull {
		addBoth(filepath.Clean(p))
		if rp, err := filepath.EvalSymlinks(p); err == nil {
			files, _ := hookFiles(rp)
			for _, f := range files {
				if rf, err := filepath.EvalSymlinks(f); err == nil {
					addBoth(filepath.Dir(rf))
				}
			}
		}
	}
	for _, exe := range s.execs {
		addBoth(filepath.Dir(exe))
		if rp, err := filepath.EvalSymlinks(exe); err == nil {
			addBoth(filepath.Dir(rp))
		}
	}
	return out, nil
}

// shadowExtra returns the entries added to the shadow config after the generated ones, written
// with `git config --add` (hook.*.event is multi-valued): the host's hook.* entries, then the
// repo keys repo_config_allow lets through that no generated value covers (custom sections only,
// see gitsafe.CopyableIndexes). Hooks read the latter with `git config --local`. A bare key stays
// a boolean true. Exceeding the caps is an error: silently dropping a key could drop a rule a
// hook enforces.
func (h hostHooks) shadowExtra(repo Repo) ([][2]string, error) {
	if !h.active() {
		return nil, nil
	}
	extra := slices.Clone(h.kv)
	idx := gitsafe.CopyableIndexes(repo.Entries, repo.RepoConfigAllow)
	if len(idx) > maxCopiedEntries {
		return nil, fmt.Errorf("%w: %d repository config keys to copy for the hooks, at most %d", ErrHooks, len(idx), maxCopiedEntries)
	}
	for _, i := range idx {
		e := repo.Entries[i]
		if len(e.Key) > maxCopiedKey || len(e.Value) > maxCopiedValue {
			return nil, fmt.Errorf("%w: a repository config key to copy for the hooks is larger than %d (key) or %d (value) bytes", ErrHooks, maxCopiedKey, maxCopiedValue)
		}
		v := e.Value
		if i < len(repo.BareEntries) && repo.BareEntries[i] {
			v = "true"
		}
		extra = append(extra, [2]string{e.Key, v})
	}
	return extra, nil
}

// argsFor returns the leading -c arguments: safeArgs with core.hooksPath replaced by the host's
// hooks dir when there is one.
func (h hostHooks) argsFor() []string {
	if h.path == "" {
		return safeArgs
	}
	out := slices.Clone(safeArgs)
	for i, a := range out {
		if a == "core.hooksPath=/dev/null" {
			out[i] = "core.hooksPath=" + h.path
		}
	}
	return out
}

// ErrNoPrePush means a push that must run a pre-push hook found none in the host's global and
// system config. The push did not start.
var ErrNoPrePush = fmt.Errorf("%w: no pre-push hook is configured on the main gatekeeper host", ErrHooks)

// hasPrePush reports whether a pre-push hook can run: a runnable hook.<name> for the pre-push
// event, or an executable pre-push file in core.hooksPath.
func (h hostHooks) hasPrePush() bool {
	for _, kv := range h.kv {
		if strings.HasPrefix(kv[0], "hook.") && strings.HasSuffix(kv[0], ".event") && kv[1] == "pre-push" {
			return true
		}
	}
	if h.path == "" {
		return false
	}
	fi, err := os.Stat(filepath.Join(h.path, "pre-push"))
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

// ErrInvalidAuthor means an author email that cannot be given to a hook as the user's identity.
var ErrInvalidAuthor = errors.New("invalid author email")

// PrePushAs runs the host's pre-push hook for pushing sha to refs/heads/<branch> of the remote
// called name (URL url, tip remoteTip, "" for a new branch) the way PushRemote would, but with the
// repository identity user.email set to authorEmail. A hook that only lints the commits of the
// user's own identities (the common push-rules shape) then lints the commits that email wrote,
// which is how a push of a remote host gets every commit checked although the host picks the
// author. Nothing is sent anywhere. Like PushRemote it needs a pre-push hook (ErrNoPrePush).
func PrePushAs(ctx context.Context, r Runner, repo Repo, name, url, branch, sha, remoteTip, authorEmail string) (Result, error) {
	url, route, urlErr := repo.routeURL(url)
	argErr := errors.Join(urlErr, checkSHA("commit", sha))
	if err := gitsafe.ValidRef(branch); err != nil {
		argErr = errors.Join(argErr, fmt.Errorf("%w: %w", ErrInvalidArgument, err))
	}
	if err := gitsafe.ValidRemoteName(name); err != nil || strings.HasSuffix(name, ".") {
		argErr = errors.Join(argErr, fmt.Errorf("%w: invalid remote name %q", ErrInvalidArgument, name))
	}
	if remoteTip == "" {
		remoteTip = strings.Repeat("0", len(sha))
	} else {
		argErr = errors.Join(argErr, checkSHA("remote tip", remoteTip))
	}
	if authorEmail == "" || len(authorEmail) > 254 || strings.ContainsAny(authorEmail, "<>") || strings.ContainsFunc(authorEmail, unicode.IsControl) {
		argErr = errors.Join(argErr, ErrInvalidAuthor)
	}
	if argErr != nil {
		return Result{}, newScrubber(repo, "").err(argErr)
	}
	base, err := prepareBase(repo)
	if err != nil {
		return Result{}, err
	}
	f, err := os.CreateTemp(base, "stdin-")
	if err != nil {
		return Result{}, fmt.Errorf("hook input: %w", osCause(err))
	}
	defer os.Remove(f.Name())
	if _, err := fmt.Fprintf(f, "%s %s refs/heads/%s %s\n", sha, sha, branch, remoteTip); err != nil {
		_ = f.Close()
		return Result{}, fmt.Errorf("hook input: %w", osCause(err))
	}
	if err := f.Close(); err != nil {
		return Result{}, fmt.Errorf("hook input: %w", osCause(err))
	}
	args := []string{"-c", "user.email=" + authorEmail, "hook", "run", "--to-stdin=" + f.Name(), "pre-push", "--", name, url}
	return runNamed(ctx, r, repo, false, true, &namedRemote{name: name, url: url}, route, args, nil)
}
