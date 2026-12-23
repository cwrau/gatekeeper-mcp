// Package gitexec runs git on the host for a repository shared with a hostile sandbox.
//
// git never runs against the sandbox-controlled git dir. Every call builds a fresh private
// shadow GIT_DIR under Repo.ShadowBase holding only: a config generated from a few verified
// values, a validated copy of HEAD, and symlinks to the real objects, refs and packed-refs.
// Repo config, config.worktree, the repo's hooks dir, info/, logs and worktrees are never visible
// to git; a repo with objects/info/alternates is refused. Commit uses the real index via
// GIT_INDEX_FILE.
//
// Hooks. Nothing the repository controls is ever given to git as a hook: repo-level hook.* and
// core.hooksPath never reach git (hook.* is hard-denied by gitsafe, core.hooksPath ignored), and
// git always gets -c core.hooksPath=<dir> from the host side only. By default (Repo.HostHooks
// false, policy git_hooks: none) that is /dev/null and Commit and Push pass --no-verify. That does
// not mean no hook can run: the git that runs the operation reads the host's global config itself
// (identity, signing, url rewrites; only the process that writes the shadow config runs with
// GIT_CONFIG_GLOBAL=/dev/null), so a global hook.* for an event other than pre-commit, commit-msg
// and pre-push (post-commit, reference-transaction, post-checkout, ...) is run by git in both
// modes, and a hook defined in a global includeIf is seen by git but not by discovery, so it runs
// unchecked. With Repo.HostHooks (explicit opt-in, git_hooks: host), Commit and Push instead honour
// the host user's own global and system git config: its core.hooksPath (when not /dev/null) and
// its runnable hook.* entries (carried into the generated shadow config, since the system config
// is otherwise disabled) run, and --no-verify is dropped exactly when at least one of them
// exists. Those hooks are host-trusted code, so they must be out of the sandbox's reach: see
// hooks.go for the checks that fail closed (ErrHooks), for the environment a hook gets, and for
// the warning that a hook which dispatches to anything repo-local runs sandbox code (git runs
// hooks with the work tree as cwd). Fetch, ResolveBranchTip and RemoteTip never look at hooks.
// Pushes. Without active host hooks Push gives git the verified URL itself. With them, PushRemote
// gives git the remote NAME, because a standard pre-push hook expects $1 to be a remote name
// (it looks up refs/remotes/<name>/* to find the new commits; with a URL there it sees the whole
// history as new). The name resolves only to a generated remote.<name>.url holding the verified
// URL: no fetch refspec (git never updates tracking refs, which would be host writes into the
// sandbox-shared refs), no pushurl/push/mirror/proxy keys, and a host config that defines any
// remote.<name>.* for that name is refused. The refspec stays sha:refs/heads/<branch>.
//
// Only the https and ssh transports are allowed. Before git starts, the whole refs/ tree and the
// top level of objects/ must contain only real directories and regular files.
//
// Repository identity. The sandbox can rename and replace anything in the shared tree at any
// time, and git opens the repository paths by name. Each call therefore records the identity of
// the work tree, git dir, common dir, objects and refs, and re-checks it immediately before git
// starts (after the shadow is populated) and again after git has exited: the paths must still
// resolve to themselves, none of them may be a symlink, and each must be the same file
// (os.SameFile) as recorded. packed-refs and (for commit) the index are legitimately rewritten by
// other git commands (pack-refs, gc, branch -D, status), so they only have to be a regular file
// or absent, never a symlink. Any difference is ErrTampered; after git exited the error says the
// operation may already have taken effect. Callers should treat ErrTampered as an attack and
// revoke the session.
//
// Calls from this process on the same repository (same CommonDir) are serialized: Commit, Push,
// Fetch and the git runs of ResolveBranchTip (rev-parse) and RemoteTip (ls-remote) each hold a
// per-repository lock from their first look at the repository until the check after git exited
// (only the repo-independent shadow config is written before), so they never see each other's
// index or ref rewrites. Waiting for the lock honours the context.
//
// Residual risk. These checks detect a swap, they cannot prevent one: a swap in place only while
// git runs (between the two checks) is not detected. For Commit and Fetch, concurrent replacement
// of repository paths can therefore make host git operate on another repository the host user can
// reach (the integrity of that repository is at risk, and parts of its ref names or error text can
// appear in git output, which is scrubbed of host paths). It never gives the sandbox code
// execution or credentials, because git only ever sees the generated shadow config and gets no
// hook from the repository; the hooks that can run are the host user's own (see Hooks above, and
// the dispatcher warning in hooks.go). Pushes
// are bound to a commit id: ResolveBranchTip reads the branch ref in pure Go through os.Root
// beneath the mapped host root (Repo.Root), never following a symlink out of it, and Push sends
// exactly that id, so content from another repository cannot be pushed unless that repository
// already contains the commit. The id is whatever the sandbox wrote into its own ref: binding it
// says which commit leaves, not that the sandbox chose it honestly. A complete fix would run git in a private mount namespace or use
// fd-based openat2 end to end; that is future work.
//
// Caller requirements. The worktree .gitattributes is work-tree content and still read by git, so
// filter drivers defined in the host's global git config (e.g. git-lfs) can be triggered by the
// sandbox; repo-defined filters are inert. Reftable repos fail closed (extensions.refstorage is
// denied by gitsafe and the shadow only speaks the files backend). Reflogs are not written, and the
// shadow has no shallow file, so shallow repos may fail to push/fetch. Results and errors are
// scrubbed of host paths (see Repo.Scrub).
package gitexec

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
)

const (
	maxOutput  = 64 << 10
	maxMessage = 64 << 10
	maxHead    = 4 << 10
	waitDelay  = 5 * time.Second
)

var (
	ErrInvalidArgument = errors.New("invalid argument")
	ErrInvalidRepo     = errors.New("invalid repository")
	ErrInvalidHead     = errors.New("invalid HEAD")
	ErrDetachedHead    = errors.New("refusing to commit on a detached HEAD (the commit would be lost)")
	ErrShadowBase      = errors.New("invalid shadow base")
	ErrUnknownBranch   = errors.New("unknown branch")
	ErrRemote          = errors.New("remote query failed")
	// ErrTampered means the repository changed while it was being used: treat it as an attack.
	ErrTampered = errors.New("repository changed while in use (possible tampering)")
)

// Repo describes a verified repository. All paths are absolute and already symlink-resolved.
// Entries are the repo-local config entries that passed gitsafe.CheckConfig. ShadowBase must
// live in the same directory tree as the repo (the host's includeIf gitdir rules pick identity
// and signing key from the shadow path) but outside WorkTree, GitDir and CommonDir. Root is the
// mapped host root that contains CommonDir; ResolveBranchTip reads refs only beneath it.
type Repo struct {
	WorkTree   string
	GitDir     string
	CommonDir  string
	Entries    []gitsafe.Entry
	ShadowBase string
	Root       string
	// HostHooks lets Commit and Push run the host user's global and system git hooks (see
	// hooks.go). The zero value keeps every hook off.
	HostHooks bool
	// RequirePrePush makes Push (PushRemote) run the host's global pre-push hook whatever HostHooks
	// says, and fail with ErrNoPrePush before git starts when there is none. The hook cannot be
	// switched off through the repository entries: see RepoConfigAllow.
	RequirePrePush bool
	// RepoConfigAllow is the policy's repo_config_allow: the repo keys it allows (and that no
	// generated value covers) are copied into the shadow config while host hooks are active.
	RepoConfigAllow []string
	// MappedRoots are the resolved host roots of the session's mapped paths; a hook executable or
	// hooks directory inside (or above) any of them is refused. Root is checked as well.
	MappedRoots []string
	// BareEntries, if set, is parallel to Entries: true marks a key written without `=` (a
	// boolean true), which is copied as `true` rather than as an empty string.
	BareEntries []bool
	AttrSource  string
	// HTTPS maps a forge host (as remote.Parse reports it) to the CLI whose `auth git-credential`
	// supplies the token (HTTPSHelperGH or HTTPSHelperGlab). Network calls to such a host go over
	// https only: see https.go.
	HTTPS map[string]string
}

type Result struct {
	Stdout, Stderr string
	ExitCode       int
}

type Runner interface {
	Run(ctx context.Context, dir string, env []string, name string, args ...string) (Result, error)
}

type OSRunner struct{}

// capped keeps the first maxOutput bytes and discards the rest.
type capped struct {
	buf       bytes.Buffer
	truncated bool
}

func (c *capped) Write(p []byte) (int, error) {
	room := maxOutput - c.buf.Len()
	if len(p) > room {
		c.truncated = true
		c.buf.Write(p[:max(room, 0)])
	} else {
		c.buf.Write(p)
	}
	return len(p), nil
}

func (c *capped) String() string {
	if c.truncated {
		return c.buf.String() + "\n[output truncated]"
	}
	return c.buf.String()
}

// Run returns a non-zero exit in Result.ExitCode with a nil error; err is for failure to start,
// cancellation or a signal kill.
func (OSRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) (Result, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.WaitDelay = waitDelay
	if ctx.Value(killGroupKey{}) != nil {
		// a host hook may start children: they share the group and die with git
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	}
	if in, ok := ctx.Value(stdinKey{}).([]byte); ok {
		cmd.Stdin = bytes.NewReader(in)
	}
	var stdout, stderr capped
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	res := Result{Stdout: stdout.String(), Stderr: stderr.String()}
	if err == nil {
		return res, nil
	}
	if cerr := ctx.Err(); cerr != nil {
		return res, fmt.Errorf("run %s: %w (%w)", name, cerr, err)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() >= 0 {
		res.ExitCode = ee.ExitCode()
		return res, nil
	}
	return res, fmt.Errorf("run %s: %w", name, err)
}

var passEnv = map[string]bool{
	"PATH": true, "HOME": true, "USER": true, "LOGNAME": true, "LANG": true, "SSH_AUTH_SOCK": true,
	"GNUPGHOME": true, "GPG_TTY": true, "XDG_RUNTIME_DIR": true, "XDG_CONFIG_HOME": true,
	"DBUS_SESSION_BUS_ADDRESS": true, "DISPLAY": true, "WAYLAND_DISPLAY": true,
}

// SafeEnv keeps only an allowlist of variables (no tokens, no GIT_*) and disables the system
// config and terminal prompts.
func SafeEnv(environ []string) []string {
	return append(passthrough(environ), "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
}

// passthrough keeps the allowlisted variables of environ.
func passthrough(environ []string) []string {
	var out []string
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if ok && passEnv[k] {
			out = append(out, kv)
		}
	}
	return out
}

var (
	osEnviron = os.Environ
	// testProtocolArgs is appended after safeArgs; tests use it to allow the file transport.
	testProtocolArgs []string
	// testWalkHook, if set, is called for every refs/ entry after it passed the checks (tests only).
	testWalkHook func(rel string)
	// maxRefEntries bounds the refs/ walk; a var only so tests can lower it.
	maxRefEntries = 200000
	// testCheckHook, if set, runs right before each identity re-check with its point
	// (checkBeforeExec, checkAfterExit, checkReadTip, checkOpenRoot); tests use it to mutate the repo at
	// exactly that point.
	testCheckHook func(point string)
	// baseMu serializes ShadowBase creation so no call sees it before its mode is fixed.
	baseMu sync.Mutex
)

// AllowLocalTransportsForTesting is for tests in other packages only and must never be called by
// production code: it additionally allows the file transport (local paths and file:// URLs) so
// tests can push to and fetch from local bare repos. ext:: and every other transport stay refused.
// It is not safe for concurrent use with Commit/Push/Fetch; call restore to undo it.
func AllowLocalTransportsForTesting() (restore func()) {
	prev := testProtocolArgs
	testProtocolArgs = []string{"-c", "protocol.file.allow=always"}
	return func() { testProtocolArgs = prev }
}

// Identity re-check points passed to the test hook.
const (
	checkBeforeExec = "before-exec"
	checkAfterExit  = "after-exit"
	checkReadTip    = "read-tip"  // ResolveBranchTip, between its path re-check and the ref read
	checkOpenRoot   = "open-root" // readBranchTip, between its check of the mapped root and the open
)

// SetCheckHookForTesting is for tests in other packages only and must never be called by
// production code: hook runs right before each identity re-check with the point name
// ("before-exec": the shadow is populated and git is about to start; "after-exit": git has
// exited; "read-tip": ResolveBranchTip is about to read the ref; "open-root": the mapped root was
// checked and is about to be opened). It is not safe for concurrent
// use with Commit/Push/Fetch; call restore to undo it.
func SetCheckHookForTesting(hook func(point string)) (restore func()) {
	prev := testCheckHook
	testCheckHook = hook
	return func() { testCheckHook = prev }
}

var safeArgs = []string{
	"-c", "core.hooksPath=/dev/null",
	"-c", "core.fsmonitor=false",
	"-c", "protocol.ext.allow=never",
	"-c", "core.logAllRefUpdates=false",
	"-c", "gc.auto=0",
	"-c", "maintenance.auto=false",
	"-c", "core.untrackedCache=false",
	"-c", "fetch.prune=false",
	"-c", "fetch.pruneTags=false",
	"-c", "protocol.allow=never",
	"-c", "protocol.https.allow=always",
	"-c", "protocol.ssh.allow=always",
	"-c", "http.lowSpeedLimit=1000",
	"-c", "http.lowSpeedTime=60"}

func hasControl(s string) bool { return strings.ContainsFunc(s, unicode.IsControl) }

func Commit(ctx context.Context, r Runner, repo Repo, message string, sign bool) (Result, error) {
	var argErr error
	switch {
	case strings.TrimSpace(message) == "":
		argErr = fmt.Errorf("%w: empty commit message", ErrInvalidArgument)
	case strings.ContainsRune(message, 0):
		argErr = fmt.Errorf("%w: commit message contains NUL", ErrInvalidArgument)
	case len(message) > maxMessage:
		argErr = fmt.Errorf("%w: commit message too large (%d bytes, max %d)", ErrInvalidArgument, len(message), maxMessage)
	}
	// run adds --no-verify after the subcommand unless host hooks are active.
	args := []string{"commit"}
	if sign {
		args = append(args, "-S")
	} else {
		args = append(args, "--no-gpg-sign")
	}
	return run(ctx, r, repo, true, true, append(args, "-m", message), argErr)
}

func checkURL(url string) error {
	if url == "" || strings.HasPrefix(url, "-") || hasControl(url) {
		return fmt.Errorf("%w: remote URL %q", ErrInvalidArgument, url)
	}
	return nil
}

// Lease turns Push into a force push that only succeeds while the remote branch is still at
// Expected; an empty Expected means the remote branch must not exist.
type Lease struct{ Expected string }

func validSHA(s string) bool { return (len(s) == 40 || len(s) == 64) && isLowerHex(s) }

func checkSHA(what, s string) error {
	if !validSHA(s) {
		return fmt.Errorf("%w: %s must be a full lowercase hex object id", ErrInvalidArgument, what)
	}
	return nil
}

// Push sends exactly commit sha to refs/heads/<branch> at url. A nil lease is a normal
// (fast-forward only) push; a non-nil lease is a --force-with-lease push.
func Push(ctx context.Context, r Runner, repo Repo, url, branch, sha string, lease *Lease) (Result, error) {
	return push(ctx, r, repo, false, "", url, branch, sha, lease)
}

// PushRemote is Push for the remote called name, whose verified URL is url. Without active host
// hooks it is exactly Push: git gets the explicit url. With active host hooks git is given the
// remote NAME instead, so a hook sees what git intends (`$1` the remote name, `$2` the URL, and
// the remote's tracking refs `refs/remotes/<name>/*` resolve for it): the shadow config gets a
// generated remote.<name>.url = url and nothing else for that remote, in particular no fetch
// refspec, so git never updates tracking refs (the shadow's refs are the sandbox-shared real
// ones), no pushurl, push, mirror or proxy keys. The push still goes to exactly url, because the
// name resolves only to that generated entry; the host's own global or system config must not
// define any remote.<name>.* for it (that would add URLs, refspecs or tracking updates): ErrHooks.
// name must pass gitsafe.ValidRemoteName and not end in a dot; the refspec stays sha:refs/heads/<branch>.
func PushRemote(ctx context.Context, r Runner, repo Repo, name, url, branch, sha string, lease *Lease) (Result, error) {
	return push(ctx, r, repo, true, name, url, branch, sha, lease)
}

func push(ctx context.Context, r Runner, repo Repo, byName bool, name, url, branch, sha string, lease *Lease) (Result, error) {
	url, route, urlErr := repo.routeURL(url)
	argErr := errors.Join(urlErr, checkSHA("commit", sha))
	if err := gitsafe.ValidRef(branch); err != nil {
		argErr = errors.Join(argErr, fmt.Errorf("%w: %w", ErrInvalidArgument, err))
	}
	var named *namedRemote
	if byName {
		if err := gitsafe.ValidRemoteName(name); err != nil || strings.HasSuffix(name, ".") {
			argErr = errors.Join(argErr, fmt.Errorf("%w: invalid remote name %q", ErrInvalidArgument, name))
		}
		named = &namedRemote{name: name, url: url}
	}
	// run adds --no-verify after the subcommand unless host hooks are active.
	args := []string{"push", "--no-recurse-submodules"}
	if lease != nil {
		if lease.Expected != "" {
			argErr = errors.Join(argErr, checkSHA("lease", lease.Expected))
		}
		args = append(args, "--force-with-lease=refs/heads/"+branch+":"+lease.Expected)
	}
	spec := sha + ":refs/heads/" + branch
	return runNamed(ctx, r, repo, false, true, named, route, append(args, "--", url, spec), argErr)
}

// namedRemote asks run to push by remote name when host hooks are active; the url is the last
// but one argument of args.
type namedRemote struct{ name, url string }

// ResolveBranchTip returns the commit refs/heads/<branch> points to in repo. The ref is read in
// pure Go beneath repo.Root (see readBranchTip), never by name through git; git only confirms in
// the shadow that the id names a commit.
func ResolveBranchTip(ctx context.Context, r Runner, repo Repo, branch string) (string, error) {
	sc := newScrubber(repo, "")
	if err := gitsafe.ValidRef(branch); err != nil {
		return "", sc.err(fmt.Errorf("%w: %w", ErrInvalidArgument, err))
	}
	sha, err := repo.readTip(branch)
	if err != nil {
		return "", sc.err(err)
	}
	res, err := run(ctx, r, repo, false, false, []string{"rev-parse", "--verify", "--quiet", "--end-of-options", sha + "^{commit}"}, nil)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 || strings.TrimSuffix(res.Stdout, "\n") != sha {
		return "", fmt.Errorf("%w: %q does not point at a commit", ErrUnknownBranch, branch)
	}
	return sha, nil
}

// readTip reads the branch tip beneath repo.Root. A read failure (including a vanished branch)
// while the repo paths no longer resolve to themselves is reported as tampering.
func (repo Repo) readTip(branch string) (string, error) {
	if err := repo.checkPaths(); err != nil {
		return "", err
	}
	if repo.Root == "" {
		return "", fmt.Errorf("%w: no mapped root given", ErrInvalidRepo)
	}
	_, hexLen := shadowConfig(repo.Entries)
	if err := repo.checkResolved(); err != nil {
		return "", err
	}
	if testCheckHook != nil {
		testCheckHook(checkReadTip)
	}
	sha, err := readBranchTip(repo.Root, repo.CommonDir, branch, hexLen)
	if err != nil {
		if terr := repo.checkResolved(); terr != nil {
			return "", errors.Join(terr, err)
		}
	}
	return sha, err
}

const (
	maxLooseRef  = 64 << 10
	maxPackedRef = 8 << 20
)

// readBranchTip returns the object id refs/heads/<branch> holds in the common dir, read through
// os.Root opened at root: no path component, symlink or not, can lead outside root, and only
// regular files are read (bounded, never blocking on a FIFO). A loose ref wins over packed-refs.
// The branch name must already be valid (gitsafe.ValidRef).
func readBranchTip(root, commonDir, branch string, hexLen int) (_ string, err error) {
	rel, err := filepath.Rel(root, commonDir)
	if err != nil || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("%w: common dir is not inside its mapped root", ErrInvalidRepo)
	}
	if resolved, err := filepath.EvalSymlinks(root); err != nil || resolved != root {
		return "", fmt.Errorf("%w: mapped root path must not contain symlinks", ErrInvalidRepo)
	}
	want, err := os.Stat(root)
	if err != nil {
		return "", fmt.Errorf("%w: stat mapped root: %w", ErrInvalidRepo, osCause(err))
	}
	if testCheckHook != nil {
		testCheckHook(checkOpenRoot)
	}
	rt, err := os.OpenRoot(root)
	if err != nil {
		return "", fmt.Errorf("%w: open mapped root: %w", ErrInvalidRepo, osCause(err))
	}
	defer closeInto(&err, rt)
	got, err := rt.Stat(".")
	if err != nil {
		return "", fmt.Errorf("%w: stat mapped root: %w", ErrInvalidRepo, osCause(err))
	}
	if !os.SameFile(want, got) {
		return "", fmt.Errorf("%w: mapped root was replaced while it was opened", ErrTampered)
	}
	cd := rt
	if rel != "." {
		if cd, err = rt.OpenRoot(rel); err != nil {
			return "", fmt.Errorf("%w: open <commondir> beneath its mapped root: %w", ErrInvalidRepo, osCause(err))
		}
		defer closeInto(&err, cd)
	}
	ref := "refs/heads/" + branch
	data, ok, err := readRootFile(cd, ref, maxLooseRef)
	if err != nil {
		return "", fmt.Errorf("%w: <commondir>/%s: %w", ErrInvalidRepo, ref, err)
	}
	if ok {
		s := strings.TrimSuffix(string(data), "\n")
		if strings.HasPrefix(s, "ref:") {
			return "", fmt.Errorf("%w: <commondir>/%s is a symbolic ref", ErrInvalidRepo, ref)
		}
		if len(s) != hexLen || !isLowerHex(s) {
			return "", fmt.Errorf("%w: <commondir>/%s does not hold an object id", ErrInvalidRepo, ref)
		}
		return s, nil
	}
	data, ok, err = readRootFile(cd, "packed-refs", maxPackedRef)
	if err != nil {
		return "", fmt.Errorf("%w: <commondir>/packed-refs: %w", ErrInvalidRepo, err)
	}
	tip := ""
	if ok {
		for line := range strings.SplitSeq(string(data), "\n") {
			sha, name, found := strings.Cut(line, " ")
			if !found || name != ref {
				continue
			}
			if tip != "" || len(sha) != hexLen || !isLowerHex(sha) {
				return "", fmt.Errorf("%w: malformed packed-refs entry for %s", ErrInvalidRepo, ref)
			}
			tip = sha
		}
	}
	if tip == "" {
		return "", fmt.Errorf("%w: %q is not a local branch", ErrUnknownBranch, branch)
	}
	return tip, nil
}

// readRootFile reads name beneath r if it is a regular file; a missing file (or a missing or
// non-directory parent) is ok=false. The open handle must be the file Lstat saw.
func readRootFile(r *os.Root, name string, limit int64) (data []byte, ok bool, err error) {
	fi, err := r.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, osCause(err)
	}
	if !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("not a regular file (%v)", fi.Mode().Type())
	}
	f, err := r.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false, osCause(err)
	}
	defer closeInto(&err, f)
	st, err := f.Stat()
	if err != nil {
		return nil, false, osCause(err)
	}
	if !os.SameFile(fi, st) {
		return nil, false, errors.New("replaced while being read")
	}
	data, err = readOpen(f, limit)
	return data, err == nil, err
}

// closeInto closes c and reports a close error through *err unless it already holds one.
func closeInto(err *error, c io.Closer) {
	if cerr := c.Close(); cerr != nil && *err == nil {
		*err = fmt.Errorf("close: %w", osCause(cerr))
	}
}

// RemoteTip returns the commit refs/heads/<branch> points to at url, or "" if it does not exist.
func RemoteTip(ctx context.Context, r Runner, repo Repo, url, branch string) (string, error) {
	url, route, argErr := repo.routeURL(url)
	if err := gitsafe.ValidRef(branch); err != nil {
		argErr = errors.Join(argErr, fmt.Errorf("%w: %w", ErrInvalidArgument, err))
	}
	ref := "refs/heads/" + branch
	res, err := runRemote(ctx, r, repo, route, []string{"ls-remote", "--exit-code", "--", url, ref}, argErr)
	if err != nil {
		return "", err
	}
	switch res.ExitCode {
	case 0:
	case 2:
		return "", nil
	default:
		return "", fmt.Errorf("%w: ls-remote exit %d: %s", ErrRemote, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	tip := ""
	for line := range strings.SplitSeq(strings.TrimSuffix(res.Stdout, "\n"), "\n") {
		sha, name, ok := strings.Cut(line, "\t")
		if !ok || name != ref {
			continue
		}
		if tip != "" || !validSHA(sha) {
			return "", fmt.Errorf("%w: unexpected ls-remote output", ErrRemote)
		}
		tip = sha
	}
	return tip, nil
}

func Fetch(ctx context.Context, r Runner, repo Repo, url, remoteName string) (Result, error) {
	url, route, argErr := repo.routeURL(url)
	if err := gitsafe.ValidRemoteName(remoteName); err != nil {
		argErr = fmt.Errorf("%w: %w", ErrInvalidArgument, err)
	}
	spec := "+refs/heads/*:refs/remotes/" + remoteName + "/*"
	return runRemote(ctx, r, repo, route, []string{"fetch", "--no-recurse-submodules", "--no-tags", "--", url, spec}, argErr)
}

// run never execs when argErr is set; output and errors (hook output included) are scrubbed of
// host paths. hooks marks the operations (commit, push) that give host hooks a chance to run.
func run(ctx context.Context, r Runner, repo Repo, commit, hooks bool, args []string, argErr error) (Result, error) {
	return runNamed(ctx, r, repo, commit, hooks, nil, nil, args, argErr)
}

// runRemote is run for a network call without hooks whose URL went through routeURL.
func runRemote(ctx context.Context, r Runner, repo Repo, route *httpsRoute, args []string, argErr error) (Result, error) {
	return runNamed(ctx, r, repo, false, false, nil, route, args, argErr)
}

func runNamed(ctx context.Context, r Runner, repo Repo, commit, hooks bool, named *namedRemote, route *httpsRoute, args []string, argErr error) (Result, error) {
	if argErr != nil {
		return Result{}, newScrubber(repo, "").err(argErr)
	}
	var shadow string
	res, err := runShadow(ctx, r, repo, commit, hooks, named, route, args, &shadow)
	sc := newScrubber(repo, shadow)
	res.Stdout, res.Stderr = sc.scrub(res.Stdout), sc.scrub(res.Stderr)
	return res, sc.err(err)
}

func runShadow(ctx context.Context, r Runner, repo Repo, commit, hooks bool, named *namedRemote, route *httpsRoute, args []string, shadowOut *string) (res Result, err error) {
	if err := repo.checkPaths(); err != nil {
		return Result{}, err
	}
	// Host hooks (commit and push only): without any, git runs exactly as it always did, with
	// --no-verify and core.hooksPath=/dev/null.
	var hk hostHooks
	var extra [][2]string
	if hooks && (repo.HostHooks || repo.RequirePrePush && !commit) {
		remoteName := ""
		if named != nil {
			remoteName = named.name
		}
		if hk, err = discoverHooks(ctx, repo, remoteName); err != nil {
			return Result{}, err
		}
		if repo.RequirePrePush && !commit && !hk.hasPrePush() {
			return Result{}, ErrNoPrePush
		}
		if extra, err = hk.shadowExtra(repo); err != nil {
			return Result{}, err
		}
		if named != nil && hk.active() {
			// push by name: git resolves it only to this generated entry (no fetch refspec)
			args = slices.Clone(args)
			args[len(args)-2] = named.name
			extra = append(extra, [2]string{"remote." + named.name + ".url", named.url})
		}
	}
	if hooks && !hk.active() {
		args = slices.Insert(slices.Clone(args), 1, "--no-verify")
	}
	kv, hexLen := shadowConfig(repo.Entries)
	base, err := prepareBase(repo)
	if err != nil {
		return Result{}, err
	}

	shadow, err := os.MkdirTemp(base, "gk-")
	if err != nil {
		return Result{}, fmt.Errorf("create shadow git dir: %w", osCause(err))
	}
	*shadowOut = shadow
	defer func() {
		if rerr := os.RemoveAll(shadow); rerr != nil {
			err = errors.Join(err, fmt.Errorf("remove shadow git dir: %w", osCause(rerr)))
		}
	}()
	// The config does not depend on the repo's current state: write it before taking the lock.
	if err := prepareShadow(ctx, shadow, base, kv, slices.Concat(extra, route.config())); err != nil {
		return Result{}, err
	}

	// Everything from the first look at the repo to the check after git exited runs under the
	// per-repository lock.
	if held, _ := ctx.Value(heldRepoLock{}).(string); held == "" || held != filepath.Clean(repo.CommonDir) {
		unlock, err := lockRepo(ctx, repo.CommonDir)
		if err != nil {
			return Result{}, err
		}
		defer unlock()
	}
	if err := repo.checkResolved(); err != nil {
		return Result{}, err
	}
	snap, err := repo.identity(commit)
	if err != nil {
		return Result{}, err
	}
	packed, err := checkLayout(repo, commit)
	if err != nil {
		return Result{}, err
	}
	head, detached, err := readHead(repo.GitDir, hexLen)
	if err != nil {
		return Result{}, err
	}
	if commit && detached {
		return Result{}, ErrDetachedHead
	}
	if err := repo.checkIdentity(snap); err != nil {
		return Result{}, err
	}
	if err := linkShadow(shadow, repo, head, packed); err != nil {
		return Result{}, err
	}

	env := append(route.env(SafeEnv(osEnviron())), "GIT_PROTOCOL_FROM_USER=0", "GIT_DIR="+shadow, "GIT_WORK_TREE="+repo.WorkTree)
	if commit {
		env = append(env, "GIT_INDEX_FILE="+filepath.Join(repo.GitDir, "index"))
	}
	var attrArgs []string
	if repo.AttrSource != "" {
		env = append(env, "GIT_ATTR_SOURCE="+repo.AttrSource)
		attrArgs = []string{"-c", "core.attributesFile=/dev/null"}
	}
	argv := slices.Concat(hk.argsFor(), route.args(), attrArgs, testProtocolArgs, args)
	if testCheckHook != nil {
		testCheckHook(checkBeforeExec)
	}
	if err := repo.checkIdentity(snap); err != nil {
		return Result{}, err
	}
	runCtx := ctx
	if hk.active() {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(context.WithValue(ctx, killGroupKey{}, true), hookTimeout)
		defer cancel()
	}
	res, err = r.Run(runCtx, repo.WorkTree, env, "git", argv...)
	if testCheckHook != nil {
		testCheckHook(checkAfterExit)
	}
	if terr := repo.checkIdentity(snap); terr != nil {
		return res, errors.Join(fmt.Errorf("%w; the git operation may already have taken effect", terr), err)
	}
	return res, err
}

// repoLock serializes the git runs of one repository; refs counts holders and waiters so the
// map entry is removed when nobody uses it.
type repoLock struct {
	sem  chan struct{}
	refs int
}

var (
	repoLocksMu sync.Mutex
	repoLocks   = map[string]*repoLock{}
)

// lockRepo takes the per-repository lock for key (the common dir) or returns ctx's error.
func lockRepo(ctx context.Context, key string) (unlock func(), err error) {
	key = filepath.Clean(key)
	repoLocksMu.Lock()
	l := repoLocks[key]
	if l == nil {
		l = &repoLock{sem: make(chan struct{}, 1)}
		repoLocks[key] = l
	}
	l.refs++
	repoLocksMu.Unlock()
	release := func() {
		repoLocksMu.Lock()
		defer repoLocksMu.Unlock()
		if l.refs--; l.refs == 0 {
			delete(repoLocks, key)
		}
	}
	select {
	case l.sem <- struct{}{}:
		return func() { <-l.sem; release() }, nil
	case <-ctx.Done():
		release()
		return nil, fmt.Errorf("wait for the repository lock: %w", ctx.Err())
	}
}

// identEntry is one recorded repository path; fi is nil when it did not exist.
type identEntry struct {
	name, path string
	fi         fs.FileInfo
	// rewritten marks a file other git commands legitimately replace (packed-refs, index): only
	// its type is checked, not its identity.
	rewritten bool
}

// identity records what checkIdentity later compares against.
func (repo Repo) identity(commit bool) ([]identEntry, error) {
	snap := []identEntry{
		{name: "<worktree>", path: repo.WorkTree},
		{name: "<gitdir>", path: repo.GitDir},
		{name: "<commondir>", path: repo.CommonDir},
		{name: "<commondir>/objects", path: filepath.Join(repo.CommonDir, "objects")},
		{name: "<commondir>/refs", path: filepath.Join(repo.CommonDir, "refs")},
		{name: "<commondir>/packed-refs", path: filepath.Join(repo.CommonDir, "packed-refs"), rewritten: true},
	}
	if commit {
		snap = append(snap, identEntry{name: "<gitdir>/index", path: filepath.Join(repo.GitDir, "index"), rewritten: true})
	}
	for i, e := range snap {
		fi, err := os.Lstat(e.path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return nil, fmt.Errorf("%w: %s: %w", ErrInvalidRepo, e.name, osCause(err))
		default:
			snap[i].fi = fi
		}
	}
	return snap, nil
}

// checkIdentity returns ErrTampered unless the repo paths still resolve to themselves and every
// recorded entry is still the same file (or still absent) and not a symlink; a rewritten entry
// only has to be a regular file or absent.
func (repo Repo) checkIdentity(snap []identEntry) error {
	if err := repo.checkResolved(); err != nil {
		if errors.Is(err, ErrTampered) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrTampered, err)
	}
	for _, e := range snap {
		fi, err := os.Lstat(e.path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: %s: %w", ErrTampered, e.name, osCause(err))
		}
		exists := err == nil
		switch {
		case exists && fi.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("%w: %s is now a symlink", ErrTampered, e.name)
		case e.rewritten:
			if exists && !fi.Mode().IsRegular() {
				return fmt.Errorf("%w: %s is no longer a regular file", ErrTampered, e.name)
			}
		case (e.fi != nil) != exists || (exists && !os.SameFile(e.fi, fi)):
			return fmt.Errorf("%w: %s was replaced", ErrTampered, e.name)
		}
	}
	return nil
}

// osCause drops the path an os error embeds, keeping the errno for errors.Is.
func osCause(err error) error {
	if errno, ok := errors.AsType[syscall.Errno](err); ok {
		return errno
	}
	return err
}

func (repo Repo) checkPaths() error {
	for _, p := range []struct{ name, path string }{
		{"work tree", repo.WorkTree}, {"git dir", repo.GitDir}, {"common dir", repo.CommonDir},
	} {
		if !filepath.IsAbs(p.path) || filepath.Clean(p.path) != p.path {
			return fmt.Errorf("%w: %s path must be absolute and clean", ErrInvalidRepo, p.name)
		}
	}
	if repo.Root != "" && (!filepath.IsAbs(repo.Root) || filepath.Clean(repo.Root) != repo.Root || !within(repo.Root, repo.CommonDir)) {
		return fmt.Errorf("%w: mapped root must be absolute, clean and contain the common dir", ErrInvalidRepo)
	}
	return nil
}

// checkResolved refuses a repo whose paths no longer resolve to themselves: a component was
// swapped for a symlink after the caller resolved and checked them.
func (repo Repo) checkResolved() error {
	for _, p := range []struct{ name, path string }{
		{"work tree", repo.WorkTree}, {"git dir", repo.GitDir}, {"common dir", repo.CommonDir},
	} {
		rp, err := filepath.EvalSymlinks(p.path)
		if err != nil {
			return fmt.Errorf("%w: re-resolve %s: %w", ErrInvalidRepo, p.name, osCause(err))
		}
		if rp != p.path {
			return fmt.Errorf("%w: %s changed since it was checked (it now resolves elsewhere)", ErrTampered, p.name)
		}
	}
	return nil
}

func lastEntry(entries []gitsafe.Entry, key string) (string, bool) {
	for _, e := range slices.Backward(entries) {
		if strings.EqualFold(e.Key, key) {
			return e.Value, true
		}
	}
	return "", false
}

// shadowConfig returns the only key/value pairs the shadow config gets, and the object id length.
// Repo-local user.* entries are never copied: author and committer always come from the host's
// global (or includeIf) identity, which also picks the signing key.
func shadowConfig(entries []gitsafe.Entry) ([][2]string, int) {
	version := "0"
	if v, ok := lastEntry(entries, "core.repositoryformatversion"); ok && (v == "0" || v == "1") {
		version = v
	}
	kv := [][2]string{{"core.repositoryformatversion", version}}
	hexLen := 40
	if f, ok := lastEntry(entries, "extensions.objectformat"); ok && version == "1" && (f == "sha1" || f == "sha256") {
		kv = append(kv, [2]string{"extensions.objectformat", f})
		if f == "sha256" {
			hexLen = 64
		}
	}
	filemode := "true"
	if v, ok := lastEntry(entries, "core.filemode"); ok && (v == "true" || v == "false") {
		filemode = v
	}
	return append(kv, [2]string{"core.bare", "false"}, [2]string{"core.filemode", filemode}), hexLen
}

func within(root, p string) bool {
	return p == root || strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/")
}

// resolveBase resolves the parent of ShadowBase (ShadowBase itself may not exist yet).
func resolveBase(base string) (string, error) {
	parent, err := filepath.EvalSymlinks(filepath.Dir(base))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(base)), nil
}

// prepareBase resolves ShadowBase, refuses any overlap with the repo dirs (checked before
// anything is created) and ensures it is a 0700 directory owned by us.
func prepareBase(repo Repo) (string, error) {
	base := repo.ShadowBase
	if !filepath.IsAbs(base) || filepath.Clean(base) != base || base == "/" {
		return "", fmt.Errorf("%w: must be absolute and clean", ErrShadowBase)
	}
	resolved, err := resolveBase(base)
	if err != nil {
		return "", fmt.Errorf("%w: resolve parent: %w", ErrShadowBase, osCause(err))
	}
	for _, p := range []struct{ name, path string }{
		{"work tree", repo.WorkTree}, {"git dir", repo.GitDir}, {"common dir", repo.CommonDir},
	} {
		rp, err := filepath.EvalSymlinks(p.path)
		if err != nil {
			return "", fmt.Errorf("%w: resolve %s: %w", ErrInvalidRepo, p.name, osCause(err))
		}
		if within(rp, resolved) || within(resolved, rp) {
			return "", fmt.Errorf("%w: overlaps the repository %s", ErrShadowBase, p.name)
		}
	}
	baseMu.Lock()
	defer baseMu.Unlock()
	if err := os.Mkdir(resolved, 0o700); err == nil {
		// umask may have stripped bits; 0700 is what we want, not what umask allows.
		if err := os.Chmod(resolved, 0o700); err != nil { //nolint:gosec // directory: owner-only rwx, the search bit is required
			return "", fmt.Errorf("%w: chmod: %w", ErrShadowBase, osCause(err))
		}
	} else if !errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("%w: create: %w", ErrShadowBase, osCause(err))
	}
	fi, err := os.Lstat(resolved)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrShadowBase, osCause(err))
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%w: not a directory (%v)", ErrShadowBase, fi.Mode().Type())
	}
	if fi.Mode().Perm() != 0o700 {
		return "", fmt.Errorf("%w: mode %v, want 0700", ErrShadowBase, fi.Mode().Perm())
	}
	if !ownedByUs(fi) {
		return "", fmt.Errorf("%w: not owned by the current user", ErrShadowBase)
	}
	return resolved, nil
}

func ownedByUs(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// realEntry reports whether t is the type of a regular file or a directory (not a symlink etc.).
func realEntry(t fs.FileMode) bool { return t == 0 || t == fs.ModeDir }

// checkLayout verifies the real paths the shadow links to and reports whether packed-refs exists.
func checkLayout(repo Repo, commit bool) (bool, error) {
	for _, d := range []string{"objects", "refs"} {
		fi, err := os.Lstat(filepath.Join(repo.CommonDir, d))
		if err != nil {
			return false, fmt.Errorf("%w: <commondir>/%s: %w", ErrInvalidRepo, d, osCause(err))
		}
		if !fi.IsDir() {
			return false, fmt.Errorf("%w: <commondir>/%s is not a directory (%v)", ErrInvalidRepo, d, fi.Mode().Type())
		}
	}
	if err := checkRefsTree(repo.CommonDir); err != nil {
		return false, err
	}
	ents, err := os.ReadDir(filepath.Join(repo.CommonDir, "objects"))
	if err != nil {
		return false, fmt.Errorf("%w: <commondir>/objects: %w", ErrInvalidRepo, osCause(err))
	}
	for _, e := range ents {
		if !realEntry(e.Type()) {
			return false, fmt.Errorf("%w: <commondir>/objects/%q is not a regular file or directory (%v)", ErrInvalidRepo, e.Name(), e.Type())
		}
	}
	if _, err := os.Lstat(filepath.Join(repo.CommonDir, "objects", "info", "alternates")); err == nil {
		return false, fmt.Errorf("%w: object alternates are not supported (<commondir>/objects/info/alternates)", ErrInvalidRepo)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("%w: <commondir>/objects/info/alternates: %w", ErrInvalidRepo, osCause(err))
	}
	packed, err := regularOrAbsent(filepath.Join(repo.CommonDir, "packed-refs"), "<commondir>/packed-refs")
	if err != nil {
		return false, err
	}
	if commit {
		if _, err := regularOrAbsent(filepath.Join(repo.GitDir, "index"), "<gitdir>/index"); err != nil {
			return false, err
		}
	}
	return packed, nil
}

// checkRefsTree walks refs/ without following symlinks and refuses anything but real
// directories and regular files.
func checkRefsTree(commonDir string) error {
	root := filepath.Join(commonDir, "refs")
	n := 0
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		rel := "refs"
		if r, rerr := filepath.Rel(commonDir, p); rerr == nil {
			rel = r
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil // pruned concurrently (e.g. git branch -d removing an empty dir)
		}
		if err != nil {
			return fmt.Errorf("%w: <commondir>/%q: %w", ErrInvalidRepo, rel, osCause(err))
		}
		n++
		if n > maxRefEntries {
			return fmt.Errorf("%w: more than %d entries under <commondir>/refs", ErrInvalidRepo, maxRefEntries)
		}
		if !realEntry(d.Type()) {
			return fmt.Errorf("%w: <commondir>/%q is not a regular file or directory (%v)", ErrInvalidRepo, rel, d.Type())
		}
		if testWalkHook != nil {
			testWalkHook(rel)
		}
		return nil
	})
}

func regularOrAbsent(p, name string) (bool, error) {
	fi, err := os.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("%w: %s: %w", ErrInvalidRepo, name, osCause(err))
	case !fi.Mode().IsRegular():
		return false, fmt.Errorf("%w: %s is not a regular file (%v)", ErrInvalidRepo, name, fi.Mode().Type())
	}
	return true, nil
}

// readRegular is a local equivalent of pathmap's unexported openRegularFile/readFileLimit: it
// never follows a final symlink or blocks on a FIFO, checks the open handle is a regular file
// and bounds the size. Errors carry no path.
func readRegular(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, osCause(err)
	}
	data, err := readOpen(f, limit)
	if cerr := f.Close(); err == nil && cerr != nil {
		err = osCause(cerr)
	}
	return data, err
}

func readOpen(f *os.File, limit int64) ([]byte, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, osCause(err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file (%v)", fi.Mode().Type())
	}
	if fi.Size() > limit {
		return nil, fmt.Errorf("too large (%d bytes, max %d)", fi.Size(), limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, osCause(err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("too large (max %d bytes)", limit)
	}
	return data, nil
}

func isLowerHex(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return (r < '0' || r > '9') && (r < 'a' || r > 'f') })
}

// readHead returns the canonical shadow HEAD content and whether it is detached.
func readHead(gitDir string, hexLen int) (string, bool, error) {
	data, err := readRegular(filepath.Join(gitDir, "HEAD"), maxHead)
	if err != nil {
		return "", false, fmt.Errorf("%w: <gitdir>/HEAD: %w", ErrInvalidHead, err)
	}
	// ValidRef and the hex check reject any further newline, CR or NUL.
	s := strings.TrimSuffix(string(data), "\n")
	if name, ok := strings.CutPrefix(s, "ref: refs/heads/"); ok {
		if err := gitsafe.ValidRef(name); err != nil {
			return "", false, fmt.Errorf("%w: %w", ErrInvalidHead, err)
		}
		return "ref: refs/heads/" + name + "\n", false, nil
	}
	if len(s) == hexLen && isLowerHex(s) {
		return s + "\n", true, nil
	}
	return "", false, fmt.Errorf("%w: %q is neither a local branch ref nor an object id", ErrInvalidHead, s)
}

func prepareShadow(ctx context.Context, shadow, base string, kv, extra [][2]string) error {
	// MkdirTemp honours umask; make the mode exact.
	if err := os.Chmod(shadow, 0o700); err != nil { //nolint:gosec // directory: owner-only rwx, git needs the search bit
		return fmt.Errorf("chmod shadow git dir: %w", osCause(err))
	}
	return writeConfig(ctx, shadow, base, kv, extra)
}

// linkShadow writes the validated HEAD and links the real objects, refs and packed-refs.
func linkShadow(shadow string, repo Repo, head string, packed bool) error {
	f, err := os.OpenFile(filepath.Join(shadow, "HEAD"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("write shadow HEAD: %w", osCause(err))
	}
	_, werr := f.WriteString(head)
	if err := errors.Join(werr, f.Close()); err != nil {
		return fmt.Errorf("write shadow HEAD: %w", osCause(err))
	}
	links := []string{"objects", "refs"}
	if packed {
		links = append(links, "packed-refs")
	}
	for _, l := range links {
		if err := os.Symlink(filepath.Join(repo.CommonDir, l), filepath.Join(shadow, l)); err != nil {
			return fmt.Errorf("link shadow %s: %w", l, osCause(err))
		}
	}
	return nil
}

// writeConfig lets git write (and quote) every value, passed as arguments; no config text is ever
// formatted by hand, so nothing from the repo can inject a key. kv are set; extra (host hook
// entries and copied repo keys, possibly multi-valued) are added.
func writeConfig(ctx context.Context, shadow, base string, kv, extra [][2]string) error {
	path := filepath.Join(shadow, "config")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		return fmt.Errorf("create shadow config: %w", osCause(err))
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("chmod shadow config: %w", osCause(err))
	}
	env := append(SafeEnv(osEnviron()), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CEILING_DIRECTORIES="+base)
	write := func(add bool, e [2]string) error {
		args := []string{"config", "--file", path}
		if add {
			args = append(args, "--add")
		}
		cmd := exec.CommandContext(ctx, "git", append(args, "--", e[0], e[1])...) //nolint:gosec // fixed git binary, no shell; key and value are separate argv entries after --
		cmd.Dir = shadow
		cmd.Env = env
		var out capped
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Run(); err != nil {
			if cerr := ctx.Err(); cerr != nil {
				return fmt.Errorf("write shadow config %s: %w (%w)", e[0], cerr, err)
			}
			return fmt.Errorf("write shadow config %s: %w: %s", e[0], err, strings.TrimSpace(out.String()))
		}
		return nil
	}
	for _, e := range kv {
		if err := write(false, e); err != nil {
			return err
		}
	}
	for _, e := range extra {
		if err := write(true, e); err != nil {
			return err
		}
	}
	return nil
}

// SweepShadows removes leftover per-call shadow dirs (gk-* directories directly under base owned
// by the current user and last modified more than olderThan ago). It never follows symlinks and
// never touches other names. A dir ages by its mtime, which stops changing once the shadow is
// populated, so olderThan must exceed the longest possible Commit/Push/Fetch duration (the caller's
// context timeout). Nothing in this package calls it; the app must call it at startup, before
// any Commit/Push/Fetch runs, with a safe value such as one hour.
func SweepShadows(base string, olderThan time.Duration) error {
	if olderThan <= 0 {
		return fmt.Errorf("%w: olderThan must be positive", ErrInvalidArgument)
	}
	if !filepath.IsAbs(base) || filepath.Clean(base) != base || base == "/" {
		return fmt.Errorf("%w: must be absolute and clean", ErrShadowBase)
	}
	fi, err := os.Lstat(base)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrShadowBase, osCause(err))
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: not a directory (%v)", ErrShadowBase, fi.Mode().Type())
	}
	ents, err := os.ReadDir(base)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrShadowBase, osCause(err))
	}
	cutoff := time.Now().Add(-olderThan)
	var errs []error
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), "gk-") {
			continue
		}
		info, err := e.Info() // lstat
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("stat %q: %w", e.Name(), osCause(err)))
			continue
		}
		if !info.IsDir() || !ownedByUs(info) || !info.ModTime().Before(cutoff) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(base, e.Name())); err != nil {
			errs = append(errs, fmt.Errorf("remove %q: %w", e.Name(), osCause(err)))
		}
	}
	return errors.Join(errs...)
}

type scrubPair struct{ path, token string }

type scrubber []scrubPair

// Scrub replaces the repo's host paths (and their symlink-resolved forms) in s with
// <worktree>, <gitdir>, <commondir>, <shadow>, and the user's home dir with ~. Longest paths go
// first, and only whole path components are replaced (/a/b never matches inside /a/bc).
func (repo Repo) Scrub(s string) string { return newScrubber(repo, "").scrub(s) }

func newScrubber(repo Repo, shadow string) scrubber {
	var sc scrubber
	add := func(p, token string) {
		if p == "" || !filepath.IsAbs(p) {
			return
		}
		for _, v := range []string{filepath.Clean(p), p} {
			if v != "/" && !slices.Contains(sc, scrubPair{v, token}) {
				sc = append(sc, scrubPair{v, token})
			}
		}
		if rp, err := filepath.EvalSymlinks(p); err == nil && rp != "/" {
			sc = append(sc, scrubPair{rp, token})
		} else if rp, err := resolveBase(filepath.Clean(p)); err == nil && rp != "/" {
			sc = append(sc, scrubPair{rp, token})
		}
	}
	add(shadow, "<shadow>")
	add(repo.GitDir, "<gitdir>")
	add(repo.CommonDir, "<commondir>")
	add(repo.WorkTree, "<worktree>")
	add(repo.ShadowBase, "<shadow>")
	if h, err := os.UserHomeDir(); err == nil {
		add(h, "~")
	}
	add(os.Getenv("HOME"), "~")
	slices.SortStableFunc(sc, func(a, b scrubPair) int { return cmp.Compare(len(b.path), len(a.path)) })
	return sc
}

func isNameByte(c byte) bool {
	return c >= 0x80 || c == '.' || c == '_' || c == '-' || c == '+' || c == '~' || c == '@' || c == '%' ||
		('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

func replacePath(s, p, token string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, p)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		end := i + len(p)
		startOK := i == 0 || (s[i-1] != '/' && !isNameByte(s[i-1]))
		endOK := end == len(s) || s[end] == '/' || !isNameByte(s[end])
		if startOK && endOK {
			b.WriteString(s[:i])
			b.WriteString(token)
			s = s[end:]
		} else {
			b.WriteString(s[:i+1])
			s = s[i+1:]
		}
	}
}

func (sc scrubber) scrub(s string) string {
	for _, p := range sc {
		s = replacePath(s, p.path, p.token)
	}
	return s
}

// scrubbedError carries a path-free message; it unwraps only to the package sentinels, context
// errors and the errno, never to errors whose text embeds host paths.
type scrubbedError struct {
	msg    string
	causes []error
}

func (e *scrubbedError) Error() string   { return e.msg }
func (e *scrubbedError) Unwrap() []error { return e.causes }

var sentinels = []error{
	ErrInvalidArgument, ErrInvalidRepo, ErrInvalidHead, ErrDetachedHead, ErrShadowBase, ErrUnknownBranch, ErrRemote,
	ErrTampered, ErrHooks, ErrHTTPSHelper, context.Canceled, context.DeadlineExceeded, exec.ErrNotFound,
}

func (sc scrubber) err(err error) error {
	if err == nil {
		return nil
	}
	var causes []error
	for _, s := range sentinels {
		if errors.Is(err, s) {
			causes = append(causes, s)
		}
	}
	if errno, ok := errors.AsType[syscall.Errno](err); ok {
		causes = append(causes, errno)
	}
	return &scrubbedError{msg: sc.scrub(err.Error()), causes: causes}
}
