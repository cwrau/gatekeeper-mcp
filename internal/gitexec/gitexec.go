// Package gitexec runs git on the host for a repository shared with a hostile sandbox.
//
// git never runs against the sandbox-controlled git dir. Every call builds a fresh private
// shadow GIT_DIR under Repo.ShadowBase holding only: a config generated from a few verified
// values, a validated copy of HEAD, and symlinks to the real objects, refs and packed-refs.
// Repo config, config.worktree, hooks, info/, logs and worktrees are never visible to git; a repo
// with objects/info/alternates is refused. Commit uses the real index via GIT_INDEX_FILE.
// Only the https and ssh transports are allowed.
//
// Repo paths are re-resolved right before the shadow is built and must still equal the resolved
// paths the caller checked; a component swapped for a symlink in the meantime (e.g. .git now
// pointing at another host repo) is refused. Residual window: a swap between that re-check and
// git opening the paths is not detected (an fd-based openat2 design is future hardening). At worst
// host git then operates on another host repo the host user can reach (that repo's integrity, or
// pushing its objects to the policy-allowed remote); never code execution or credential exposure,
// because git only ever sees the generated shadow config with hooks disabled. Pushes name an
// explicit commit, so a pushed foreign repo would have to contain the approved commit.
//
// Before git starts, the whole refs/ tree and the top level of objects/ are checked to contain
// only real directories and regular files (no symlinks, FIFOs, devices), so git cannot be steered
// into another host repo. Residual window: the sandbox can still swap an entry for a symlink
// between that check and git's use. This is data integrity only: through refs git can only create
// files holding a 41-byte object id at a path named by a ValidRef branch name (never dot-files),
// and object file names are hash-derived.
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
)

// Repo describes a verified repository. All paths are absolute and already symlink-resolved.
// Entries are the repo-local config entries that passed gitsafe.CheckConfig. ShadowBase must
// live in the same directory tree as the repo (the host's includeIf gitdir rules pick identity
// and signing key from the shadow path) but outside WorkTree, GitDir and CommonDir.
type Repo struct {
	WorkTree   string
	GitDir     string
	CommonDir  string
	Entries    []gitsafe.Entry
	ShadowBase string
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
	var out []string
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if ok && passEnv[k] {
			out = append(out, kv)
		}
	}
	return append(out, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
}

var (
	osEnviron = os.Environ
	// testProtocolArgs is appended after safeArgs; tests use it to allow the file transport.
	testProtocolArgs []string
	// testWalkHook, if set, is called for every refs/ entry after it passed the checks (tests only).
	testWalkHook func(rel string)
	// maxRefEntries bounds the refs/ walk; a var only so tests can lower it.
	maxRefEntries = 200000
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
}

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
	args := []string{"commit", "--no-verify"}
	if sign {
		args = append(args, "-S")
	} else {
		args = append(args, "--no-gpg-sign")
	}
	return run(ctx, r, repo, true, append(args, "-m", message), argErr)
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
	argErr := errors.Join(checkURL(url), checkSHA("commit", sha))
	if err := gitsafe.ValidRef(branch); err != nil {
		argErr = errors.Join(argErr, fmt.Errorf("%w: %w", ErrInvalidArgument, err))
	}
	args := []string{"push", "--no-verify", "--no-recurse-submodules"}
	if lease != nil {
		if lease.Expected != "" {
			argErr = errors.Join(argErr, checkSHA("lease", lease.Expected))
		}
		args = append(args, "--force-with-lease=refs/heads/"+branch+":"+lease.Expected)
	}
	spec := sha + ":refs/heads/" + branch
	return run(ctx, r, repo, false, append(args, "--", url, spec), argErr)
}

// ResolveBranchTip returns the commit refs/heads/<branch> points to in repo.
func ResolveBranchTip(ctx context.Context, r Runner, repo Repo, branch string) (string, error) {
	var argErr error
	if err := gitsafe.ValidRef(branch); err != nil {
		argErr = fmt.Errorf("%w: %w", ErrInvalidArgument, err)
	}
	res, err := run(ctx, r, repo, false, []string{"rev-parse", "--verify", "--quiet", "--end-of-options", "refs/heads/" + branch + "^{commit}"}, argErr)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("%w: %q is not a local branch pointing at a commit", ErrUnknownBranch, branch)
	}
	sha := strings.TrimSuffix(res.Stdout, "\n")
	if !validSHA(sha) {
		return "", fmt.Errorf("%w: unexpected rev-parse output", ErrInvalidRepo)
	}
	return sha, nil
}

// RemoteTip returns the commit refs/heads/<branch> points to at url, or "" if it does not exist.
func RemoteTip(ctx context.Context, r Runner, repo Repo, url, branch string) (string, error) {
	argErr := checkURL(url)
	if err := gitsafe.ValidRef(branch); err != nil {
		argErr = errors.Join(argErr, fmt.Errorf("%w: %w", ErrInvalidArgument, err))
	}
	ref := "refs/heads/" + branch
	res, err := run(ctx, r, repo, false, []string{"ls-remote", "--exit-code", "--", url, ref}, argErr)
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
	for _, line := range strings.Split(strings.TrimSuffix(res.Stdout, "\n"), "\n") {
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
	argErr := checkURL(url)
	if err := gitsafe.ValidRemoteName(remoteName); err != nil {
		argErr = fmt.Errorf("%w: %w", ErrInvalidArgument, err)
	}
	spec := "+refs/heads/*:refs/remotes/" + remoteName + "/*"
	return run(ctx, r, repo, false, []string{"fetch", "--no-recurse-submodules", "--no-tags", "--", url, spec}, argErr)
}

// run never execs when argErr is set; output and errors are scrubbed of host paths.
func run(ctx context.Context, r Runner, repo Repo, commit bool, args []string, argErr error) (Result, error) {
	if argErr != nil {
		return Result{}, newScrubber(repo, "").err(argErr)
	}
	var shadow string
	res, err := runShadow(ctx, r, repo, commit, args, &shadow)
	sc := newScrubber(repo, shadow)
	res.Stdout, res.Stderr = sc.scrub(res.Stdout), sc.scrub(res.Stderr)
	return res, sc.err(err)
}

func runShadow(ctx context.Context, r Runner, repo Repo, commit bool, args []string, shadowOut *string) (res Result, err error) {
	if err := repo.checkPaths(); err != nil {
		return Result{}, err
	}
	kv, hexLen, err := shadowConfig(repo.Entries)
	if err != nil {
		return Result{}, err
	}
	base, err := prepareBase(repo)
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
	if err := repo.checkResolved(); err != nil {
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
	if err := populate(ctx, shadow, base, repo, kv, head, packed); err != nil {
		return Result{}, err
	}

	env := append(SafeEnv(osEnviron()), "GIT_PROTOCOL_FROM_USER=0", "GIT_DIR="+shadow, "GIT_WORK_TREE="+repo.WorkTree)
	if commit {
		env = append(env, "GIT_INDEX_FILE="+filepath.Join(repo.GitDir, "index"))
	}
	argv := slices.Concat(safeArgs, testProtocolArgs, args)
	return r.Run(ctx, repo.WorkTree, env, "git", argv...)
}

// osCause drops the path an os error embeds, keeping the errno for errors.Is.
func osCause(err error) error {
	var errno syscall.Errno
	if errors.As(err, &errno) {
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
			return fmt.Errorf("%w: %s changed since it was checked (it now resolves elsewhere)", ErrInvalidRepo, p.name)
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
func shadowConfig(entries []gitsafe.Entry) ([][2]string, int, error) {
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
	kv = append(kv, [2]string{"core.bare", "false"}, [2]string{"core.filemode", filemode})
	for _, key := range []string{"user.name", "user.email"} {
		v, ok := lastEntry(entries, key)
		if !ok {
			continue
		}
		if hasControl(v) {
			return nil, 0, fmt.Errorf("%w: %s contains control characters", ErrInvalidRepo, key)
		}
		kv = append(kv, [2]string{key, v})
	}
	return kv, hexLen, nil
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
	real, err := resolveBase(base)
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
		if within(rp, real) || within(real, rp) {
			return "", fmt.Errorf("%w: overlaps the repository %s", ErrShadowBase, p.name)
		}
	}
	baseMu.Lock()
	defer baseMu.Unlock()
	if err := os.Mkdir(real, 0o700); err == nil {
		// umask may have stripped bits; 0700 is what we want, not what umask allows.
		if err := os.Chmod(real, 0o700); err != nil {
			return "", fmt.Errorf("%w: chmod: %w", ErrShadowBase, osCause(err))
		}
	} else if !errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("%w: create: %w", ErrShadowBase, osCause(err))
	}
	fi, err := os.Lstat(real)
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
	return real, nil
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

func populate(ctx context.Context, shadow, base string, repo Repo, kv [][2]string, head string, packed bool) error {
	// MkdirTemp honours umask; make the mode exact.
	if err := os.Chmod(shadow, 0o700); err != nil {
		return fmt.Errorf("chmod shadow git dir: %w", osCause(err))
	}
	if err := writeConfig(ctx, shadow, base, kv); err != nil {
		return err
	}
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

// writeConfig lets git write (and quote) every value; nothing from the repo is copied verbatim.
func writeConfig(ctx context.Context, shadow, base string, kv [][2]string) error {
	path := filepath.Join(shadow, "config")
	env := append(SafeEnv(osEnviron()), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CEILING_DIRECTORIES="+base)
	for _, e := range kv {
		cmd := exec.CommandContext(ctx, "git", "config", "--file", path, "--", e[0], e[1])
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
	context.Canceled, context.DeadlineExceeded, exec.ErrNotFound,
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
	var errno syscall.Errno
	if errors.As(err, &errno) {
		causes = append(causes, errno)
	}
	return &scrubbedError{msg: sc.scrub(err.Error()), causes: causes}
}
