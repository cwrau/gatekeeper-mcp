// Package gitexec runs git on the host for a repository shared with a hostile sandbox.
//
// git never runs against the sandbox-controlled git dir. Every call builds a fresh private
// shadow GIT_DIR under Repo.ShadowBase holding only: a config generated from a few verified
// values, a validated copy of HEAD, and symlinks to the real objects, refs and packed-refs.
// Repo config, config.worktree, hooks, info/, logs and worktrees are never visible to git; a repo
// with objects/info/alternates is refused. Commit uses the real index via GIT_INDEX_FILE.
//
// Limits. The objects/refs/packed-refs symlinks name paths inside the sandbox-writable common
// dir; they are verified to be a real directory/file right before git starts, but the sandbox can
// still swap them between that check and git's use (TOCTOU). Reflogs are not written, and the
// shadow has no shallow file, so shallow repos may fail to push/fetch.
package gitexec

import (
	"bytes"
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

var osEnviron = os.Environ

var safeArgs = []string{
	"-c", "core.hooksPath=/dev/null",
	"-c", "core.fsmonitor=false",
	"-c", "protocol.ext.allow=never",
	"-c", "core.logAllRefUpdates=false",
	"-c", "gc.auto=0",
	"-c", "maintenance.auto=false",
	"-c", "core.untrackedCache=false",
}

func hasControl(s string) bool { return strings.ContainsFunc(s, unicode.IsControl) }

func Commit(ctx context.Context, r Runner, repo Repo, message string, sign bool) (Result, error) {
	switch {
	case strings.TrimSpace(message) == "":
		return Result{}, fmt.Errorf("%w: empty commit message", ErrInvalidArgument)
	case strings.ContainsRune(message, 0):
		return Result{}, fmt.Errorf("%w: commit message contains NUL", ErrInvalidArgument)
	case len(message) > maxMessage:
		return Result{}, fmt.Errorf("%w: commit message too large (%d bytes, max %d)", ErrInvalidArgument, len(message), maxMessage)
	}
	args := []string{"commit", "--no-verify"}
	if sign {
		args = append(args, "-S")
	} else {
		args = append(args, "--no-gpg-sign")
	}
	return run(ctx, r, repo, true, append(args, "-m", message))
}

func checkURL(url string) error {
	if url == "" || strings.HasPrefix(url, "-") || hasControl(url) {
		return fmt.Errorf("%w: remote URL %q", ErrInvalidArgument, url)
	}
	return nil
}

func Push(ctx context.Context, r Runner, repo Repo, url, branch string, force bool) (Result, error) {
	if err := gitsafe.ValidRef(branch); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrInvalidArgument, err)
	}
	if err := checkURL(url); err != nil {
		return Result{}, err
	}
	args := []string{"push", "--no-verify", "--no-recurse-submodules"}
	if force {
		args = append(args, "--force")
	}
	spec := "refs/heads/" + branch + ":refs/heads/" + branch
	return run(ctx, r, repo, false, append(args, "--", url, spec))
}

func Fetch(ctx context.Context, r Runner, repo Repo, url, remoteName string) (Result, error) {
	if err := gitsafe.ValidRemoteName(remoteName); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrInvalidArgument, err)
	}
	if err := checkURL(url); err != nil {
		return Result{}, err
	}
	spec := "+refs/heads/*:refs/remotes/" + remoteName + "/*"
	return run(ctx, r, repo, false, []string{"fetch", "--no-recurse-submodules", "--no-tags", "--", url, spec})
}

func run(ctx context.Context, r Runner, repo Repo, commit bool, args []string) (res Result, err error) {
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

	shadow, err := os.MkdirTemp(base, "gk-")
	if err != nil {
		return Result{}, fmt.Errorf("create shadow git dir: %w", err)
	}
	defer func() {
		if rerr := os.RemoveAll(shadow); rerr != nil {
			err = errors.Join(err, fmt.Errorf("remove shadow git dir: %w", rerr))
		}
	}()
	if err := populate(ctx, shadow, base, repo, kv, head, packed); err != nil {
		return Result{}, err
	}

	env := append(SafeEnv(osEnviron()), "GIT_DIR="+shadow, "GIT_WORK_TREE="+repo.WorkTree)
	if commit {
		env = append(env, "GIT_INDEX_FILE="+filepath.Join(repo.GitDir, "index"))
	}
	return r.Run(ctx, repo.WorkTree, env, "git", append(slices.Clone(safeArgs), args...)...)
}

func (repo Repo) checkPaths() error {
	for _, p := range []string{repo.WorkTree, repo.GitDir, repo.CommonDir} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return fmt.Errorf("%w: path %q must be absolute and clean", ErrInvalidRepo, p)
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

// prepareBase resolves ShadowBase, refuses any overlap with the repo dirs (checked before
// anything is created) and ensures it is a 0700 directory owned by us.
func prepareBase(repo Repo) (string, error) {
	base := repo.ShadowBase
	if !filepath.IsAbs(base) || filepath.Clean(base) != base || base == "/" {
		return "", fmt.Errorf("%w: %q must be absolute and clean", ErrShadowBase, base)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(base))
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrShadowBase, err)
	}
	real := filepath.Join(parent, filepath.Base(base))
	for _, p := range []string{repo.WorkTree, repo.GitDir, repo.CommonDir} {
		rp, err := filepath.EvalSymlinks(p)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrInvalidRepo, err)
		}
		if within(rp, real) || within(real, rp) {
			return "", fmt.Errorf("%w: %s overlaps repository path %s", ErrShadowBase, real, rp)
		}
	}
	created := true
	if err := os.Mkdir(real, 0o700); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return "", fmt.Errorf("%w: %w", ErrShadowBase, err)
		}
		created = false
	}
	if created {
		// umask may have stripped bits; 0700 is what we want, not what umask allows.
		if err := os.Chmod(real, 0o700); err != nil {
			return "", fmt.Errorf("%w: %w", ErrShadowBase, err)
		}
	}
	fi, err := os.Lstat(real)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrShadowBase, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%w: %s is not a directory (%v)", ErrShadowBase, real, fi.Mode().Type())
	}
	if fi.Mode().Perm() != 0o700 {
		return "", fmt.Errorf("%w: %s has mode %v, want 0700", ErrShadowBase, real, fi.Mode().Perm())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		return "", fmt.Errorf("%w: %s is not owned by the current user", ErrShadowBase, real)
	}
	return real, nil
}

// checkLayout verifies the real paths the shadow links to and reports whether packed-refs exists.
func checkLayout(repo Repo, commit bool) (bool, error) {
	for _, d := range []string{"objects", "refs"} {
		p := filepath.Join(repo.CommonDir, d)
		fi, err := os.Lstat(p)
		if err != nil {
			return false, fmt.Errorf("%w: %w", ErrInvalidRepo, err)
		}
		if !fi.IsDir() {
			return false, fmt.Errorf("%w: %s is not a directory (%v)", ErrInvalidRepo, p, fi.Mode().Type())
		}
	}
	alt := filepath.Join(repo.CommonDir, "objects", "info", "alternates")
	if _, err := os.Lstat(alt); err == nil {
		return false, fmt.Errorf("%w: object alternates are not supported (%s)", ErrInvalidRepo, alt)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("%w: %w", ErrInvalidRepo, err)
	}
	packed, err := regularOrAbsent(filepath.Join(repo.CommonDir, "packed-refs"))
	if err != nil {
		return false, err
	}
	if commit {
		if _, err := regularOrAbsent(filepath.Join(repo.GitDir, "index")); err != nil {
			return false, err
		}
	}
	return packed, nil
}

func regularOrAbsent(p string) (bool, error) {
	fi, err := os.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("%w: %w", ErrInvalidRepo, err)
	case !fi.Mode().IsRegular():
		return false, fmt.Errorf("%w: %s is not a regular file (%v)", ErrInvalidRepo, p, fi.Mode().Type())
	}
	return true, nil
}

// readRegular is a local equivalent of pathmap's unexported openRegularFile/readFileLimit: it
// never follows a final symlink or blocks on a FIFO, checks the open handle is a regular file
// and bounds the size.
func readRegular(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	data, err := readOpen(f, path, limit)
	if cerr := f.Close(); err == nil && cerr != nil {
		err = cerr
	}
	return data, err
}

func readOpen(f *os.File, path string, limit int64) ([]byte, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file (%v)", path, fi.Mode().Type())
	}
	if fi.Size() > limit {
		return nil, fmt.Errorf("%s too large (%d bytes, max %d)", path, fi.Size(), limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s too large (max %d bytes)", path, limit)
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
		return "", false, fmt.Errorf("%w: %w", ErrInvalidHead, err)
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
		return fmt.Errorf("chmod shadow git dir: %w", err)
	}
	if err := writeConfig(ctx, shadow, base, kv); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(shadow, "HEAD"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("write shadow HEAD: %w", err)
	}
	_, werr := f.WriteString(head)
	if err := errors.Join(werr, f.Close()); err != nil {
		return fmt.Errorf("write shadow HEAD: %w", err)
	}
	links := []string{"objects", "refs"}
	if packed {
		links = append(links, "packed-refs")
	}
	for _, l := range links {
		if err := os.Symlink(filepath.Join(repo.CommonDir, l), filepath.Join(shadow, l)); err != nil {
			return fmt.Errorf("link shadow %s: %w", l, err)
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
			return fmt.Errorf("write shadow config %s: %w: %s", e[0], err, strings.TrimSpace(out.String()))
		}
	}
	return nil
}
