// Package gitsafe guards host-side git execution against a hostile shared repo:
// it validates names that become git arguments and refuses repo config that can
// make git run code or change where it connects.
//
// Limits. LoadRepoConfig snapshots the files, but any later git run reads the live,
// sandbox-writable files, so callers must NOT run git against the verified directory; the executor
// builds a private shadow GIT_DIR from the verified entries instead. O_NOFOLLOW only covers the
// final path component, so callers must pass already-resolved gitDir and commonDir. Other files git
// reads from an attacker-controlled gitdir (objects/info/alternates, info/attributes, commondir,
// hooks) are not covered by this package.
package gitsafe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

const (
	maxNameLen     = 200
	maxRemoteLen   = 100
	maxConfigBytes = 1 << 20
	maxReportedBad = 10
)

var (
	refRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/+-]*$`)
	ownerRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	remoteNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// ValidRef accepts only a conservative ASCII subset of git ref names that also
// satisfies git-check-ref-format, and never starts with '-'.
func ValidRef(name string) error {
	if len(name) == 0 || len(name) > maxNameLen || !refRe.MatchString(name) {
		return fmt.Errorf("invalid ref name %q", name)
	}
	if strings.Contains(name, "..") {
		return fmt.Errorf("invalid ref name %q", name)
	}
	for _, comp := range strings.Split(name, "/") {
		if comp == "" || strings.HasPrefix(comp, ".") || strings.HasSuffix(comp, ".lock") {
			return fmt.Errorf("invalid ref name %q", name)
		}
	}
	if strings.HasSuffix(name, ".") {
		return fmt.Errorf("invalid ref name %q", name)
	}
	return nil
}

// ValidHead accepts `branch` or `owner:branch`.
func ValidHead(head string) error {
	owner, branch, found := strings.Cut(head, ":")
	if !found {
		return ValidRef(head)
	}
	if len(owner) > maxRemoteLen || !ownerRe.MatchString(owner) || strings.Contains(owner, "..") || strings.Contains(branch, ":") {
		return fmt.Errorf("invalid head %q", head)
	}
	return ValidRef(branch)
}

// ValidRemoteName accepts names without slashes; it never starts with '-'.
func ValidRemoteName(name string) error {
	if len(name) > maxRemoteLen || !remoteNameRe.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("invalid remote name %q", name)
	}
	return nil
}

// Entry is one git config entry. Key is lowercased by git except for the
// subsection. Value is empty for both `key =` and a key without value.
type Entry struct{ Key, Value string }

func parseNull(out []byte) []Entry {
	e, _ := parseNullBare(out)
	return e
}

// parseNullBare also reports, per entry, whether the key had no `=` (a boolean true).
func parseNullBare(out []byte) ([]Entry, []bool) {
	var res []Entry
	var bare []bool
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		k, v, has := strings.Cut(string(rec), "\n")
		res = append(res, Entry{Key: k, Value: v})
		bare = append(bare, !has)
	}
	return res, bare
}

// readRegularBounded reads path without following a final symlink or blocking
// on a FIFO, requires a regular file (checked on the open handle) and bounds the size.
func readRegularBounded(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	data, err := readHandle(f, path)
	if cerr := f.Close(); err == nil && cerr != nil {
		err = fmt.Errorf("close %s: %w", path, cerr)
	}
	return data, err
}

func readHandle(f *os.File, path string) ([]byte, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Size() > maxConfigBytes {
		return nil, fmt.Errorf("%s too large (%d bytes, max %d)", path, st.Size(), maxConfigBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("%s too large (max %d bytes)", path, maxConfigBytes)
	}
	return data, nil
}

// LoadRepoConfigFull is LoadRepoConfig plus a parallel slice: bare[i] is true when entry i was
// written without `=` (a boolean true).
func LoadRepoConfigFull(ctx context.Context, gitDir, commonDir string) (entries []Entry, bare []bool, err error) {
	tmp, err := os.MkdirTemp("", "gatekeeper-gitconfig-")
	if err != nil {
		return nil, nil, fmt.Errorf("create temp dir: %w", err)
	}
	defer func() {
		if rerr := os.RemoveAll(tmp); rerr != nil {
			entries, bare, err = nil, nil, errors.Join(err, fmt.Errorf("remove temp dir: %w", rerr))
		}
	}()

	main, mainBare, err := loadOne(ctx, tmp, filepath.Join(commonDir, "config"))
	if err != nil {
		return nil, nil, err
	}
	entries, bare = append(entries, main...), append(bare, mainBare...)
	wt, wtBare, err := loadOne(ctx, tmp, filepath.Join(gitDir, "config.worktree"))
	switch {
	case err == nil:
		entries, bare = append(entries, wt...), append(bare, wtBare...)
	case errors.Is(err, os.ErrNotExist):
	default:
		return nil, nil, err
	}
	return entries, bare, nil
}

// LoadRepoConfig parses <commonDir>/config and, if present, <gitDir>/config.worktree
// (also when gitDir == commonDir, since git honors it with extensions.worktreeConfig).
// The files are attacker controlled: each is read bounded and without following
// symlinks, copied to a private temp dir, and only the copy is given to git.
// A missing config is an error; a missing config.worktree is not. Includes are not followed.
func LoadRepoConfig(ctx context.Context, gitDir, commonDir string) ([]Entry, error) {
	e, _, err := LoadRepoConfigFull(ctx, gitDir, commonDir)
	return e, err
}

func loadOne(ctx context.Context, tmp, path string) ([]Entry, []bool, error) {
	data, err := readRegularBounded(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read git config: %w", err)
	}
	copyPath := filepath.Join(tmp, "config")
	if err := os.WriteFile(copyPath, data, 0o600); err != nil {
		return nil, nil, fmt.Errorf("copy git config: %w", err)
	}
	cmd := exec.CommandContext(ctx, "git", "config", "--file", copyPath, "--list", "--null", "--no-includes")
	cmd.Dir = tmp
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/nonexistent", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, nil, fmt.Errorf("parse git config %s: %w: %s", path, err, strings.TrimSpace(stderr.String()))
	}
	e, b := parseNullBare(out)
	return e, b, nil
}

// globRe compiles a case-insensitive pattern where `*` matches any run of characters, newlines included.
func globRe(p string) *regexp.Regexp {
	parts := strings.Split(p, "*")
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	return regexp.MustCompile("(?is)^" + strings.Join(parts, ".*") + "$")
}

func compile(patterns []string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(patterns))
	for i, p := range patterns {
		out[i] = globRe(p)
	}
	return out
}

func matchAny(res []*regexp.Regexp, key string) bool {
	for _, r := range res {
		if r.MatchString(key) {
			return true
		}
	}
	return false
}

var hardDenyPatterns = []string{
	"core.sshcommand", "core.fsmonitor*", "core.pager", "core.editor",
	"core.askpass", "core.gitproxy", "core.worktree", "core.alternaterefscommand",
	"core.attributesfile", "core.excludesfile", "core.sparsecheckout", "core.untrackedcache",
	"extensions.partialclone", "extensions.refstorage",
	"hook.*", "gpg.*", "user.signingkey", "credential.*", "include.*", "includeif.*", "url.*",
	"remote.*.proxy", "remote.*.proxyauthmethod", "remote.*.pushurl", "remote.*.push", "remote.*.mirror",
	"remote.*.receivepack", "remote.*.uploadpack", "remote.*.vcs", "remote.*.promisor",
	"remote.*.partialclonefilter", "remote.*.serveroption", "remote.pushdefault", "branch.*.pushremote",
	"bundle.*", "fetch.bundleuri", "push.pushoption", "init.templatedir", "trace2.*",
	"filter.*", "diff.*", "merge.*.driver", "merge.tool", "mergetool.*", "difftool.*", "alias.*",
	"protocol.*", "http.*", "submodule.*", "sequence.editor", "uploadpack.*", "receive.*",
	"pager.*", "browser.*", "web.*", "man.*", "help.*", "instaweb.*", "ssh.*", "trailer.*", "sendemail.*",
	"interactive.*", "transfer.*", "safe.*", "maintenance.*", "gc.*", "fsck.*",
}

var hardDeny = compile(hardDenyPatterns)

// ignoredPatterns are keys CheckConfig accepts although they are not allowlisted: nothing ever
// reads them. Host git runs against a generated shadow GIT_DIR whose config is built from a few
// verified values (see gitexec.shadowConfig) and always gets -c core.hooksPath=<the host's
// hooks dir, or /dev/null>, so a repository-set hooks path cannot take effect. Hook managers
// (pre-commit, husky, lefthook) set it routinely, and refusing it would make those repositories
// unusable.
var ignoredPatterns = []string{"core.hookspath"}

var ignored = compile(ignoredPatterns)

var defaultAllowPatterns = []string{
	"core.repositoryformatversion", "core.filemode", "core.bare", "core.logallrefupdates",
	"core.ignorecase", "core.precomposeunicode", "core.symlinks", "core.autocrlf", "core.eol",
	"extensions.worktreeconfig", "extensions.objectformat",
	"user.name", "user.email", "commit.gpgsign",
	"branch.*.remote", "branch.*.merge", "branch.*.rebase", "branch.*.description",
	"remote.*.url", "remote.*.fetch", "remote.*.tagopt", "remote.*.prune",
	"remote.*.gh-resolved", "remote.*.dmb-enabled", "delete-merged-branches.*", "branch.*.vscode-merge-base",
	"push.default", "push.autosetupremote", "pull.rebase", "pull.ff", "fetch.prune",
	"rebase.autostash", "merge.ff", "init.defaultbranch",
}

var defaultAllow = compile(defaultAllowPatterns)

// hasControl reports keys git can never produce. Without this, a key with a trailing newline
// matched no hard-deny glob (the glob's `$` anchor means end of text) yet still matched an extraAllow `*`.
func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// CheckConfig fails closed: every key must match the default allowlist or
// extraAllow (case-insensitive globs), and a hard-deny match always wins.
//
// It validates keys only. Values of allowed keys are not checked: remote.*.url values must be passed
// through remote.Parse by the caller, and callers must always give git an explicit URL and refspec
// instead of relying on remote names, push.default or branch.*.remote.
func CheckConfig(entries []Entry, extraAllow []string) error {
	extra := compile(extraAllow)
	var bad []string
	for _, e := range entries {
		if hasControl(e.Key) {
			bad = append(bad, fmt.Sprintf("%q", e.Key))
			continue
		}
		if matchAny(ignored, e.Key) {
			continue
		}
		if matchAny(hardDeny, e.Key) || !(matchAny(defaultAllow, e.Key) || matchAny(extra, e.Key)) {
			bad = append(bad, fmt.Sprintf("%q", e.Key))
		}
	}
	if len(bad) == 0 {
		return nil
	}
	shown := bad
	more := ""
	if len(bad) > maxReportedBad {
		shown = bad[:maxReportedBad]
		more = fmt.Sprintf(" (and %d more)", len(bad)-maxReportedBad)
	}
	return fmt.Errorf("repository git config contains disallowed keys: %s%s", strings.Join(shown, ", "), more)
}

// copyReservedSections are the git-defined sections a repo key is never copied from into the
// shadow, even when repo_config_allow matches it: the shadow's identity, core, extension, commit
// and transport settings are generated or come from the host, and the rest would change what git
// (or a hook that runs git) does. Only custom sections such as pushrules are ever copied.
var copyReservedSections = []string{
	"user", "author", "committer", "core", "extensions", "commit", "push", "fetch", "pull", "tag",
	"lfs", "pack", "index", "feature", "remote", "branch", "gpg", "rebase", "merge", "diff",
	"credential", "url", "include", "includeif", "hook", "alias", "protocol", "http", "transfer",
	"receive", "uploadpack", "submodule", "safe", "gc", "maintenance", "fsck", "filter", "init",
	"i18n", "color", "log", "notes", "rerere", "sequence", "stash", "status", "versionsort",
	"worktree", "advice", "apply", "bundle", "checkout", "clone", "column", "grep", "help",
	"instaweb", "interactive", "mailmap", "man", "mergetool", "difftool", "pager", "pretty",
	"sendemail", "sparse", "ssh", "trace2", "trailer", "web", "browser",
}

func sectionOf(key string) string {
	s, _, _ := strings.Cut(key, ".")
	return strings.ToLower(s)
}

// CopyableIndexes returns the indexes of the entries a policy's extraAllow lets into the shadow
// config for the host's hooks to read (e.g. pushrules.*), in order. Only patterns whose section
// (the part before the first dot) is a literal, non-empty name count, so a bare `*` or `p*.x`
// copies nothing. An entry is copied only when such a pattern matches it and nothing else covers
// it: git-defined sections (copyReservedSections) are never copied, the default allowlist keys
// are handled by the caller or ignored, the hard denylist always wins (so a repo-level hook.* is
// never copied), and keys with control characters are skipped. It never selects a key CheckConfig
// refuses.
func CopyableIndexes(entries []Entry, extraAllow []string) []int {
	var patterns []string
	for _, p := range extraAllow {
		if sec, _, found := strings.Cut(p, "."); found && sec != "" && !strings.Contains(sec, "*") {
			patterns = append(patterns, p)
		}
	}
	extra := compile(patterns)
	var out []int
	for i, e := range entries {
		switch {
		case hasControl(e.Key), matchAny(hardDeny, e.Key), matchAny(ignored, e.Key), matchAny(defaultAllow, e.Key),
			slices.Contains(copyReservedSections, sectionOf(e.Key)):
		case matchAny(extra, e.Key):
			out = append(out, i)
		}
	}
	return out
}

// CopyableEntries is CopyableIndexes as entries.
func CopyableEntries(entries []Entry, extraAllow []string) []Entry {
	var out []Entry
	for _, i := range CopyableIndexes(entries, extraAllow) {
		out = append(out, entries[i])
	}
	return out
}

// RemoteURLs maps remote name (case preserved, may contain dots or slashes) to
// its first `url` value, which is the one git fetches from; later duplicates are ignored.
// pushurl, other keys ending in url and submodule urls are not returned.
func RemoteURLs(entries []Entry) map[string]string {
	const prefix, suffix = "remote.", ".url"
	out := map[string]string{}
	for _, e := range entries {
		if len(e.Key) <= len(prefix)+len(suffix) {
			continue
		}
		if !strings.EqualFold(e.Key[:len(prefix)], prefix) || !strings.EqualFold(e.Key[len(e.Key)-len(suffix):], suffix) {
			continue
		}
		name := e.Key[len(prefix) : len(e.Key)-len(suffix)]
		if _, seen := out[name]; !seen {
			out[name] = e.Value
		}
	}
	return out
}

// CustomKey reports whether key is a plain variable of a custom section (such as pushrules.skip):
// a literal section that is not one git defines, a dotted name of letters, digits and '-', and no
// subsection. These are the only keys copied into a shadow config for a hook to read.
func CustomKey(key string) bool {
	sec, name, found := strings.Cut(key, ".")
	if !found || sec == "" || name == "" || strings.Contains(name, ".") || hardDeny != nil && matchAny(hardDeny, key) {
		return false
	}
	if slices.Contains(copyReservedSections, strings.ToLower(sec)) {
		return false
	}
	ok := func(s string, first bool) bool {
		for i, r := range s {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			case (r >= '0' && r <= '9' || r == '-') && !(first && i == 0):
			default:
				return false
			}
		}
		return true
	}
	return ok(sec, true) && ok(name, true)
}
