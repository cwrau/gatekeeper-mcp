package pathmap

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const maxFileSize = 4096

var ErrOutside = errors.New("path is outside the mapped roots")

func within(root, p string) bool {
	return p == root || strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/")
}

func Resolve(pm []session.PathPair, containerPath string) (string, error) {
	if !filepath.IsAbs(containerPath) {
		return "", fmt.Errorf("container path %q must be absolute", containerPath)
	}
	cp := filepath.Clean(containerPath)
	var best *session.PathPair
	for i := range pm {
		c := filepath.Clean(pm[i].Container)
		if within(c, cp) && (best == nil || len(c) > len(filepath.Clean(best.Container))) {
			best = &pm[i]
		}
	}
	if best == nil {
		return "", ErrOutside
	}
	rel, err := filepath.Rel(filepath.Clean(best.Container), cp)
	if err != nil {
		return "", err
	}
	// Only check containment against the selected root (longest-prefix match)
	// to prevent escape via other mapped roots
	return resolveInside([]session.PathPair{*best}, filepath.Join(best.Host, rel))
}

func resolveInside(pm []session.PathPair, p string) (string, error) {
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", p, err)
	}
	for _, pair := range pm {
		root, err := filepath.EvalSymlinks(pair.Host)
		if err != nil {
			continue
		}
		if within(root, resolved) {
			return resolved, nil
		}
	}
	return "", ErrOutside
}

// openRegularFile opens a regular file, protecting against TOCTOU race and symlink attacks.
// Uses O_NOFOLLOW (reject symlinks) and O_NONBLOCK (don't hang on FIFO).
// Returns the open file descriptor (which must be closed by caller) or an error.
func openRegularFile(path string) (*os.File, error) {
	// Use syscall constants for O_NOFOLLOW and O_NONBLOCK (POSIX)
	flags := os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, err
	}

	// Verify the opened file is actually a regular file by fstat on the FD
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("not a regular file: %v", fi.Mode())
	}
	return f, nil
}

// readFileLimit reads a file with a size limit to prevent DoS.
// Uses openRegularFile to avoid TOCTOU race (Lstat then Open).
func readFileLimit(path string) ([]byte, error) {
	f, err := openRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxFileSize))
	if err != nil {
		return nil, err
	}
	// Check if file exceeded limit
	if int64(len(data)) == maxFileSize {
		var b [1]byte
		if n, _ := f.Read(b[:]); n > 0 {
			return nil, fmt.Errorf("file exceeds size limit (%d bytes)", maxFileSize)
		}
	}
	return data, nil
}

// readCommonDir reads the commondir file from a git directory.
// Returns the gitDir itself if commondir doesn't exist.
// Validates the resolved commondir is within the mapped roots and is a directory.
func readCommonDir(pm []session.PathPair, gitDir string) (string, error) {
	commonPath := filepath.Join(gitDir, "commondir")
	cd, err := readFileLimit(commonPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// No commondir file; git directory is its own common directory
			return gitDir, nil
		}
		return "", err
	}
	c := strings.TrimSpace(string(cd))
	if !filepath.IsAbs(c) {
		c = filepath.Join(gitDir, c)
	}
	// commondir can be in any mapped root (worktrees live elsewhere)
	common, err := resolveInside(pm, c)
	if err != nil {
		return "", fmt.Errorf("commondir: %w", err)
	}

	// Require commondir target to be a directory
	fi, err := os.Stat(common)
	if err != nil {
		return "", fmt.Errorf("commondir target: %w", err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("commondir target is not a directory: %v", fi.Mode())
	}

	return common, nil
}

// GitDirs returns the git directory and common directory for a repository.
// Both directories are validated to be within the mapped roots.
// Unlike Resolve, which restricts paths to a single container's root,
// GitDirs allows gitdir and commondir in ANY mapped root to support
// worktree scenarios where the common dir may live in another mapped tree.
func GitDirs(pm []session.PathPair, hostRepo string) (string, string, error) {
	// Validate hostRepo is within the mapped roots
	resolvedRepo, err := resolveInside(pm, hostRepo)
	if err != nil {
		return "", "", fmt.Errorf("hostRepo: %w", err)
	}

	dotgit := filepath.Join(resolvedRepo, ".git")
	fi, err := os.Lstat(dotgit)
	if err != nil {
		return "", "", fmt.Errorf("not a git checkout: %w", err)
	}

	if fi.IsDir() {
		// Plain .git directory
		resolved, err := resolveInside(pm, dotgit)
		if err != nil {
			return "", "", err
		}
		commonDir, err := readCommonDir(pm, resolved)
		if err != nil {
			return "", "", err
		}
		return resolved, commonDir, nil
	}

	if fi.Mode()&os.ModeSymlink != 0 {
		// Symlinked .git: resolve it and verify it points to a directory
		resolved, err := resolveInside(pm, dotgit)
		if err != nil {
			return "", "", err
		}
		// After resolving the symlink, verify it points to a directory, not a gitfile
		st, err := os.Stat(resolved)
		if err != nil {
			return "", "", fmt.Errorf("stat resolved .git: %w", err)
		}
		if !st.IsDir() {
			return "", "", errors.New("symlinked .git does not resolve to a directory")
		}
		commonDir, err := readCommonDir(pm, resolved)
		if err != nil {
			return "", "", err
		}
		return resolved, commonDir, nil
	}

	// .git is a regular file (gitdir pointer)
	data, err := readFileLimit(dotgit)
	if err != nil {
		return "", "", err
	}
	line := strings.TrimSpace(string(data))
	if !strings.HasPrefix(line, "gitdir:") {
		return "", "", errors.New(".git file has no gitdir pointer")
	}
	gd := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
	if !filepath.IsAbs(gd) {
		gd = filepath.Join(resolvedRepo, gd)
	}
	gitDir, err := resolveInside(pm, gd)
	if err != nil {
		return "", "", fmt.Errorf("gitdir: %w", err)
	}

	// Require gitdir target to be a directory
	gitStat, err := os.Stat(gitDir)
	if err != nil {
		return "", "", fmt.Errorf("gitdir target: %w", err)
	}
	if !gitStat.IsDir() {
		return "", "", fmt.Errorf("gitdir target is not a directory: %v", gitStat.Mode())
	}

	commonDir, err := readCommonDir(pm, gitDir)
	if err != nil {
		return "", "", err
	}
	return gitDir, commonDir, nil
}

// RootOf returns the symlink-resolved Host root of pm that contains hostRepo
// (an absolute host path), choosing the longest match. Roots that cannot be
// resolved are skipped; no match is ErrOutside.
func RootOf(pm []session.PathPair, hostRepo string) (string, error) {
	if !filepath.IsAbs(hostRepo) {
		return "", errors.New("host path must be absolute")
	}
	resolved, err := filepath.EvalSymlinks(hostRepo)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", hostRepo, err)
	}
	best := ""
	for _, pair := range pm {
		root, err := filepath.EvalSymlinks(pair.Host)
		if err != nil {
			continue
		}
		if within(root, resolved) && len(root) > len(best) {
			best = root
		}
	}
	if best == "" {
		return "", ErrOutside
	}
	return best, nil
}
