package pathmap

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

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
	return resolveInside(pm, filepath.Join(best.Host, rel))
}

func resolveInside(pm []session.PathPair, p string) (string, error) {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", p, err)
	}
	for _, pair := range pm {
		root, err := filepath.EvalSymlinks(pair.Host)
		if err != nil {
			continue
		}
		if within(root, real) {
			return real, nil
		}
	}
	return "", ErrOutside
}

func GitDirs(pm []session.PathPair, hostRepo string) (string, string, error) {
	dotgit := filepath.Join(hostRepo, ".git")
	fi, err := os.Lstat(dotgit)
	if err != nil {
		return "", "", fmt.Errorf("not a git checkout: %w", err)
	}
	if fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		real, err := resolveInside(pm, dotgit)
		if err != nil {
			return "", "", err
		}
		return real, real, nil
	}
	data, err := os.ReadFile(dotgit)
	if err != nil {
		return "", "", err
	}
	line := strings.TrimSpace(string(data))
	if !strings.HasPrefix(line, "gitdir:") {
		return "", "", errors.New(".git file has no gitdir pointer")
	}
	gd := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
	if !filepath.IsAbs(gd) {
		gd = filepath.Join(hostRepo, gd)
	}
	gitDir, err := resolveInside(pm, gd)
	if err != nil {
		return "", "", fmt.Errorf("gitdir: %w", err)
	}
	common := gitDir
	if cd, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
		c := strings.TrimSpace(string(cd))
		if !filepath.IsAbs(c) {
			c = filepath.Join(gitDir, c)
		}
		common, err = resolveInside(pm, c)
		if err != nil {
			return "", "", fmt.Errorf("commondir: %w", err)
		}
	}
	return gitDir, common, nil
}
