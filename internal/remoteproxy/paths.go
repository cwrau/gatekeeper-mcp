package remoteproxy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const (
	maxPathBytes   = 4096
	maxPathEntries = 16
)

func DefaultForbidden(stateDir, home string) []string {
	out := []string{stateDir}
	if home != "" {
		for _, p := range []string{".ssh", ".config/gh", ".config/glab-cli", ".gitconfig", ".config/git"} {
			out = append(out, filepath.Join(home, p))
		}
	}
	return out
}

func validatePath(field, p string) error {
	switch {
	case p == "" || !filepath.IsAbs(p):
		return fmt.Errorf("%s must be an absolute path", field)
	case len(p) > maxPathBytes:
		return fmt.Errorf("%s is too long", field)
	case !utf8.ValidString(p) || strings.IndexFunc(p, unicode.IsControl) >= 0:
		return fmt.Errorf("%s contains invalid characters", field)
	case filepath.Clean(p) != p:
		return fmt.Errorf("%s must be a clean path", field)
	}
	return nil
}

func resolveLoose(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	if parent := filepath.Dir(p); parent != p {
		return filepath.Join(resolveLoose(parent), filepath.Base(p))
	}
	return p
}

func overlaps(a, b string) bool {
	return a == b || strings.HasPrefix(a, strings.TrimSuffix(b, "/")+"/") || strings.HasPrefix(b, strings.TrimSuffix(a, "/")+"/")
}

func ValidatePathMap(in []session.PathPair, forbidden []string) ([]session.PathPair, error) {
	switch {
	case len(in) == 0:
		return nil, errors.New("path map must not be empty")
	case len(in) > maxPathEntries:
		return nil, errors.New("path map has too many entries")
	}
	forb := make([]string, 0, len(forbidden))
	for _, f := range forbidden {
		forb = append(forb, resolveLoose(filepath.Clean(f)))
	}
	seen := map[string]bool{}
	out := make([]session.PathPair, 0, len(in))
	for i, p := range in {
		field := "path_map[" + strconv.Itoa(i) + "]"
		if err := validatePath(field+".container", p.Container); err != nil {
			return nil, err
		}
		if err := validatePath(field+".host", p.Host); err != nil {
			return nil, err
		}
		if seen[p.Container] {
			return nil, fmt.Errorf("%s.container is a duplicate", field)
		}
		seen[p.Container] = true
		host, err := filepath.EvalSymlinks(p.Host)
		if err != nil {
			return nil, fmt.Errorf("%s.host is not an existing directory", field)
		}
		if fi, err := os.Stat(host); err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("%s.host is not an existing directory", field)
		}
		if host == "/" {
			return nil, fmt.Errorf("%s.host must not be the filesystem root", field)
		}
		for _, f := range forb {
			if overlaps(host, f) {
				return nil, fmt.Errorf("%s.host must not contain or lie inside proxy state or credential directories", field)
			}
		}
		out = append(out, session.PathPair{Container: p.Container, Host: host})
	}
	return out, nil
}
