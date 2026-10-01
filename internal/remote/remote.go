package remote

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"
)

type Info struct {
	Host string
	Path string
}

func Parse(raw string) (Info, error) {
	if raw == "" || strings.HasPrefix(raw, "-") || strings.Contains(raw, "::") {
		return Info{}, errors.New("unsupported remote URL")
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return Info{}, errors.New("unsupported remote URL")
		}
	}
	raw = strings.TrimSpace(raw)
	var host, path string
	if strings.Contains(raw, "://") {
		if strings.Contains(raw, "%") {
			return Info{}, errors.New("percent-encoded characters not allowed")
		}
		u, err := url.Parse(raw)
		if err != nil {
			return Info{}, err
		}
		if u.Scheme != "https" && u.Scheme != "ssh" {
			return Info{}, fmt.Errorf("unsupported scheme %q", u.Scheme)
		}
		host, path = u.Hostname(), u.Path
	} else {
		if strings.Contains(raw, "%") {
			return Info{}, errors.New("percent-encoded characters not allowed")
		}
		i := strings.Index(raw, ":")
		if i < 0 {
			return Info{}, errors.New("unsupported remote URL")
		}
		hostPart := raw[:i]
		if at := strings.LastIndex(hostPart, "@"); at >= 0 {
			hostPart = hostPart[at+1:]
		}
		if strings.ContainsAny(hostPart, "/\\") {
			return Info{}, errors.New("local paths are not allowed")
		}
		host, path = hostPart, raw[i+1:]
		if strings.Count(path, ":") > 0 {
			return Info{}, errors.New("invalid colon in scp path")
		}
	}
	if strings.ContainsAny(path, "\\") {
		return Info{}, errors.New("backslashes not allowed in path")
	}
	if strings.HasPrefix(path, "//") {
		return Info{}, errors.New("double slashes not allowed in path")
	}
	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	if host == "" || !strings.Contains(path, "/") {
		return Info{}, errors.New("remote must be host plus owner/repo")
	}
	if strings.Contains(path, "//") {
		return Info{}, errors.New("double slashes not allowed in path")
	}
	segments := strings.Split(path, "/")
	for _, seg := range segments {
		if seg == "." || seg == ".." || seg == "" {
			return Info{}, errors.New("invalid path segment")
		}
	}
	return Info{Host: strings.ToLower(host), Path: strings.ToLower(path)}, nil
}
