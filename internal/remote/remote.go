package remote

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

type Info struct {
	Host string
	Path string
}

var (
	hostRegex    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
	pathSegRegex = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

func Parse(raw string) (Info, error) {
	if raw == "" || strings.HasPrefix(raw, "-") || strings.Contains(raw, "::") {
		return Info{}, errors.New("unsupported remote URL")
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return Info{}, errors.New("unsupported remote URL")
		}
		if r > 127 {
			return Info{}, errors.New("non-ASCII characters not allowed")
		}
	}
	if strings.Contains(raw, "%") || strings.Contains(raw, "?") || strings.Contains(raw, "#") {
		return Info{}, errors.New("unsupported characters in URL")
	}
	if strings.Count(raw, "@") > 1 {
		return Info{}, errors.New("ambiguous userinfo in URL")
	}
	var host, path string
	if strings.Contains(raw, "://") {
		schemeEnd := strings.Index(raw, "://")
		scheme := raw[:schemeEnd]
		if scheme != "https" && scheme != "ssh" {
			return Info{}, fmt.Errorf("unsupported scheme %q", scheme)
		}
		u, err := url.Parse(raw)
		if err != nil {
			return Info{}, err
		}
		if u.Opaque != "" {
			return Info{}, errors.New("opaque URL not supported")
		}
		if u.User != nil && strings.HasPrefix(u.User.String(), "-") {
			return Info{}, errors.New("userinfo cannot start with -")
		}
		host = u.Hostname()
		if strings.Contains(host, ":") {
			return Info{}, errors.New("invalid hostname")
		}
		port := u.Port()
		if u.Host != u.Hostname() && port == "" {
			return Info{}, errors.New("invalid port")
		}
		if port != "" {
			portNum, err := strconv.Atoi(port)
			if err != nil || portNum < 1 || portNum > 65535 {
				return Info{}, errors.New("invalid port number")
			}
			defaultPort := "443"
			if u.Scheme == "ssh" {
				defaultPort = "22"
			}
			if port != defaultPort {
				host = host + ":" + port
			}
		}
		path = u.Path
	} else {
		i := strings.Index(raw, ":")
		if i < 0 {
			return Info{}, errors.New("unsupported remote URL")
		}
		beforeColon := raw[:i]
		if strings.ContainsAny(beforeColon, "/\\") {
			return Info{}, errors.New("local paths are not allowed")
		}
		hostPart := beforeColon
		if at := strings.LastIndex(hostPart, "@"); at >= 0 {
			userinfo := hostPart[:at]
			if strings.HasPrefix(userinfo, "-") {
				return Info{}, errors.New("userinfo cannot start with -")
			}
			hostPart = hostPart[at+1:]
		}
		host = hostPart
		path = raw[i+1:]
		if strings.Contains(path, ":") {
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
	hostLower := strings.ToLower(host)
	if strings.HasSuffix(hostLower, ".") {
		return Info{}, errors.New("trailing dot in hostname")
	}
	hostWithoutPort := hostLower
	if strings.Contains(raw, "://") {
		idx := strings.LastIndex(hostWithoutPort, ":")
		if idx >= 0 {
			hostWithoutPort = hostWithoutPort[:idx]
		}
	}
	if strings.Contains(hostWithoutPort, "..") {
		return Info{}, errors.New("empty label in hostname")
	}
	if !hostRegex.MatchString(hostWithoutPort) {
		return Info{}, errors.New("invalid hostname")
	}
	pathLower := strings.ToLower(path)
	segments := strings.Split(pathLower, "/")
	for _, seg := range segments {
		if seg == "." || seg == ".." || seg == "" {
			return Info{}, errors.New("invalid path segment")
		}
		if !pathSegRegex.MatchString(seg) {
			return Info{}, errors.New("invalid path segment format")
		}
	}
	return Info{Host: hostLower, Path: pathLower}, nil
}
