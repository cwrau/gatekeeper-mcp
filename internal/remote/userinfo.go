package remote

import (
	"errors"
	"regexp"
	"strings"
)

var userRegex = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`)

var ErrCredentials = errors.New("repo_url must not contain credentials: only a plain user name is allowed, and only for ssh")

func splitUserinfo(raw string) (scheme, user, rest string, found bool) {
	var prefix, tail string
	if i := strings.Index(raw, "://"); i >= 0 {
		scheme = raw[:i]
		body := raw[i+3:]
		end := strings.IndexByte(body, '/')
		if end < 0 {
			end = len(body)
		}
		prefix, tail = body[:end], body[end:]
		raw = raw[:i+3]
	} else {
		end := strings.IndexByte(raw, '/')
		if end < 0 {
			end = len(raw)
		}
		prefix, tail, raw = raw[:end], raw[end:], ""
	}
	at := strings.LastIndexByte(prefix, '@')
	if at < 0 {
		return scheme, "", raw + prefix + tail, false
	}
	return scheme, prefix[:at], raw + prefix[at+1:] + tail, true
}

func Redact(raw string) string {
	_, _, rest, _ := splitUserinfo(raw)
	return rest
}

func CheckUserinfo(raw string) error {
	scheme, user, _, found := splitUserinfo(raw)
	if !found {
		return nil
	}
	if scheme = strings.ToLower(scheme); scheme == "https" || scheme == "http" || !userRegex.MatchString(user) {
		return ErrCredentials
	}
	return nil
}

const UnparseableURL = "<unparseable url>"

var ErrUnsupportedURL = errors.New("repo_url is not a supported remote URL")

func Display(raw string) string {
	if raw == "" {
		return ""
	}
	if _, err := Parse(raw); err != nil {
		return UnparseableURL
	}
	return Redact(raw)
}

func CheckRepoURL(raw string) error {
	if raw == "" {
		return nil
	}
	if _, err := Parse(raw); err != nil {
		return ErrUnsupportedURL
	}
	return CheckUserinfo(raw)
}
