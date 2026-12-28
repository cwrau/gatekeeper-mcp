package urlkey

import (
	"net/url"
	"path"
	"strings"
)

func Of(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	port := u.Port()
	if scheme == "https" && port == "443" || scheme == "http" && port == "80" {
		port = ""
	}
	key := scheme + "://" + host + ":" + port + strings.TrimRight(path.Clean("/"+u.Path), "/")
	if u.RawQuery != "" {
		key += "?" + u.RawQuery
	}
	return key
}
