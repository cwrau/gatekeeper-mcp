package remoteproxy

import (
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const (
	hostPathPlaceholder = "<host path>"
	maxErrorRunes       = 500
	worktreeMark        = "\x01WT\x01"
)

type rootMap struct{ host, container string }

func isNameByte(c byte) bool {
	return c >= 0x80 || c == '.' || c == '_' || c == '-' || c == '+' || c == '~' || c == '@' || c == '%' ||
		('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

func pathEnd(c byte) bool {
	return c <= ' ' || strings.IndexByte("\"'`,;:()[]{}<>|", c) >= 0
}

func rootMaps(pm []session.PathPair) []rootMap {
	var maps []rootMap
	add := func(host, container string) {
		m := rootMap{host, container}
		if host != "/" && filepath.IsAbs(host) && !slices.Contains(maps, m) {
			maps = append(maps, m)
		}
	}
	for _, p := range pm {
		if !filepath.IsAbs(p.Host) || !filepath.IsAbs(p.Container) {
			continue
		}
		c := filepath.Clean(p.Container)
		add(filepath.Clean(p.Host), c)
		if r, err := filepath.EvalSymlinks(p.Host); err == nil {
			add(r, c)
		}
	}
	slices.SortStableFunc(maps, func(a, b rootMap) int { return len(b.host) - len(a.host) })
	return maps
}

func mapToken(maps []rootMap, tok string) string {
	clean := filepath.Clean(tok)
	for _, m := range maps {
		if clean == m.host || strings.HasPrefix(clean, m.host+"/") {
			return m.container + strings.TrimPrefix(clean, m.host)
		}
	}
	return hostPathPlaceholder
}

func Scrub(pm []session.PathPair, workTree, s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			return r
		}
		return '?'
	}, s)
	maps := rootMaps(pm)
	if workTree != "" {
		s = strings.ReplaceAll(s, "<worktree>", worktreeMark)
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		abs := s[i] == '/' && i+1 < len(s) && isNameByte(s[i+1])
		tilde := s[i] == '~' && (i+1 == len(s) || s[i+1] == '/')
		start := i == 0 || (!isNameByte(s[i-1]) && s[i-1] != '/' && s[i-1] != '>' && s[i-1] != worktreeMark[len(worktreeMark)-1])
		if (abs || tilde) && start {
			j := i + 1
			for j < len(s) && !pathEnd(s[j]) {
				j++
			}
			if tilde {
				b.WriteString(hostPathPlaceholder)
			} else {
				b.WriteString(mapToken(maps, s[i:j]))
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	out := b.String()
	if workTree != "" {
		out = strings.ReplaceAll(out, worktreeMark, mapToken(maps, workTree))
	}
	if r := []rune(out); len(r) > maxErrorRunes {
		out = string(r[:maxErrorRunes]) + "..."
	}
	return out
}
