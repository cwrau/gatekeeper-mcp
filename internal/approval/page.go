package approval

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// maxPostBody caps the POST body; the form carries one short field.
	maxPostBody = 4 << 10
	// maxLimiterKeys bounds RateLimiter memory.
	maxLimiterKeys = 10000
	// maxKeyBytes bounds a stored limiter key; longer keys are hashed.
	maxKeyBytes = 128
	pagePrefix  = "/a/"
	secretLen   = 36 // canonical UUID text, see newUUID
)

type limiterEntry struct {
	start time.Time
	count int
}

// RateLimiter is a fixed-window per-key counter with bounded memory. A
// limit <= 0 denies everything; a window <= 0 is replaced by one minute.
type RateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	maxKeys int
	now     func() time.Time
	entries map[string]limiterEntry
	// lastSweep throttles sweeps to one per window/8 so a flood of new keys at
	// capacity cannot make every request an O(n) scan under the lock.
	lastSweep time.Time
}

func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	if window <= 0 {
		window = time.Minute
	}
	return &RateLimiter{
		limit: limit, window: window, maxKeys: maxLimiterKeys, now: time.Now,
		entries: map[string]limiterEntry{},
	}
}

// Allow counts one request for key and reports whether it is within the
// limit. When the table is full, expired windows are swept first; if it is
// still full, unseen keys are denied (fail closed) rather than wiping the
// counters of keys that are being limited.
func (l *RateLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e, ok := l.entries[key]
	if ok && now.Sub(e.start) >= l.window {
		ok = false
	}
	if !ok {
		if _, tracked := l.entries[key]; !tracked && len(l.entries) >= l.maxKeys {
			if now.Sub(l.lastSweep) >= l.window/8 {
				l.sweepLocked(now)
				l.lastSweep = now
			}
			if len(l.entries) >= l.maxKeys {
				return false
			}
		}
		e = limiterEntry{start: now}
	}
	e.count++
	l.entries[key] = e
	return e.count <= l.limit
}

func (l *RateLimiter) sweepLocked(now time.Time) {
	for k, e := range l.entries {
		if now.Sub(e.start) >= l.window {
			delete(l.entries, k)
		}
	}
}

// The page is the only place a human sees the full, untruncated Desc, so
// every fact is rendered complete; html/template escapes all of it.
var pageTmpl = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Approve action</title></head>
<body>
<h1>{{.Tool}}</h1>
<p>Approval {{.ID}}</p>
<p>Session {{.Session}}</p>
{{if .AgentID}}<p>Agent session {{if .AgentTitle}}<bdi>{{.AgentTitle}}</bdi> ({{.AgentID}}){{else}}{{.AgentID}}{{end}}</p>
{{end}}<p>Expires <time datetime="{{.Expires}}">{{.Expires}}</time></p>
<table>{{range .Facts}}<tr><th>{{.K}} ({{.Len}} chars)</th><td>{{.V}}</td></tr>{{end}}</table>
<form method="post">
<button name="decision" value="approve">Approve</button>
<button name="decision" value="deny">Deny</button>
</form>
{{if .Remember}}<p><a href="/p/{{.Remember}}">Log in to remember this choice</a></p>{{end}}
</body></html>
`))

type FactRow struct {
	K   template.HTML
	Len int
	V   template.HTML
}

func FactRows(v View) []FactRow {
	keys := make([]string, 0, len(v.Desc.Facts))
	for k := range v.Desc.Facts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]FactRow, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, FactRow{inlineHTML(k), utf8.RuneCountInString(v.Desc.Facts[k]), valueHTML(v.Desc.Facts[k])})
	}
	return rows
}

func InlineHTML(s string) template.HTML { return inlineHTML(s) }

func ClientKey(r *http.Request, clientIPHeader string) string { return clientKey(r, clientIPHeader) }

func setHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Robots-Tag", "noindex")
}

// respond writes a complete response with an explicit Content-Length so
// responses of the same kind are byte-identical in headers and body.
func respond(w http.ResponseWriter, code int, contentType string, body []byte) {
	setHeaders(w)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(code)
	// A failed write means the client went away; nothing to recover.
	_, _ = w.Write(body)
}

func plain(w http.ResponseWriter, code int, msg string) {
	respond(w, code, "text/plain; charset=utf-8", []byte(msg+"\n"))
}

func notFound(w http.ResponseWriter) { plain(w, http.StatusNotFound, "not found") }

// validSecret accepts only the exact shape newUUID produces, so malformed or
// oversized input never reaches the lookup.
func validSecret(s string) bool {
	if len(s) != secretLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		case c == '-' && (i == 8 || i == 13 || i == 18 || i == 23):
		default:
			return false
		}
	}
	return true
}

// clientKey picks the rate-limit key: the clientIPHeader value if configured
// and non-empty, else the host part of RemoteAddr. Overlong keys are hashed
// so limiter memory stays bounded.
func clientKey(r *http.Request, clientIPHeader string) string {
	key := ""
	if clientIPHeader != "" {
		key = strings.TrimSpace(r.Header.Get(clientIPHeader))
	}
	if key == "" {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		key = host
	}
	if len(key) > maxKeyBytes {
		sum := sha256.Sum256([]byte(key))
		key = "sha256:" + hex.EncodeToString(sum[:])
	}
	return key
}

// secretFromPath extracts the secret from /a/{secret}; ok is false for any
// other path or a malformed secret.
func secretFromPath(p string) (string, bool) {
	s, found := strings.CutPrefix(p, pagePrefix)
	if !found || !validSecret(s) {
		return "", false
	}
	return s, true
}

// PageHandler serves GET and POST /a/{secret}. Every request is rate limited
// before the secret is looked at, and every failure to match a live secret
// (unknown, expired, decided, malformed, other path) yields the same 404.
//
// The page is reachable from the internet and from the sandbox, so the secret
// is the only barrier: nothing is logged, and nothing echoes it. If
// clientIPHeader is set (for example CF-Connecting-IP), the reverse proxy MUST
// overwrite any client-supplied value of that header; otherwise a client can
// pick its own rate-limit key. Behind a tunnel the header is
// effectively mandatory: without it every client shares the proxy's address
// and one client can exhaust the budget for all. The header value is used as
// given: a list such as "1.2.3.4, 5.6.7.8" is one key, not split.
//
// Page text is untrusted: see tokenize and valueHTML for how it is rendered.
func (m *Manager) PageHandler(l *RateLimiter, clientIPHeader string, agent ...func(sessionLabel string) (title, id string)) http.Handler {
	if l == nil {
		panic("approval: PageHandler requires a RateLimiter")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.Allow(clientKey(r, clientIPHeader)) {
			plain(w, http.StatusTooManyRequests, "too many requests")
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			m.servePage(w, r, agent)
		case http.MethodPost:
			m.serveDecision(w, r)
		default:
			w.Header().Set("Allow", "GET, HEAD, POST")
			plain(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	})
}

func (m *Manager) servePage(w http.ResponseWriter, r *http.Request, agent []func(string) (string, string)) {
	secret, ok := secretFromPath(r.URL.Path)
	if !ok {
		notFound(w)
		return
	}
	v, ok := m.LookupSecret(secret)
	if !ok {
		notFound(w)
		return
	}
	var title, id string
	for _, f := range agent {
		title, id = f(v.SessionLabel)
	}
	body, err := renderView(v, title, id)
	if err != nil {
		plain(w, http.StatusInternalServerError, "internal error")
		return
	}
	respond(w, http.StatusOK, "text/html; charset=utf-8", body)
}

// renderView renders the approval page; every untrusted string in v goes
// through inlineHTML or valueHTML.
func renderView(v View, agentTitle, agentID string) ([]byte, error) {
	var buf bytes.Buffer
	remember := ""
	if v.Remember != nil {
		remember = v.ID
	}
	err := pageTmpl.Execute(&buf, map[string]any{
		"Tool": inlineHTML(v.Desc.Tool), "ID": inlineHTML(v.ID), "Session": inlineHTML(v.SessionID), "AgentTitle": optionalHTML(agentTitle), "AgentID": agentID,
		"Expires": v.ExpiresAt.UTC().Format(time.RFC3339), "Facts": FactRows(v), "Remember": remember,
	})
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// parseDecision accepts exactly one field, decision, with exactly one value
// of approve or deny.
func parseDecision(body []byte) (approve bool, ok bool) {
	vals, err := url.ParseQuery(string(body))
	if err != nil || len(vals) != 1 {
		return false, false
	}
	d := vals["decision"]
	if len(d) != 1 {
		return false, false
	}
	switch d[0] {
	case "approve":
		return true, true
	case "deny":
		return false, true
	}
	return false, false
}

func originMatchesHost(r *http.Request) bool {
	raw := r.Header.Get("Origin")
	u, err := url.Parse(raw)
	if raw == "" || err != nil || u.User != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return false
	}
	return r.Host != "" && strings.EqualFold(u.Host, r.Host)
}

func (m *Manager) serveDecision(w http.ResponseWriter, r *http.Request) {
	secret, ok := secretFromPath(r.URL.Path)
	if !ok {
		notFound(w)
		return
	}
	if _, ok := m.LookupSecret(secret); !ok {
		notFound(w)
		return
	}
	if !originMatchesHost(r) {
		plain(w, http.StatusForbidden, "forbidden")
		return
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		plain(w, http.StatusUnsupportedMediaType, "unsupported media type")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPostBody))
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			plain(w, http.StatusRequestEntityTooLarge, "request too large")
			return
		}
		plain(w, http.StatusBadRequest, "bad request")
		return
	}
	approve, ok := parseDecision(body)
	if !ok {
		plain(w, http.StatusBadRequest, "bad request")
		return
	}
	if err := m.DecideSecret(secret, approve, "approval-page"); err != nil {
		notFound(w)
		return
	}
	if approve {
		plain(w, http.StatusOK, "approved")
		return
	}
	plain(w, http.StatusOK, "denied")
}

// chunkRunes is the longest run rendered without a <wbr> break opportunity,
// so one long token cannot widen the page and push the buttons off-screen.
const chunkRunes = 80

type tok struct {
	s  string
	nl bool
}

// tokenize turns s into display tokens. Everything that is not an ordinary
// printable rune or a plain space becomes a visible marker, so bidi
// controls, zero-width and invisible characters, control characters and
// invalid UTF-8 cannot disguise the text. The marker brackets themselves are
// marked too, so input cannot forge a marker. With multiline, a newline is a
// line-break token; otherwise it is a marker.
func tokenize(s string, multiline bool) []tok {
	var out []tok
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			out = append(out, tok{s: fmt.Sprintf("⟦0x%02X⟧", s[i])})
		case r == '\n' && multiline:
			out = append(out, tok{nl: true})
		case r == '\t':
			out = append(out, tok{s: "⟦TAB⟧"})
		case r == ' ':
			out = append(out, tok{s: " "})
		case r == '⟦' || r == '⟧' || !unicode.IsPrint(r) || invisible(r):
			out = append(out, tok{s: fmt.Sprintf("⟦U+%04X⟧", r)})
		default:
			out = append(out, tok{s: string(r)})
		}
		i += size
	}
	return out
}

// valueHTML renders an untrusted multi-line fact value as complete, escaped HTML: text
// is sanitized by tokenize, every token is HTML-escaped, spaces that HTML
// would collapse or hide (runs, line edges) are written as &nbsp;, lines are
// joined with <br> and lines are cut into chunks of at most chunkRunes runes
// joined with <wbr>. The only unescaped markup is the <br>, <wbr> and &nbsp;
// emitted here, which is why this is the one place that returns template.HTML.
func valueHTML(s string) template.HTML { return renderHTML(s, true) }

// inlineHTML renders untrusted single-line text (keys, tool, ids): same as
// valueHTML, but a newline is a visible marker and no <br> is ever emitted.
func inlineHTML(s string) template.HTML { return renderHTML(s, false) }

func renderHTML(s string, multiline bool) template.HTML {
	var lines [][]tok
	var cur []tok
	for _, t := range tokenize(s, multiline) {
		if t.nl {
			lines = append(lines, cur)
			cur = nil
			continue
		}
		cur = append(cur, t)
	}
	lines = append(lines, cur)
	var b strings.Builder
	for li, line := range lines {
		if li > 0 {
			b.WriteString("<br>")
		}
		n := 0
		for i, t := range line {
			w := utf8.RuneCountInString(t.s)
			if n > 0 && n+w > chunkRunes {
				b.WriteString("<wbr>")
				n = 0
			}
			n += w
			if t.s == " " && (i == 0 || i == len(line)-1 || line[i-1].s == " " || line[i+1].s == " ") {
				b.WriteString("&nbsp;")
				continue
			}
			b.WriteString(template.HTMLEscapeString(t.s))
		}
	}
	return template.HTML(b.String()) //nolint:gosec // every text token goes through HTMLEscapeString; only fixed <br>, <wbr> and &nbsp; are written raw
}

// Invisible reports runes that unicode.IsPrint accepts but that render as
// nothing; other displays of untrusted text (the CLI) escape them too.
func Invisible(r rune) bool { return invisible(r) }

// invisible reports default-ignorable runes that unicode.IsPrint lets through
// but that render as nothing (fillers, braille blank, joiners, variation
// selectors). Emoji presentation selectors therefore show as markers too.
func invisible(r rune) bool {
	switch r {
	case 0x3164, 0xFFA0, 0x115F, 0x1160, 0x2800, 0x034F, 0x17B4, 0x17B5:
		return true
	}
	return (r >= 0x180B && r <= 0x180F) ||
		unicode.Is(unicode.Variation_Selector, r) ||
		unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)
}

func optionalHTML(s string) template.HTML {
	if s == "" {
		return ""
	}
	return inlineHTML(s)
}
