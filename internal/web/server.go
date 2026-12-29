package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/cwrau/gatekeeper-mcp/internal/aoe"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/oauth"
	"github.com/cwrau/gatekeeper-mcp/internal/rules"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const (
	sessionCookie  = "__Host-gk_web"
	loginCookie    = "__Host-gk_login"
	maxFormBody    = 4 << 10
	maxJSONBody    = 64 << 10
	maxSessions    = 16
	maxLogins      = 64
	maxEnrollments = 4
	maxEnrollTries = 5
	loginTTL       = 2 * time.Minute
	enrollTTL      = 10 * time.Minute
	ceremonyLimit  = 10
	limiterWindow  = time.Minute
	idLen          = 12
	enrollIDLen    = 64
	devicePrefix   = "/device/v1/"
)

var (
	ErrNotConfigured = errors.New("the passkey login is not configured (web.origin)")
	ErrNameTaken     = errors.New("a passkey or a pending enrollment already uses this name")
	ErrInvalidName   = errors.New("name must match [a-z0-9][a-z0-9-]{0,31}")
)

type Store interface {
	WebUserID() ([]byte, error)
	AddWebCredential(session.WebCredential) error
	WebCredentialNameTaken(name string) (bool, error)
	WebCredentials() ([]session.WebCredential, error)
	UpdateWebCredential(id, credential []byte, usedAt time.Time) error
	RevokeWebCredential(name string) (bool, error)
}

type Config struct {
	Origin         string
	SessionIdle    time.Duration
	SessionMax     time.Duration
	ClientIPHeader string
	RateLimit      int
	ActionDetail   func(id string) (link, note string)
	ActionClosed   func(id string) (outcome, next string, ok bool)
	Devices        http.Handler
	OAuth          OAuthFlow
	AoE            *aoe.Sessions
	Rules          *rules.Service
}

type OAuthFlow interface {
	ClientDocument() []byte
	IsLogin(actionID string) bool
	Start(ctx context.Context, actionID string) (authURL, cookie string, err error)
	Callback(ctx context.Context, query url.Values, cookie string) (oauth.Result, error)
	Logins() ([]oauth.Login, error)
	Relogin(loginID string) (actionID string, err error)
	MissingScopes(actionID string) []string
	Deny(actionID string) bool
}

type webSession struct {
	cred    string
	created time.Time
	seen    time.Time
	csrf    string
}

type loginCeremony struct {
	data    webauthn.SessionData
	expires time.Time
}

type enrollment struct {
	name    string
	expires time.Time
	tries   int
	data    *webauthn.SessionData
}

type Server struct {
	cfg       Config
	host      string
	approvals *approval.Manager
	store     Store
	wa        *webauthn.WebAuthn
	page      http.Handler
	limiter   *approval.RateLimiter
	ceremony  *approval.RateLimiter
	now       func() time.Time

	mu       sync.Mutex
	sessions map[[32]byte]*webSession
	logins   map[[32]byte]*loginCeremony
	enrolls  map[string]*enrollment
	stepUps  map[string]*stepUp
}

func New(cfg Config, approvals *approval.Manager, store Store) (*Server, error) {
	s := &Server{
		cfg: cfg, approvals: approvals, store: store, now: time.Now,
		limiter:  approval.NewRateLimiter(cfg.RateLimit, limiterWindow),
		ceremony: approval.NewRateLimiter(ceremonyLimit, limiterWindow),
		sessions: map[[32]byte]*webSession{}, logins: map[[32]byte]*loginCeremony{}, enrolls: map[string]*enrollment{},
		stepUps: map[string]*stepUp{},
	}
	s.page = approvals.PageHandler(approval.NewRateLimiter(cfg.RateLimit, limiterWindow), cfg.ClientIPHeader, cfg.AoE.TitleAndID)
	if cfg.Origin == "" {
		return s, nil
	}
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, errors.New("web: origin must be an https URL")
	}
	s.host = strings.ToLower(u.Host)
	s.wa, err = webauthn.New(&webauthn.Config{
		RPID:                  strings.ToLower(u.Hostname()),
		RPDisplayName:         "gatekeeper",
		RPOrigins:             []string{cfg.Origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: loginTTL, TimeoutUVD: loginTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: enrollTTL, TimeoutUVD: enrollTTL},
		},
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func setHeaders(w http.ResponseWriter, scripts bool) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Robots-Tag", "noindex")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	csp := "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	if scripts {
		csp = "default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	}
	h.Set("Content-Security-Policy", csp)
}

func respond(w http.ResponseWriter, code int, contentType string, body []byte, scripts bool) {
	setHeaders(w, scripts)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(code)
	_, _ = w.Write(body) //nolint:gosec // bodies are html/template output, JSON, or text/plain with nosniff
}

func plain(w http.ResponseWriter, code int, msg string) {
	respond(w, code, "text/plain; charset=utf-8", []byte(msg+"\n"), false)
}

func notFound(w http.ResponseWriter) { plain(w, http.StatusNotFound, "not found") }

func redirect(w http.ResponseWriter, to string) {
	setHeaders(w, false)
	w.Header().Set("Location", to)
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusSeeOther)
}

func uncleanPath(u *url.URL) bool {
	esc := strings.ToLower(u.EscapedPath())
	if strings.Contains(esc, "%2f") || strings.Contains(esc, "%5c") || strings.Contains(u.Path, "\\") {
		return true
	}
	return u.Path == "" || u.Path != path.Clean(u.Path)
}

func validApprovalID(id string) bool {
	if len(id) != idLen {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validEnrollID(id string) bool { return len(id) == enrollIDLen && validHex(id) }

func validHex(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func randToken() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func tokenKey(v string) [32]byte { return sha256.Sum256([]byte(v)) }

func (s *Server) hostOK(r *http.Request) bool {
	return s.host != "" && strings.EqualFold(r.Host, s.host)
}

func (s *Server) originOK(r *http.Request) bool {
	return r.Header.Get("Origin") == s.cfg.Origin
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			if rec == http.ErrAbortHandler { //nolint:errorlint // recover() value, not a wrapped error; net/http compares it the same way
				panic(rec)
			}
			slog.Error("web handler panicked")
			plain(w, http.StatusInternalServerError, "internal error")
		}
	}()
	if uncleanPath(r.URL) {
		if !s.limiter.Allow(approval.ClientKey(r, s.cfg.ClientIPHeader)) {
			plain(w, http.StatusTooManyRequests, "too many requests")
			return
		}
		notFound(w)
		return
	}
	p := r.URL.Path
	if p == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		plain(w, http.StatusOK, "ok")
		return
	}
	if strings.HasPrefix(p, "/a/") {
		s.page.ServeHTTP(w, r)
		return
	}
	if !s.limiter.Allow(approval.ClientKey(r, s.cfg.ClientIPHeader)) {
		plain(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	if !s.hostOK(r) {
		notFound(w)
		return
	}
	w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	s.route(w, r, p)
}

func (s *Server) route(w http.ResponseWriter, r *http.Request, p string) {
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	post := r.Method == http.MethodPost
	switch {
	case p == "/" && get:
		s.serveInbox(w, r)
	case p == "/login" && get:
		s.serveLoginPage(w, r)
	case p == "/static/webauthn.js" && get:
		respond(w, http.StatusOK, "text/javascript; charset=utf-8", []byte(webauthnJS), false)
	case p == "/login/begin" && post:
		s.serveLoginBegin(w, r)
	case p == "/login/finish" && post:
		s.serveLoginFinish(w, r)
	case p == "/logout" && post:
		s.serveLogout(w, r)
	case strings.HasPrefix(p, "/p/") && validApprovalID(p[len("/p/"):]) && (get || post):
		if get {
			s.serveApproval(w, r, p[len("/p/"):])
		} else {
			s.serveApprovalDecision(w, r, p[len("/p/"):])
		}
	case s.cfg.Rules != nil && strings.HasPrefix(p, "/p/") && strings.HasSuffix(p, "/remember") &&
		validApprovalID(strings.TrimSuffix(p[len("/p/"):], "/remember")) && (get || post):
		if id := strings.TrimSuffix(p[len("/p/"):], "/remember"); get {
			s.serveRememberForm(w, r, id)
		} else {
			s.serveRememberPreview(w, r, id)
		}
	case s.cfg.Rules != nil && p == rulesPath && get:
		s.serveRules(w, r)
	case s.cfg.Rules != nil && strings.HasPrefix(p, rulesPath+"/") && post:
		if id, verb, _ := strings.Cut(p[len(rulesPath)+1:], "/"); validApprovalID(id) && (verb == "delete" || verb == "shorten") {
			s.serveRuleChange(w, r, id, verb)
		} else {
			notFound(w)
		}
	case s.cfg.Rules != nil && strings.HasPrefix(p, "/confirm/"):
		s.routeConfirm(w, r, p[len("/confirm/"):])
	case strings.HasPrefix(p, "/act/") && validApprovalID(p[len("/act/"):]) && get:
		s.serveAction(w, r, p[len("/act/"):])
	case s.cfg.OAuth != nil && strings.HasPrefix(p, "/act/") && strings.HasSuffix(p, "/login") &&
		validApprovalID(strings.TrimSuffix(p[len("/act/"):], "/login")) && post:
		s.serveOAuthStart(w, r, strings.TrimSuffix(p[len("/act/"):], "/login"))
	case s.cfg.OAuth != nil && strings.HasPrefix(p, "/act/") && strings.HasSuffix(p, "/cancel") &&
		validApprovalID(strings.TrimSuffix(p[len("/act/"):], "/cancel")) && post:
		s.serveOAuthCancel(w, r, strings.TrimSuffix(p[len("/act/"):], "/cancel"))
	case s.cfg.OAuth != nil && p == loginsPath && get:
		s.serveLogins(w, r)
	case s.cfg.OAuth != nil && strings.HasPrefix(p, loginsPath+"/") && strings.HasSuffix(p, "/login") &&
		oauth.ValidLoginID(strings.TrimSuffix(p[len(loginsPath)+1:], "/login")) && post:
		s.serveRelogin(w, r, strings.TrimSuffix(p[len(loginsPath)+1:], "/login"))
	case s.cfg.OAuth != nil && p == oauth.ClientDocumentPath && get:
		respond(w, http.StatusOK, "application/json", s.cfg.OAuth.ClientDocument(), false)
	case s.cfg.OAuth != nil && p == oauth.CallbackPath && get:
		s.serveOAuthCallback(w, r)
	case strings.HasPrefix(p, devicePrefix) && s.cfg.Devices != nil:
		s.cfg.Devices.ServeHTTP(w, r)
	case strings.HasPrefix(p, "/enroll/"):
		s.routeEnroll(w, r, strings.TrimPrefix(p, "/enroll/"), get, post)
	default:
		notFound(w)
	}
}

func (s *Server) routeEnroll(w http.ResponseWriter, r *http.Request, rest string, get, post bool) {
	id, step, _ := strings.Cut(rest, "/")
	if !validEnrollID(id) {
		notFound(w)
		return
	}
	switch {
	case step == "" && get:
		s.serveEnrollPage(w, id)
	case step == "begin" && post:
		s.serveEnrollBegin(w, r, id)
	case step == "finish" && post:
		s.serveEnrollFinish(w, r, id)
	default:
		notFound(w)
	}
}

func (s *Server) newSession(cred string) (string, *webSession) {
	tok := base64.RawURLEncoding.EncodeToString(randToken())
	now := s.now()
	ws := &webSession{cred: cred, created: now, seen: now, csrf: base64.RawURLEncoding.EncodeToString(randToken())}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)
	for len(s.sessions) >= maxSessions {
		var oldest [32]byte
		var at time.Time
		first := true
		for k, v := range s.sessions {
			if first || v.created.Before(at) {
				oldest, at, first = k, v.created, false
			}
		}
		delete(s.sessions, oldest)
	}
	s.sessions[tokenKey(tok)] = ws
	return tok, ws
}

func (s *Server) sweepLocked(now time.Time) {
	for k, v := range s.sessions {
		if s.expired(v, now) {
			delete(s.sessions, k)
		}
	}
	for k, v := range s.logins {
		if !now.Before(v.expires) {
			delete(s.logins, k)
		}
	}
	for k, v := range s.enrolls {
		if !now.Before(v.expires) {
			delete(s.enrolls, k)
		}
	}
}

func (s *Server) expired(ws *webSession, now time.Time) bool {
	return now.Sub(ws.seen) >= s.cfg.SessionIdle || now.Sub(ws.created) >= s.cfg.SessionMax
}

func (s *Server) authenticate(r *http.Request) (webSession, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" || len(c.Value) > 64 {
		return webSession{}, false
	}
	key := tokenKey(c.Value)
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	ws := s.sessions[key]
	if ws == nil {
		return webSession{}, false
	}
	if s.expired(ws, now) {
		delete(s.sessions, key)
		return webSession{}, false
	}
	ws.seen = now
	return *ws, true
}

func (s *Server) dropSession(r *http.Request) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return
	}
	s.mu.Lock()
	delete(s.sessions, tokenKey(c.Value))
	s.mu.Unlock()
}

func (s *Server) setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
		MaxAge: int(maxAge / time.Second),
	})
}

func (s *Server) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

func readBody(w http.ResponseWriter, r *http.Request, wantType string, limit int64) ([]byte, bool) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != wantType {
		plain(w, http.StatusUnsupportedMediaType, "unsupported media type")
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			plain(w, http.StatusRequestEntityTooLarge, "request too large")
			return nil, false
		}
		plain(w, http.StatusBadRequest, "bad request")
		return nil, false
	}
	return body, true
}

func csrfOK(ws webSession, got string) bool {
	return got != "" && subtle.ConstantTimeCompare([]byte(ws.csrf), []byte(got)) == 1
}

func (s *Server) RevokeSessions(cred string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, v := range s.sessions {
		if v.cred == cred {
			delete(s.sessions, k)
			n++
		}
	}
	return n
}

func (s *Server) ApprovalURL(id string) string {
	if s.cfg.Origin == "" {
		return ""
	}
	return s.cfg.Origin + "/p/" + id
}

func (s *Server) ActionURL(id string) string {
	if s.cfg.Origin == "" {
		return ""
	}
	return s.cfg.Origin + "/act/" + id
}
