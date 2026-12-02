package remoteproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/mcpname"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const (
	MaxExpiry         = 720 * time.Hour
	MaxUpstreams      = 64
	maxAdminBody      = 64 << 10
	maxAdminLabel     = 128
	adminCallTimeout  = time.Minute
	adminRollbackTime = 30 * time.Second
)

// AdminLink is what the admin API needs from the main gatekeeper: the session calls of the host
// listener. *Client implements it.
type AdminLink interface {
	CreateSession(ctx context.Context, label, profile string, expiresIn time.Duration, upstreams ...string) (hostproto.SessionResponse, error)
	DeleteSession(ctx context.Context, id string) error
}

// Admin is the proxy's local admin API (served on a unix socket, see cli): the same four session
// operations as `remote session register|list|revoke` plus a replace of a session's upstreams.
// Nothing here ever returns a token hash; the token is returned once, by POST /sessions.
type Admin struct {
	Store     *Store
	Link      AdminLink
	Forbidden []string
	Now       func() time.Time

	mu sync.Mutex
}

type AdminRegisterRequest struct {
	Label     string             `json:"label"`
	PathMap   []session.PathPair `json:"path_map"`
	ExpiresIn string             `json:"expires_in,omitempty"`
	Upstreams []string           `json:"upstreams,omitempty"`
}

type AdminRegisterResponse struct {
	ID        string     `json:"id"`
	Token     string     `json:"token"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Upstreams []string   `json:"upstreams"`
}

type AdminSessionView struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

func (a *Admin) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Admin) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /sessions", a.register)
	mux.HandleFunc("GET /sessions", a.list)
	mux.HandleFunc("DELETE /sessions/{id}", a.revoke)
	mux.HandleFunc("PUT /sessions/{id}/upstreams", a.setUpstreams)
	return mux
}

func adminJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func adminFail(w http.ResponseWriter, code int, msg string) {
	adminJSON(w, code, map[string]string{"error": msg})
}

func decodeAdmin(w http.ResponseWriter, r *http.Request, out any) bool {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		adminFail(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAdminBody))
	if err != nil {
		adminFail(w, http.StatusRequestEntityTooLarge, "request body too large")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil || dec.More() {
		adminFail(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		adminFail(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}

func validAdminLabel(s string) bool {
	return s != "" && len(s) <= maxAdminLabel && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

func validUpstreamNames(names []string) string {
	if len(names) > MaxUpstreams {
		return "too many upstreams"
	}
	for i, n := range names {
		if !mcpname.Valid(n) {
			return "upstream names must match [a-z0-9][a-z0-9_-]{0,63}"
		}
		if slices.Contains(names[:i], n) {
			return "duplicate upstream name"
		}
	}
	return ""
}

// SameNames reports whether a and b hold the same names, in any order.
func SameNames(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// SessionExpiry is the local expiry: the shorter of the requested lifetime and the main
// gatekeeper's (nil: neither limits it).
func SessionExpiry(now time.Time, requested time.Duration, server *time.Time) *time.Time {
	var local *time.Time
	if requested > 0 {
		t := now.Add(requested)
		local = &t
	}
	switch {
	case local == nil:
		return server
	case server != nil && server.Before(*local):
		return server
	}
	return local
}

// linkFailure maps an error of the main gatekeeper to an answer that carries only its fixed
// texts, never a transport detail.
func linkFailure(w http.ResponseWriter, err error) {
	var se *StatusError
	if errors.As(err, &se) && se.Code >= 400 && se.Code < 500 && se.Code != http.StatusUnauthorized && se.Code != http.StatusForbidden {
		msg := se.Message
		if msg == "" {
			msg = "the main gatekeeper refused the request"
		}
		adminFail(w, se.Code, msg)
		return
	}
	slog.Warn("remote admin: the main gatekeeper could not be reached or failed", "error", err)
	adminFail(w, http.StatusBadGateway, "the main gatekeeper could not be reached")
}

func (a *Admin) rollback(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), adminRollbackTime)
	defer cancel()
	if err := a.Link.DeleteSession(ctx, id); err != nil {
		slog.Warn("remote admin: a session on the main gatekeeper could not be removed", "error", err)
	}
}

func (a *Admin) register(w http.ResponseWriter, r *http.Request) {
	var req AdminRegisterRequest
	if !decodeAdmin(w, r, &req) {
		return
	}
	if !validAdminLabel(req.Label) {
		adminFail(w, http.StatusBadRequest, "label must be 1 to 128 printable characters")
		return
	}
	if msg := validUpstreamNames(req.Upstreams); msg != "" {
		adminFail(w, http.StatusBadRequest, msg)
		return
	}
	var requested time.Duration
	if req.ExpiresIn != "" {
		d, err := time.ParseDuration(req.ExpiresIn)
		switch {
		case err != nil:
			adminFail(w, http.StatusBadRequest, "expires_in is not a valid duration")
			return
		case d <= 0:
			adminFail(w, http.StatusBadRequest, "expires_in must be greater than zero")
			return
		case d > MaxExpiry:
			adminFail(w, http.StatusBadRequest, "expires_in must not exceed 720h")
			return
		}
		requested = d
	}
	pm, err := ValidatePathMap(req.PathMap, a.Forbidden)
	if err != nil {
		adminFail(w, http.StatusBadRequest, err.Error())
		return
	}
	token, err := NewToken()
	if err != nil {
		adminFail(w, http.StatusInternalServerError, "internal error")
		return
	}
	localID, err := NewID()
	if err != nil {
		adminFail(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), adminCallTimeout)
	defer cancel()
	created, err := a.Link.CreateSession(ctx, req.Label, "", requested, req.Upstreams...)
	if err != nil {
		linkFailure(w, err)
		return
	}
	if !SameNames(req.Upstreams, created.Upstreams) {
		a.rollback(created.ID)
		adminFail(w, http.StatusBadGateway, "the main gatekeeper did not confirm the requested upstreams")
		return
	}
	sess := Session{
		ID: localID, Label: req.Label, PathMap: pm, RemoteID: created.ID,
		TokenHash: HashToken(token), CreatedAt: a.now(), ExpiresAt: SessionExpiry(a.now(), requested, created.ExpiresAt),
		Upstreams: slices.Clone(req.Upstreams),
	}
	if err := a.Store.Add(sess); err != nil {
		slog.Warn("remote admin: the session could not be stored", "error", err)
		a.rollback(created.ID)
		adminFail(w, http.StatusInternalServerError, "internal error")
		return
	}
	adminJSON(w, http.StatusCreated, AdminRegisterResponse{ID: sess.ID, Token: token, ExpiresAt: sess.ExpiresAt, Upstreams: slices.Sorted(slices.Values(req.Upstreams))})
}

func (a *Admin) list(w http.ResponseWriter, _ *http.Request) {
	list, err := a.Store.List()
	if err != nil {
		slog.Warn("remote admin: the sessions could not be read", "error", err)
		adminFail(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := make([]AdminSessionView, 0, len(list))
	for _, s := range list {
		out = append(out, AdminSessionView{ID: s.ID, Label: s.Label})
	}
	adminJSON(w, http.StatusOK, out)
}

func (a *Admin) revoke(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	sess, err := a.Store.Remove(r.PathValue("id"))
	switch {
	case errors.Is(err, ErrNoSession):
		adminFail(w, http.StatusNotFound, "unknown session")
		return
	case err != nil:
		slog.Warn("remote admin: the session could not be removed", "error", err)
		adminFail(w, http.StatusInternalServerError, "internal error")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), adminCallTimeout)
	defer cancel()
	if err := a.Link.DeleteSession(ctx, sess.RemoteID); err != nil {
		slog.Warn("remote admin: the local session is revoked, but the main gatekeeper could not be told; revoke it there with `gatekeeper session revoke`", "error", err)
	}
	w.WriteHeader(http.StatusNoContent)
}

type adminUpstreamsRequest struct {
	Names *[]string `json:"names"`
}

// setUpstreams replaces the upstream set of a session. The main gatekeeper takes the set only
// when a host session is created, so a new main session with the new set (and the rest of the
// lifetime) replaces the old one: the local id and token stay, RemoteID changes, and calls that
// are in flight on the old main session end with it.
func (a *Admin) setUpstreams(w http.ResponseWriter, r *http.Request) {
	var req adminUpstreamsRequest
	if !decodeAdmin(w, r, &req) {
		return
	}
	if req.Names == nil {
		adminFail(w, http.StatusBadRequest, "names is required")
		return
	}
	names := *req.Names
	if msg := validUpstreamNames(names); msg != "" {
		adminFail(w, http.StatusBadRequest, msg)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	list, err := a.Store.List()
	if err != nil {
		adminFail(w, http.StatusInternalServerError, "internal error")
		return
	}
	i := slices.IndexFunc(list, func(s Session) bool { return s.ID == r.PathValue("id") })
	if i < 0 || list[i].ExpiresAt != nil && !a.now().Before(*list[i].ExpiresAt) {
		adminFail(w, http.StatusNotFound, "unknown session")
		return
	}
	old := list[i]
	var remaining time.Duration
	if old.ExpiresAt != nil {
		remaining = max(old.ExpiresAt.Sub(a.now()), time.Second)
	}
	ctx, cancel := context.WithTimeout(r.Context(), adminCallTimeout)
	defer cancel()
	created, err := a.Link.CreateSession(ctx, old.Label, "", remaining, names...)
	if err != nil {
		linkFailure(w, err)
		return
	}
	if !SameNames(names, created.Upstreams) {
		a.rollback(created.ID)
		adminFail(w, http.StatusBadGateway, "the main gatekeeper did not confirm the requested upstreams")
		return
	}
	err = a.Store.Update(old.ID, func(s Session) (Session, error) {
		s.RemoteID = created.ID
		s.Upstreams = slices.Clone(names)
		s.ExpiresAt = SessionExpiry(a.now(), remaining, created.ExpiresAt)
		if old.ExpiresAt != nil && s.ExpiresAt != nil && s.ExpiresAt.After(*old.ExpiresAt) {
			s.ExpiresAt = old.ExpiresAt
		}
		return s, nil
	})
	if err != nil {
		a.rollback(created.ID)
		if errors.Is(err, ErrNoSession) {
			adminFail(w, http.StatusNotFound, "unknown session")
			return
		}
		slog.Warn("remote admin: the session could not be updated", "error", err)
		adminFail(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.rollback(old.RemoteID)
	w.WriteHeader(http.StatusNoContent)
}
