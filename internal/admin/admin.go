// Package admin is the host-only control plane: an HTTP API served on a
// hardened unix socket plus the client the CLI uses to talk to it.
package admin

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const (
	maxBodyBytes   = 64 << 10
	maxExpiresIn   = 30 * 24 * time.Hour
	maxLabelChars  = 128
	maxProfile     = 64
	maxPathEntries = 16
	maxPathBytes   = 4096
	adminChannel   = "admin-cli"
)

type RegisterRequest struct {
	Label   string             `json:"label"`
	Profile string             `json:"profile,omitempty"`
	PathMap []session.PathPair `json:"path_map"`
	// ExpiresIn is a Go duration; empty means the session never expires.
	ExpiresIn string `json:"expires_in,omitempty"`
}

type RegisterResponse struct {
	ID    string `json:"id"`
	Token string `json:"token"`
}

// SessionView deliberately has no token or token hash.
type SessionView struct {
	ID        string             `json:"id"`
	Label     string             `json:"label"`
	Profile   string             `json:"profile,omitempty"`
	PathMap   []session.PathPair `json:"path_map"`
	ExpiresAt *time.Time         `json:"expires_at,omitempty"`
}

type PendingView struct {
	ID        string            `json:"id"`
	SessionID string            `json:"session_id"`
	Tool      string            `json:"tool"`
	Facts     map[string]string `json:"facts"`
	ExpiresAt time.Time         `json:"expires_at"`
}

type API struct {
	Sessions  *session.Store
	Approvals *approval.Manager
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		// Headers are already sent; abort so the client sees a truncated response rather than a clean one.
		panic(http.ErrAbortHandler)
	}
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func hasControl(s string) bool {
	return strings.IndexFunc(s, unicode.IsControl) >= 0
}

func validProfile(p string) bool {
	for _, r := range p {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return false
		}
	}
	return true
}

func validatePath(field, p string) string {
	switch {
	case p == "" || !filepath.IsAbs(p):
		return field + " must be an absolute path"
	case len(p) > maxPathBytes:
		return field + " is too long"
	case !utf8.ValidString(p) || hasControl(p):
		return field + " contains invalid characters"
	case filepath.Clean(p) != p:
		return field + " must be a clean path"
	}
	return ""
}

// validateRegister returns the parsed expiry or a fixed, input-free message.
func validateRegister(req RegisterRequest) (time.Duration, string) {
	switch {
	case req.Label == "":
		return 0, "label is required"
	case utf8.RuneCountInString(req.Label) > maxLabelChars:
		return 0, "label is too long"
	case !utf8.ValidString(req.Label) || hasControl(req.Label):
		return 0, "label contains invalid characters"
	case len(req.Profile) > maxProfile:
		return 0, "profile is too long"
	case !validProfile(req.Profile):
		return 0, "profile may only contain letters, digits, '.', '_' and '-'"
	case len(req.PathMap) == 0:
		return 0, "path_map must not be empty"
	case len(req.PathMap) > maxPathEntries:
		return 0, "path_map has too many entries"
	}
	seen := map[string]bool{}
	for i, p := range req.PathMap {
		field := "path_map[" + strconv.Itoa(i) + "]"
		if msg := validatePath(field+".container", p.Container); msg != "" {
			return 0, msg
		}
		if msg := validatePath(field+".host", p.Host); msg != "" {
			return 0, msg
		}
		if seen[p.Container] {
			return 0, field + ".container is a duplicate"
		}
		seen[p.Container] = true
		if fi, err := os.Stat(p.Host); err != nil || !fi.IsDir() {
			return 0, field + ".host is not an existing directory"
		}
	}
	var d time.Duration
	if req.ExpiresIn != "" {
		var err error
		if d, err = time.ParseDuration(req.ExpiresIn); err != nil {
			return 0, "expires_in is not a valid duration"
		}
		if d <= 0 {
			return 0, "expires_in must be greater than zero"
		}
		if d > maxExpiresIn {
			return 0, "expires_in must not exceed 720h"
		}
	}
	return d, ""
}

func isJSON(r *http.Request) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mt == "application/json"
}

func (a *API) register(w http.ResponseWriter, r *http.Request) {
	if !isJSON(r) {
		fail(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	var req RegisterRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(&req)
	if err == nil {
		// Anything after the first value, even a second valid one, is rejected.
		if _, err2 := dec.Token(); err2 != io.EOF {
			err = errors.New("trailing data")
		}
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			fail(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		fail(w, http.StatusBadRequest, "invalid request body")
		return
	}
	d, msg := validateRegister(req)
	if msg != "" {
		fail(w, http.StatusBadRequest, msg)
		return
	}
	// validateRegister is a superset of the store's checks, so an error here is a persistence failure.
	sess, token, err := a.Sessions.Register(req.Label, req.Profile, req.PathMap, d)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, RegisterResponse{ID: sess.ID, Token: token})
}

func (a *API) list(w http.ResponseWriter, _ *http.Request) {
	out := []SessionView{}
	for _, s := range a.Sessions.List() {
		out = append(out, SessionView{ID: s.ID, Label: s.Label, Profile: s.Profile, PathMap: s.PathMap, ExpiresAt: s.ExpiresAt})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) revoke(w http.ResponseWriter, r *http.Request) {
	ok, err := a.Sessions.Revoke(r.PathValue("id"))
	switch {
	case err != nil:
		fail(w, http.StatusInternalServerError, "internal error")
	case !ok:
		fail(w, http.StatusNotFound, "no such session")
	default:
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
	}
}

func (a *API) pending(w http.ResponseWriter, _ *http.Request) {
	out := []PendingView{}
	for _, v := range a.Approvals.PendingViews() {
		out = append(out, PendingView{ID: v.ID, SessionID: v.SessionID, Tool: v.Desc.Tool, Facts: v.Desc.Facts, ExpiresAt: v.ExpiresAt})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) decide(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := a.Approvals.DecideID(r.PathValue("id"), approve, adminChannel)
		switch {
		case errors.Is(err, approval.ErrNotPending):
			fail(w, http.StatusNotFound, "no such pending approval")
		case err != nil:
			fail(w, http.StatusInternalServerError, "internal error")
		default:
			writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
		}
	}
}

type route struct {
	method, pattern string
	h               http.HandlerFunc
}

func (a *API) Handler() http.Handler {
	routes := []route{
		{"POST", "/sessions", a.register},
		{"GET", "/sessions", a.list},
		{"DELETE", "/sessions/{id}", a.revoke},
		{"GET", "/pending", a.pending},
		{"POST", "/pending/{id}/approve", a.decide(true)},
		{"POST", "/pending/{id}/deny", a.decide(false)},
	}
	mux := http.NewServeMux()
	allowed := map[string][]string{}
	for _, rt := range routes {
		mux.HandleFunc(rt.method+" "+rt.pattern, rt.h)
		allowed[rt.pattern] = append(allowed[rt.pattern], rt.method)
	}
	// Method-less patterns lose to the method-specific ones above and turn wrong methods into a JSON 405.
	for pattern, methods := range allowed {
		allow := strings.Join(methods, ", ")
		mux.HandleFunc(pattern, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Allow", allow)
			fail(w, http.StatusMethodNotAllowed, "method not allowed")
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fail(w, http.StatusNotFound, "not found")
	})
	return harden(mux)
}

// harden bounds request bodies, disables caching and turns handler panics into a generic 500.
func harden(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				fail(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// Server returns an http.Server for the admin API with conservative timeouts.
func (a *API) Server() *http.Server {
	return &http.Server{
		Handler:           a.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}
