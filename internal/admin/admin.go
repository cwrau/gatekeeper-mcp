// Package admin is the host-only control plane: an HTTP API served on a
// hardened unix socket plus the client the CLI uses to talk to it.
package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/mcpname"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

const (
	maxBodyBytes   = 64 << 10
	maxExpiresIn   = 30 * 24 * time.Hour
	maxLabelChars  = 128
	maxProfile     = 64
	maxPathEntries = 16
	maxPathBytes   = 4096
	adminChannel   = "admin-cli"

	maxUpstreamsPerSession = 64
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
	Host      string             `json:"host,omitempty"`
	PathMap   []session.PathPair `json:"path_map"`
	ExpiresAt *time.Time         `json:"expires_at,omitempty"`
}

type PendingView struct {
	ID        string            `json:"id"`
	SessionID string            `json:"session_id"`
	Tool      string            `json:"tool"`
	Facts     map[string]string `json:"facts"`
	ExpiresAt time.Time         `json:"expires_at"`
	// SessionLabel is the label at request time, so an entry of a revoked session still maps to its owner.
	SessionLabel string    `json:"session_label"`
	Tier         int       `json:"tier"`
	Rule         string    `json:"rule"`
	RequestedAt  time.Time `json:"requested_at"`
}

func pendingView(v approval.View) PendingView {
	return PendingView{
		ID: v.ID, SessionID: v.SessionID, Tool: v.Desc.Tool, Facts: v.Desc.Facts, ExpiresAt: v.ExpiresAt,
		SessionLabel: v.SessionLabel, Tier: v.Tier, Rule: v.Rule, RequestedAt: v.RequestedAt,
	}
}

// UpstreamView describes a registered upstream without any of its values. Hash
// is a short fingerprint of the definition, enough to see that it changed.
type UpstreamView struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Hash string `json:"hash"`
}

type API struct {
	Sessions  *session.Store
	Approvals *approval.Manager
	// ForbiddenRoots are paths (the socket directory, the session store directory, ...) that
	// no registered host path may equal or contain. It is a guard rail, not a complete list of
	// what must stay out of a sandbox.
	ForbiddenRoots []string
	// OnRevoke, if set, is called with the id after a session was revoked.
	OnRevoke func(sessionID string)
	// OnUpstreamsSet, if set, is called after a session's upstream set was
	// replaced, with the new set as upstream name to definition hash (the
	// full 64 hex characters). The caller stops what the set no longer has.
	OnUpstreamsSet func(sessionID string, kept map[string]string)
	// ForbiddenTrees are directories gatekeeper owns outright (the working
	// directory of stdio upstreams). Unlike a ForbiddenRoot, nothing inside them
	// may be mapped either: a writable subdirectory would let a sandbox plant
	// files (.npmrc, node_modules/.bin, ...) that host processes pick up.
	ForbiddenTrees []string
	// DynamicForbidden, if set, is called at every registration; its paths are forbidden trees
	// (neither they, their ancestors nor their descendants may be mapped). The host's git hook
	// setup (the directories hooks run code from) can change while gatekeeper runs, so it cannot
	// be a fixed list. An error refuses the registration: a setup that cannot be verified is not
	// allowed to be mapped around.
	DynamicForbidden func() ([]string, error)
	PruneHostScratch func(host string) (removed, busy int, err error)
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

// unprintable reports any rune other than a plain space that is not printable, which covers
// control, format (zero-width, bidi), line and paragraph separator and exotic space runes.
func unprintable(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r != ' ' && !unicode.IsPrint(r) }) >= 0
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

// validateRegister returns the parsed expiry and the path map with symlink-resolved host paths,
// or a fixed, input-free message.
func (a *API) validateRegister(req RegisterRequest) (time.Duration, []session.PathPair, string) {
	switch {
	case req.Label == "":
		return 0, nil, "label is required"
	case utf8.RuneCountInString(req.Label) > maxLabelChars:
		return 0, nil, "label is too long"
	case !utf8.ValidString(req.Label) || unprintable(req.Label):
		return 0, nil, "label contains invalid characters"
	case len(req.Profile) > maxProfile:
		return 0, nil, "profile is too long"
	case !validProfile(req.Profile):
		return 0, nil, "profile may only contain letters, digits, '.', '_' and '-'"
	case len(req.PathMap) == 0:
		return 0, nil, "path_map must not be empty"
	case len(req.PathMap) > maxPathEntries:
		return 0, nil, "path_map has too many entries"
	}
	var dynamic []string
	if a.DynamicForbidden != nil {
		var err error
		if dynamic, err = a.DynamicForbidden(); err != nil {
			slog.Warn("registration refused: the host git hooks setup cannot be verified", "error", err)
			return 0, nil, "the host git hooks setup cannot be verified (see the gatekeeper log); fix it or set git_hooks: none"
		}
	}
	seen := map[string]bool{}
	resolved := make([]session.PathPair, 0, len(req.PathMap))
	for i, p := range req.PathMap {
		field := "path_map[" + strconv.Itoa(i) + "]"
		if msg := validatePath(field+".container", p.Container); msg != "" {
			return 0, nil, msg
		}
		if msg := validatePath(field+".host", p.Host); msg != "" {
			return 0, nil, msg
		}
		if seen[p.Container] {
			return 0, nil, field + ".container is a duplicate"
		}
		seen[p.Container] = true
		host, err := filepath.EvalSymlinks(p.Host)
		if err != nil {
			return 0, nil, field + ".host is not an existing directory"
		}
		if fi, err := os.Stat(host); err != nil || !fi.IsDir() {
			return 0, nil, field + ".host is not an existing directory"
		}
		if a.hostForbidden(host, dynamic) {
			return 0, nil, field + ".host must not be the filesystem root or contain gatekeeper state"
		}
		resolved = append(resolved, session.PathPair{Container: p.Container, Host: host})
	}
	var d time.Duration
	if req.ExpiresIn != "" {
		var err error
		if d, err = time.ParseDuration(req.ExpiresIn); err != nil {
			return 0, nil, "expires_in is not a valid duration"
		}
		if d <= 0 {
			return 0, nil, "expires_in must be greater than zero"
		}
		if d > maxExpiresIn {
			return 0, nil, "expires_in must not exceed 720h"
		}
	}
	return d, resolved, ""
}

// hostForbidden is true for the filesystem root, for any directory that equals
// or contains a forbidden root, and for any directory that equals, contains or
// lies inside a forbidden tree.
func (a *API) hostForbidden(host string, dynamic []string) bool {
	if host == "/" {
		return true
	}
	for _, root := range a.ForbiddenRoots {
		root = filepath.Clean(root)
		if r, err := filepath.EvalSymlinks(root); err == nil {
			root = r
		}
		if root == host || strings.HasPrefix(root, host+"/") {
			return true
		}
	}
	for _, tree := range append(slices.Clone(a.ForbiddenTrees), dynamic...) {
		tree = resolveLoose(filepath.Clean(tree))
		if tree == host || strings.HasPrefix(tree, host+"/") || strings.HasPrefix(host, tree+"/") {
			return true
		}
	}
	return false
}

// resolveLoose resolves symlinks of p; for a path that does not exist (yet) it
// resolves the nearest existing ancestor and appends the rest.
func resolveLoose(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	if parent := filepath.Dir(p); parent != p {
		return filepath.Join(resolveLoose(parent), filepath.Base(p))
	}
	return p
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
	d, pathMap, msg := a.validateRegister(req)
	if msg != "" {
		fail(w, http.StatusBadRequest, msg)
		return
	}
	// validateRegister is a superset of the store's checks, so an error here is a persistence failure.
	sess, token, err := a.Sessions.Register(req.Label, req.Profile, pathMap, d)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, RegisterResponse{ID: sess.ID, Token: token})
}

func (a *API) list(w http.ResponseWriter, _ *http.Request) {
	out := []SessionView{}
	for _, s := range a.Sessions.List() {
		out = append(out, SessionView{ID: s.ID, Label: s.Label, Profile: s.Profile, Host: s.Host, PathMap: s.PathMap, ExpiresAt: s.ExpiresAt})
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
		// Nothing a revoked session asked for may still be approved.
		if a.Approvals != nil {
			a.Approvals.CancelSession(r.PathValue("id"))
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
		// After the response: the revoke already happened, so a failing hook must
		// not turn it into a 500 the client would retry into a 404.
		a.notifyRevoked(r.PathValue("id"))
	}
}

func upstreamViews(list []session.StoredUpstream) []UpstreamView {
	out := make([]UpstreamView, 0, len(list))
	for _, u := range list {
		v := UpstreamView{Name: u.Name, Type: "unknown", Hash: u.Hash}
		if def, err := upstream.ParseDef(u.Definition); err == nil {
			v.Type = string(def.Kind())
		}
		if len(v.Hash) > 12 {
			v.Hash = v.Hash[:12]
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func decodeUpstreamDefs(w http.ResponseWriter, r *http.Request) (map[string]session.StoredUpstream, bool) {
	if !isJSON(r) {
		fail(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return nil, false
	}
	var raw map[string]json.RawMessage
	dec := json.NewDecoder(r.Body)
	err := dec.Decode(&raw)
	if err == nil {
		if _, err2 := dec.Token(); err2 != io.EOF {
			err = errors.New("trailing data")
		}
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			fail(w, http.StatusRequestEntityTooLarge, "request body too large")
			return nil, false
		}
		fail(w, http.StatusBadRequest, "body must be a JSON object mapping upstream names to definitions")
		return nil, false
	}
	// A JSON null decodes to a nil map without error; it must not silently wipe the
	// set. {} is the one way to clear.
	if raw == nil {
		fail(w, http.StatusBadRequest, "body must be a JSON object mapping upstream names to definitions")
		return nil, false
	}
	if len(raw) > maxUpstreamsPerSession {
		fail(w, http.StatusBadRequest, "too many upstreams")
		return nil, false
	}
	defs := make(map[string]session.StoredUpstream, len(raw))
	for name, body := range raw {
		if !mcpname.Valid(name) {
			fail(w, http.StatusBadRequest, "upstream names must match [a-z0-9][a-z0-9_-]{0,63}")
			return nil, false
		}
		def, perr := upstream.ParseDef(body)
		if perr != nil {
			fail(w, http.StatusBadRequest, "upstream "+name+": "+perr.Error())
			return nil, false
		}
		defs[name] = session.StoredUpstream{Name: name, Definition: def.Canonical(), Hash: def.Hash()}
	}
	return defs, true
}

// setUpstreams replaces the session's whole upstream set. Everything is
// validated before anything is stored, so a rejected request changes nothing.
// Error text carries only value-free ParseDef sentences and validated names;
// an invalid name is never echoed.
func (a *API) setUpstreams(w http.ResponseWriter, r *http.Request) {
	defs, ok := decodeUpstreamDefs(w, r)
	if !ok {
		return
	}
	switch err := a.Sessions.SetUpstreams(r.PathValue("id"), defs); {
	case errors.Is(err, session.ErrNoSession):
		fail(w, http.StatusNotFound, "no such session")
	case err != nil:
		fail(w, http.StatusInternalServerError, "internal error")
	default:
		// Deferred so it also runs after the 500 below: the set is stored by now,
		// and what it no longer has must stop either way. After the response, like
		// the revoke hook, so a failing hook cannot turn the call into a retried 500.
		defer func() {
			kept := make(map[string]string, len(defs))
			for name, u := range defs {
				kept[name] = u.Hash
			}
			a.notifyUpstreamsSet(r.PathValue("id"), kept)
		}()
		list, lerr := a.Sessions.Upstreams(r.PathValue("id"))
		if lerr != nil {
			fail(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, upstreamViews(list))
	}
}

func (a *API) listUpstreams(w http.ResponseWriter, r *http.Request) {
	list, err := a.Sessions.Upstreams(r.PathValue("id"))
	switch {
	case errors.Is(err, session.ErrNoSession):
		fail(w, http.StatusNotFound, "no such session")
	case err != nil:
		fail(w, http.StatusInternalServerError, "internal error")
	default:
		writeJSON(w, http.StatusOK, upstreamViews(list))
	}
}

func (a *API) notifyRevoked(id string) {
	if a.OnRevoke == nil {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			slog.Error("OnRevoke hook panicked", "panic_type", fmt.Sprintf("%T", p))
		}
	}()
	a.OnRevoke(id)
}

func (a *API) notifyUpstreamsSet(id string, kept map[string]string) {
	if a.OnUpstreamsSet == nil {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			slog.Error("OnUpstreamsSet hook panicked", "panic_type", fmt.Sprintf("%T", p))
		}
	}()
	a.OnUpstreamsSet(id, kept)
}

func (a *API) pending(w http.ResponseWriter, _ *http.Request) {
	out := []PendingView{}
	for _, v := range a.Approvals.PendingViews() {
		out = append(out, pendingView(v))
	}
	writeJSON(w, http.StatusOK, out)
}

// DecideRequest is the optional body of an approve or deny call.
type DecideRequest struct {
	// Channel names who decided in the audit log; it must carry the "ext:" prefix. Empty means "admin-cli".
	Channel string `json:"channel,omitempty"`
	// Reason is passed to the agent with a denial; denials only.
	Reason string `json:"reason,omitempty"`
}

const (
	extChannelPrefix = "ext:"
	maxExtChannel    = 48
)

// validExtChannel accepts "ext:" followed by 1 to 48 of [a-z0-9._-], starting with a letter or digit. Anything
// else is refused, so a caller cannot pose as the approval page, a session revocation or the CLI.
func validExtChannel(c string) bool {
	name, ok := strings.CutPrefix(c, extChannelPrefix)
	if !ok || name == "" || len(name) > maxExtChannel {
		return false
	}
	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case (r == '.' || r == '_' || r == '-') && i > 0:
		default:
			return false
		}
	}
	return true
}

// parseDecide reads the optional body. No body (nothing or only whitespace) means today's behavior. It returns
// the channel and sanitized reason, or the status and fixed message to refuse with.
func parseDecide(r *http.Request, approve bool) (channel, reason string, status int, msg string) {
	var req DecideRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(&req)
	if errors.Is(err, io.EOF) {
		return adminChannel, "", 0, ""
	}
	if !isJSON(r) {
		return "", "", http.StatusUnsupportedMediaType, "content type must be application/json"
	}
	if err == nil {
		if _, err2 := dec.Token(); err2 != io.EOF {
			err = errors.New("trailing data")
		}
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return "", "", http.StatusRequestEntityTooLarge, "request body too large"
		}
		return "", "", http.StatusBadRequest, "invalid request body"
	}
	channel = adminChannel
	if req.Channel != "" {
		if !validExtChannel(req.Channel) {
			return "", "", http.StatusBadRequest, "channel must be ext: followed by 1 to 48 of a-z, 0-9, '.', '_' and '-'"
		}
		channel = req.Channel
	}
	if req.Reason != "" {
		if approve {
			return "", "", http.StatusBadRequest, "reason is only allowed when denying"
		}
		if reason, err = approval.SanitizeReason(req.Reason); err != nil {
			return "", "", http.StatusBadRequest, "reason must be valid text of at most 200 characters"
		}
	}
	return channel, reason, 0, ""
}

func (a *API) decide(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		channel, reason, status, msg := parseDecide(r, approve)
		if status != 0 {
			fail(w, status, msg)
			return
		}
		err := a.Approvals.DecideIDWith(r.PathValue("id"), approve, channel, reason)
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
		{"POST", "/hosts", a.addHost},
		{"GET", "/hosts", a.listHosts},
		{"GET", "/server-key", a.serverKey},
		{"DELETE", "/hosts/{name}", a.revokeHost},
		{"PUT", "/sessions/{id}/upstreams", a.setUpstreams},
		{"GET", "/sessions/{id}/upstreams", a.listUpstreams},
		{"DELETE", "/hosts/{name}/scratch", a.pruneHostScratch},
		{"PUT", "/hosts/{name}/upstreams", a.setHostUpstreams},
		{"GET", "/hosts/{name}/upstreams", a.listHostUpstreams},
		{"GET", "/pending", a.pending},
		{"GET", "/pending/events", a.events},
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

// uncleanPath is true for anything but a canonical path: empty, trailing slash, "." or ".." or empty
// segments, backslashes and encoded slashes or backslashes.
func uncleanPath(u *url.URL) bool {
	esc := strings.ToLower(u.EscapedPath())
	if strings.Contains(esc, "%2f") || strings.Contains(esc, "%5c") || strings.Contains(u.Path, "\\") {
		return true
	}
	return u.Path != path.Clean(u.Path)
}

// harden bounds request bodies, disables caching and turns handler panics into a generic 500.
func harden(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		// ServeMux would answer unclean paths with a text/html redirect that echoes the path.
		if uncleanPath(r.URL) {
			fail(w, http.StatusNotFound, "not found")
			return
		}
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
