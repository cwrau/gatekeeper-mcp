package hostlink

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func (s *Server) enroll(w http.ResponseWriter, _ *http.Request, _ string, body []byte) {
	var req hostproto.EnrollRequest
	if err := decodeJSON(body, &req); err != nil || !hostproto.ValidHostName(req.Host) {
		writeError(w, http.StatusBadRequest, "invalid enrollment request")
		return
	}
	if !s.hostLim.peek(req.Host) {
		writeError(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	pub, err := base64.StdEncoding.DecodeString(req.PubKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		writeError(w, http.StatusBadRequest, "invalid enrollment request")
		return
	}
	if err := s.o.Store.EnrollHost(req.Host, req.Token, ed25519.PublicKey(pub)); err != nil {
		s.hostLim.allow(req.Host)
		slog.Debug("hostlink enrollment refused")
		writeError(w, http.StatusUnauthorized, "enrollment failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func validLabel(s string) bool {
	if s == "" || utf8.RuneCountInString(s) > maxLabelChars || !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

func (s *Server) sessionTTL(host string, requested int64) time.Duration {
	ttl := s.hostLimits(host).SessionTTL
	if ttl <= 0 {
		ttl = s.o.SessionTTL
	}
	ttl = min(ttl, MaxSessionTTL)
	if d := time.Duration(requested) * time.Second; requested > 0 && d < ttl {
		ttl = d
	}
	return ttl
}

func (s *Server) hostSessions(host string) int {
	now := time.Now()
	n := 0
	for _, sess := range s.o.Store.List() {
		if sess.Host == host && (sess.ExpiresAt == nil || sess.ExpiresAt.After(now)) {
			n++
		}
	}
	return n
}

func (s *Server) createSession(w http.ResponseWriter, _ *http.Request, host string, body []byte) {
	var req hostproto.SessionRequest
	if err := decodeJSON(body, &req); err != nil || req.ExpiresInSeconds < 0 {
		writeError(w, http.StatusBadRequest, "invalid session request")
		return
	}
	if !validLabel(req.Label) {
		writeError(w, http.StatusBadRequest, "invalid label")
		return
	}
	profile := ""
	if s.o.Profile != nil {
		profile = s.o.Profile(host)
	}
	s.smu.Lock()
	defer s.smu.Unlock()
	if limit := s.hostLimits(host).MaxSessions; s.hostSessions(host) >= limit {
		writeError(w, http.StatusTooManyRequests, "too many sessions for this host (limit "+strconv.Itoa(limit)+"): revoke unused ones")
		return
	}
	ttl := s.sessionTTL(host, req.ExpiresInSeconds)
	label := host + "/" + req.Label
	var sess session.Session
	var err error
	if len(req.Upstreams) > 0 {
		if s.o.Upstreams == nil {
			writeError(w, http.StatusUnprocessableEntity, unknownUpstream)
			return
		}
		sess, err = s.o.Store.RegisterForHostWithUpstreams(host, label, profile, ttl, req.Upstreams)
	} else {
		sess, _, err = s.o.Store.RegisterForHost(host, label, profile, ttl)
	}
	if errors.Is(err, session.ErrUnknownUpstream) {
		writeError(w, http.StatusUnprocessableEntity, unknownUpstream)
		return
	}
	if err != nil {
		slog.Warn("hostlink session registration failed", "host", host, "error", err)
		writeError(w, http.StatusConflict, "session could not be registered")
		return
	}
	names := slices.Compact(slices.Sorted(slices.Values(req.Upstreams)))
	writeJSON(w, http.StatusCreated, hostproto.SessionResponse{ID: sess.ID, ExpiresAt: sess.ExpiresAt, Upstreams: names})
}

func (s *Server) deleteSession(w http.ResponseWriter, r *http.Request, host string, _ []byte) {
	id := r.PathValue("id")
	sess, ok := s.ownSession(host, id)
	if !ok {
		writeError(w, http.StatusNotFound, "unknown session")
		return
	}
	if _, err := s.o.Store.Revoke(sess.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.CancelSession(sess.ID)
	if s.o.OnRevoke != nil {
		s.o.OnRevoke(sess.ID)
	}
	w.WriteHeader(http.StatusNoContent)
}
