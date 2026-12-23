package devices

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/browserrelay"
	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/oauth"
	"github.com/cwrau/gatekeeper-mcp/internal/phonesign"
	"github.com/cwrau/gatekeeper-mcp/internal/pinremote"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const (
	Prefix          = "/device/v1/"
	maxBody         = 8 << 10
	maxCallback     = 4 << 10
	maxWait         = 60 * time.Second
	writeMargin     = 15 * time.Second
	maxPollsPerDev  = 2
	openLimit       = 20
	defaultDevLimit = 120
	itemIDLen       = 12
)

type limiters struct {
	open, device *approval.RateLimiter
}

func newLimiters(perDevice int) limiters {
	if perDevice <= 0 {
		perDevice = defaultDevLimit
	}
	return limiters{
		open:   approval.NewRateLimiter(openLimit, time.Minute),
		device: approval.NewRateLimiter(perDevice, time.Minute),
	}
}

type QueueResponse struct {
	Version       string              `json:"version"`
	BrowserLogins []browserrelay.Item `json:"browser_logins"`
	Signing       []phonesign.Item    `json:"signing"`
	Approvals     []ApprovalItem      `json:"approvals"`
	Actions       []ActionItem        `json:"actions"`
	PINUnlocks    []pinremote.Item    `json:"pin_unlocks"`
	PINKey        string              `json:"pin_key,omitempty"`
}

type RelayRequest struct {
	CallbackURL string `json:"callback_url"`
}

type RelayResponse struct {
	Status int `json:"status"`
}

type PushRequest struct {
	Endpoint string `json:"endpoint"`
	P256DH   string `json:"p256dh"`
	Auth     string `json:"auth"`
}

type EnrollRequest struct {
	Name       string       `json:"name"`
	Token      string       `json:"token"`
	PublicKey  string       `json:"public_key"`
	ConfirmKey string       `json:"confirm_key,omitempty"`
	Push       *PushRequest `json:"push,omitempty"`
}

type EnrollResponse struct {
	Device    string `json:"device"`
	ServerKey string `json:"server_key"`
	PINKey    string `json:"pin_key,omitempty"`
}

func baseHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Type", "application/json")
}

func encode(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{\"error\":\"internal error\"}\n")
	}
	return append(b, '\n')
}

func writePlain(w http.ResponseWriter, status int, msg string) {
	body := encode(map[string]string{"error": msg})
	baseHeaders(w)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *Service) writeSigned(w http.ResponseWriter, r *http.Request, status int, v any) {
	key, err := s.serverKey()
	if err != nil {
		writePlain(w, http.StatusInternalServerError, "internal error")
		return
	}
	body := encode(v)
	baseHeaders(w)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set(HeaderRespSig, SignResponse(key, r, status, BodyHash(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *Service) fail(w http.ResponseWriter, r *http.Request, status int, msg string) {
	s.writeSigned(w, r, status, map[string]string{"error": msg})
}

func (s *Service) clientKey(r *http.Request) string { return approval.ClientKey(r, s.o.ClientIPHeader) }

func readBody(w http.ResponseWriter, r *http.Request, method string) ([]byte, bool) {
	if method == http.MethodGet {
		if r.ContentLength > 0 {
			writePlain(w, http.StatusBadRequest, "bad request")
			return nil, false
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, 1))
		if err != nil || len(b) > 0 {
			writePlain(w, http.StatusBadRequest, "bad request")
			return nil, false
		}
		return []byte{}, true
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		writePlain(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return nil, false
	}
	if r.ContentLength > maxBody {
		writePlain(w, http.StatusRequestEntityTooLarge, "request too large")
		return nil, false
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			writePlain(w, http.StatusRequestEntityTooLarge, "request too large")
			return nil, false
		}
		writePlain(w, http.StatusBadRequest, "bad request")
		return nil, false
	}
	return b, true
}

func decodeStrict(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, Prefix)
	get := r.Method == http.MethodGet
	post := r.Method == http.MethodPost
	switch {
	case rest == "server-key" && get:
		s.serveServerKey(w, r)
	case rest == "enroll" && post:
		s.serveEnroll(w, r)
	case rest == "queue" && get:
		s.authed(w, r, http.MethodGet, s.serveQueue)
	case rest == "push" && post:
		s.authed(w, r, http.MethodPost, s.servePush)
	case rest == "oauth" && get:
		s.authed(w, r, http.MethodGet, s.serveLogins)
	case strings.HasPrefix(rest, "oauth/") && strings.HasSuffix(rest, "/login") && post && oauth.ValidLoginID(strings.TrimSuffix(rest[len("oauth/"):], "/login")):
		s.authenticated(w, r, http.MethodPost, true, func(w http.ResponseWriter, r *http.Request, c caller) {
			s.serveRelogin(w, r, c, strings.TrimSuffix(rest[len("oauth/"):], "/login"))
		})
	case strings.HasPrefix(rest, "relay/") && post && validItemID(rest[len("relay/"):]):
		s.authed(w, r, http.MethodPost, func(w http.ResponseWriter, r *http.Request, d session.Device, st *devState, body []byte) {
			s.serveRelay(w, r, d, st, body, rest[len("relay/"):])
		})
	case strings.HasPrefix(rest, "login/") && strings.HasSuffix(rest, "/opened") && post && validItemID(strings.TrimSuffix(rest[len("login/"):], "/opened")):
		s.authed(w, r, http.MethodPost, func(w http.ResponseWriter, r *http.Request, d session.Device, _ *devState, body []byte) {
			s.serveOpened(w, r, d, body, strings.TrimSuffix(rest[len("login/"):], "/opened"))
		})
	case strings.HasPrefix(rest, "sign/") && strings.HasSuffix(rest, "/refuse") && post && validItemID(strings.TrimSuffix(rest[len("sign/"):], "/refuse")):
		s.authed(w, r, http.MethodPost, func(w http.ResponseWriter, r *http.Request, d session.Device, _ *devState, body []byte) {
			s.serveSignRefuse(w, r, d, body, strings.TrimSuffix(rest[len("sign/"):], "/refuse"))
		})
	case strings.HasPrefix(rest, "sign/") && get && validItemID(rest[len("sign/"):]):
		s.authed(w, r, http.MethodGet, func(w http.ResponseWriter, r *http.Request, d session.Device, _ *devState, _ []byte) {
			s.serveSignGet(w, r, d, rest[len("sign/"):])
		})
	case strings.HasPrefix(rest, "sign/") && post && validItemID(rest[len("sign/"):]):
		s.authenticated(w, r, http.MethodPost, true, func(w http.ResponseWriter, r *http.Request, c caller) {
			s.serveSignAnswer(w, r, c.dev, c.st, c.body, rest[len("sign/"):], c.confirmed)
		})
	case strings.HasPrefix(rest, "pin/") && strings.HasSuffix(rest, "/refuse") && post && validItemID(strings.TrimSuffix(rest[len("pin/"):], "/refuse")):
		s.authed(w, r, http.MethodPost, func(w http.ResponseWriter, r *http.Request, d session.Device, _ *devState, body []byte) {
			s.servePINRefuse(w, r, d, body, strings.TrimSuffix(rest[len("pin/"):], "/refuse"))
		})
	case strings.HasPrefix(rest, "pin/") && get && validItemID(rest[len("pin/"):]):
		s.authed(w, r, http.MethodGet, func(w http.ResponseWriter, r *http.Request, d session.Device, _ *devState, _ []byte) {
			s.servePINGet(w, r, d, rest[len("pin/"):])
		})
	case strings.HasPrefix(rest, "pin/") && post && validItemID(rest[len("pin/"):]):
		s.authenticated(w, r, http.MethodPost, true, func(w http.ResponseWriter, r *http.Request, c caller) {
			s.servePINAnswer(w, r, c, rest[len("pin/"):])
		})
	case strings.HasPrefix(rest, "approvals/") && post && decisionPath(rest[len("approvals/"):]) != "":
		id, verb, _ := strings.Cut(rest[len("approvals/"):], "/")
		s.authenticated(w, r, http.MethodPost, true, func(w http.ResponseWriter, r *http.Request, c caller) {
			s.serveDecision(w, r, c, id, verb == "approve")
		})
	case s.o.Rules != nil && post && strings.HasPrefix(rest, "approvals/") && strings.HasSuffix(rest, "/preview") && validItemID(strings.TrimSuffix(rest[len("approvals/"):], "/preview")):
		s.authed(w, r, http.MethodPost, func(w http.ResponseWriter, r *http.Request, _ session.Device, _ *devState, body []byte) {
			s.servePreview(w, r, body, strings.TrimSuffix(rest[len("approvals/"):], "/preview"))
		})
	case s.o.Rules != nil && rest == "rules" && get:
		s.authed(w, r, http.MethodGet, s.serveRules)
	case s.o.Rules != nil && post && strings.HasPrefix(rest, "rules/") && strings.HasSuffix(rest, "/delete") && validItemID(strings.TrimSuffix(rest[len("rules/"):], "/delete")):
		s.authenticated(w, r, http.MethodPost, true, func(w http.ResponseWriter, r *http.Request, c caller) {
			s.serveRuleDelete(w, r, c, strings.TrimSuffix(rest[len("rules/"):], "/delete"))
		})
	default:
		writePlain(w, http.StatusNotFound, "not found")
	}
}

func validItemID(id string) bool { return lowerHex(id, itemIDLen) }

func decisionPath(p string) string {
	id, verb, ok := strings.Cut(p, "/")
	if !ok || !validItemID(id) || (verb != "approve" && verb != "deny") {
		return ""
	}
	return verb
}

func (s *Service) serveServerKey(w http.ResponseWriter, r *http.Request) {
	if !s.lim.open.Allow(s.clientKey(r)) {
		writePlain(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	q := r.URL.Query()
	nonce := q.Get("nonce")
	if len(q) != 1 || len(q["nonce"]) != 1 || !hostauth.ValidNonce(nonce) {
		writePlain(w, http.StatusBadRequest, "invalid nonce")
		return
	}
	key, err := s.serverKey()
	if err != nil {
		writePlain(w, http.StatusInternalServerError, "internal error")
		return
	}
	body := encode(hostauth.EnrollResponse{ServerKey: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))})
	baseHeaders(w)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set(HeaderRespSig, hostauth.SignServerKey(key, nonce, hostauth.BodyHash(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func decodePush(p *PushRequest) (session.DevicePush, error) {
	dh, err1 := base64.RawURLEncoding.DecodeString(strings.TrimRight(p.P256DH, "="))
	auth, err2 := base64.RawURLEncoding.DecodeString(strings.TrimRight(p.Auth, "="))
	if err1 != nil || err2 != nil {
		return session.DevicePush{}, ErrBadPush
	}
	t := PushTarget{Endpoint: p.Endpoint, P256DH: dh, Auth: auth}
	if err := ValidatePushTarget(t); err != nil {
		return session.DevicePush{}, err
	}
	return session.DevicePush{Endpoint: t.Endpoint, P256DH: dh, Auth: auth}, nil
}

func decodeKey(s string) ([]byte, bool) {
	if len(s) > 2*maxPublicKeyB {
		return nil, false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	if _, err := ParsePublicKey(b); err != nil {
		return nil, false
	}
	return b, true
}

func (s *Service) serveEnroll(w http.ResponseWriter, r *http.Request) {
	ck := s.clientKey(r)
	if !s.lim.open.Allow(ck) {
		writePlain(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	body, ok := readBody(w, r, http.MethodPost)
	if !ok {
		return
	}
	var req EnrollRequest
	if err := decodeStrict(body, &req); err != nil || !ValidName(req.Name) || !lowerHex(req.Token, 2*enrollTokenBytes) {
		writePlain(w, http.StatusBadRequest, "invalid enrollment request")
		return
	}
	pubDER, ok1 := decodeKey(req.PublicKey)
	var confirm []byte
	ok2 := true
	if req.ConfirmKey != "" {
		confirm, ok2 = decodeKey(req.ConfirmKey)
	}
	if !ok1 || !ok2 {
		writePlain(w, http.StatusBadRequest, "invalid enrollment request")
		return
	}
	var push session.DevicePush
	if req.Push != nil {
		p, err := decodePush(req.Push)
		if err != nil {
			writePlain(w, http.StatusBadRequest, err.Error())
			return
		}
		push = p
	}
	h, err := parseHeaders(r)
	if err != nil || h.device != req.Name {
		writePlain(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !s.checkToken(req.Name, req.Token) {
		s.record(audit.Record{Tool: "device_enroll", Decision: "refused", Facts: map[string]string{"device": req.Name, "reason": "token"}})
		writePlain(w, http.StatusUnauthorized, "enrollment failed")
		return
	}
	pub, _ := ParsePublicKey(pubDER)
	if err := s.v.check(r, h, pub, body); err != nil {
		writePlain(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !s.consumeToken(req.Name, req.Token) {
		writePlain(w, http.StatusUnauthorized, "enrollment failed")
		return
	}
	if err := s.o.Store.AddDevice(session.Device{Name: req.Name, PubKey: pubDER, ConfirmKey: confirm, Push: push}); err != nil {
		slog.Warn("device enrollment failed", "device", req.Name, "error", err)
		s.record(audit.Record{Tool: "device_enroll", Decision: "refused", Facts: map[string]string{"device": req.Name, "reason": "store"}})
		msg := "enrollment failed"
		if errors.Is(err, session.ErrDeviceKeyInUse) || errors.Is(err, session.ErrDeviceExists) {
			msg = err.Error()
		}
		writePlain(w, http.StatusConflict, msg)
		return
	}
	s.record(audit.Record{Tool: "device_enroll", Decision: "enrolled", Facts: map[string]string{"device": req.Name, "key_sha256": KeyFingerprint(pubDER)}})
	key, err := s.serverKey()
	if err != nil {
		writePlain(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.writeSigned(w, r, http.StatusOK, EnrollResponse{Device: req.Name, ServerKey: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), PINKey: s.pinKey()})
}

type authedHandler func(w http.ResponseWriter, r *http.Request, d session.Device, st *devState, body []byte)

type caller struct {
	dev       session.Device
	st        *devState
	body      []byte
	confirmed bool
}

func (s *Service) authed(w http.ResponseWriter, r *http.Request, method string, h authedHandler) {
	s.authenticated(w, r, method, false, func(w http.ResponseWriter, r *http.Request, c caller) {
		h(w, r, c.dev, c.st, c.body)
	})
}

func (s *Service) checkKeys(r *http.Request, sh signedHeaders, d session.Device, body []byte, allowConfirm bool) (bool, error) {
	if allowConfirm && len(d.ConfirmKey) > 0 {
		if ck, err := ParsePublicKey(d.ConfirmKey); err == nil {
			switch err := s.v.check(r, sh, ck, body); {
			case err == nil:
				return true, nil
			case !errors.Is(err, ErrBadSignature):
				return false, err
			}
		}
	}
	pub, err := ParsePublicKey(d.PubKey)
	if err != nil {
		return false, err
	}
	return false, s.v.check(r, sh, pub, body)
}

func (s *Service) authenticated(w http.ResponseWriter, r *http.Request, method string, allowConfirm bool, h func(http.ResponseWriter, *http.Request, caller)) {
	body, ok := readBody(w, r, method)
	if !ok {
		return
	}
	sh, err := parseHeaders(r)
	if err != nil {
		writePlain(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	d, ok := s.o.Store.Device(sh.device)
	if !ok || d.Revoked() {
		writePlain(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	st, release, ok := s.acquire(sh.device)
	if !ok {
		writePlain(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	defer release()
	d, ok = s.o.Store.Device(sh.device)
	if !ok || d.Revoked() {
		writePlain(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	confirmed, err := s.checkKeys(r, sh, d, body, allowConfirm)
	if err != nil {
		slog.Debug("device request refused", "device", sh.device, "cause", err)
		writePlain(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !s.lim.device.Allow(d.Name) {
		s.fail(w, r, http.StatusTooManyRequests, "too many requests")
		return
	}
	s.o.Store.TouchDevice(d.Name, s.o.Now())
	h(w, r, caller{dev: d, st: st, body: body, confirmed: confirmed})
}

func (s *Service) queue() []browserrelay.Item {
	rl := s.relay()
	if rl == nil {
		return []browserrelay.Item{}
	}
	items := rl.Queue()
	if items == nil {
		items = []browserrelay.Item{}
	}
	sortItems(items)
	return items
}

func (s *Service) writeQueue(w http.ResponseWriter, r *http.Request, d session.Device, resp QueueResponse) {
	s.writeSigned(w, r, http.StatusOK, resp)
	if s.o.Approvals == nil || len(d.ConfirmKey) == 0 || len(resp.Approvals) == 0 {
		return
	}
	ids := make([]string, 0, len(resp.Approvals))
	for _, a := range resp.Approvals {
		ids = append(ids, a.ID)
	}
	s.o.Approvals.MarkSeen(ids)
}

func (s *Service) serveQueue(w http.ResponseWriter, r *http.Request, d session.Device, st *devState, _ []byte) {
	q := r.URL.Query()
	for k, v := range q {
		if (k != "wait" && k != "seen") || len(v) != 1 {
			s.fail(w, r, http.StatusBadRequest, "unknown or repeated query parameter")
			return
		}
	}
	var wait time.Duration
	if raw := q.Get("wait"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || time.Duration(n)*time.Second > maxWait {
			s.fail(w, r, http.StatusBadRequest, "wait must be 0 to 60 seconds")
			return
		}
		wait = time.Duration(n) * time.Second
	}
	seen := q.Get("seen")
	if seen != "" && !lowerHex(seen, 32) {
		s.fail(w, r, http.StatusBadRequest, "invalid seen version")
		return
	}
	if wait > 0 && seen != "" {
		if !s.startPoll(st) {
			s.fail(w, r, http.StatusTooManyRequests, "too many open queue polls")
			return
		}
		defer s.endPoll(st)
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Time{})
		_ = rc.SetWriteDeadline(time.Now().Add(wait + writeMargin))
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		c := changes{relay: s.waitChan(), phone: s.phoneChanged(), approvals: s.approvalsChanged(), pin: s.pinChanged()}
		approvals, acts := s.approvals()
		resp := QueueResponse{BrowserLogins: s.queue(), Signing: s.signing(), Approvals: approvals, Actions: acts, PINUnlocks: s.pinUnlocks(), PINKey: s.pinKey()}
		resp.Version = Version(resp)
		if wait == 0 || seen == "" || resp.Version != seen {
			s.writeQueue(w, r, d, resp)
			return
		}
		if !s.waitChange(r.Context(), st, c, deadline.C, nextExpiry(resp)) {
			if st.ctx.Err() != nil && s.ctx.Err() == nil {
				s.fail(w, r, http.StatusUnauthorized, "device revoked")
				return
			}
			if s.ctx.Err() != nil {
				s.fail(w, r, http.StatusServiceUnavailable, "gatekeeper is stopping")
				return
			}
			if r.Context().Err() != nil {
				return
			}
			s.writeQueue(w, r, d, resp)
			return
		}
	}
}

func nextExpiry(q QueueResponse) time.Time {
	var next time.Time
	consider := func(t time.Time) {
		if next.IsZero() || t.Before(next) {
			next = t
		}
	}
	for _, it := range q.BrowserLogins {
		consider(it.ExpiresAt)
	}
	for _, it := range q.Signing {
		consider(it.ExpiresAt)
	}
	for _, it := range q.Approvals {
		consider(it.ExpiresAt)
	}
	for _, it := range q.Actions {
		consider(it.ExpiresAt)
	}
	for _, it := range q.PINUnlocks {
		consider(it.ExpiresAt)
	}
	return next
}

type changes struct {
	relay, phone, approvals, pin <-chan struct{}
}

func (s *Service) waitChange(ctx context.Context, st *devState, c changes, deadline <-chan time.Time, next time.Time) bool {
	var expiry <-chan time.Time
	if !next.IsZero() {
		t := time.NewTimer(max(next.Sub(s.o.Now()), 0) + 10*time.Millisecond)
		defer t.Stop()
		expiry = t.C
	}
	select {
	case <-c.relay:
		return true
	case <-c.phone:
		return true
	case <-c.approvals:
		return true
	case <-c.pin:
		return true
	case <-expiry:
		return true
	case <-deadline:
	case <-ctx.Done():
	case <-st.ctx.Done():
	}
	return false
}

func (s *Service) startPoll(st *devState) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.polls >= maxPollsPerDev {
		return false
	}
	st.polls++
	return true
}

func (s *Service) endPoll(st *devState) {
	s.mu.Lock()
	st.polls--
	s.mu.Unlock()
}

func (s *Service) servePush(w http.ResponseWriter, r *http.Request, d session.Device, _ *devState, body []byte) {
	var req PushRequest
	if err := decodeStrict(body, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, "invalid push request")
		return
	}
	p, err := decodePush(&req)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.o.Store.SetDevicePush(d.Name, p); err != nil {
		s.fail(w, r, http.StatusUnauthorized, "device revoked")
		return
	}
	s.record(audit.Record{Tool: "device_push", Decision: "updated", Channel: ChannelPrefix + d.Name})
	s.writeSigned(w, r, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Service) serveOpened(w http.ResponseWriter, r *http.Request, d session.Device, body []byte, id string) {
	if err := decodeStrict(body, &struct{}{}); err != nil {
		s.fail(w, r, http.StatusBadRequest, "invalid request")
		return
	}
	err := browserrelay.ErrUnknown
	if rl := s.relay(); rl != nil {
		err = rl.Opened(id)
	}
	if err != nil {
		code := http.StatusNotFound
		if errors.Is(err, browserrelay.ErrExpired) {
			code = http.StatusGone
		}
		s.fail(w, r, code, err.Error())
		return
	}
	s.record(audit.Record{Tool: "device_login", Decision: "opened", Channel: ChannelPrefix + d.Name, Facts: map[string]string{"action_id": id}})
	s.writeSigned(w, r, http.StatusOK, map[string]string{"status": "opened"})
}

func (s *Service) serveRelay(w http.ResponseWriter, r *http.Request, d session.Device, st *devState, body []byte, id string) {
	var req RelayRequest
	if err := decodeStrict(body, &req); err != nil || req.CallbackURL == "" || len(req.CallbackURL) > maxCallback {
		s.fail(w, r, http.StatusBadRequest, "invalid relay request")
		return
	}
	rl := s.relay()
	if rl == nil {
		s.fail(w, r, http.StatusNotFound, browserrelay.ErrUnknown.Error())
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(st.ctx, cancel)
	defer stop()
	status, err := rl.Deliver(ctx, id, req.CallbackURL)
	rec := audit.Record{Tool: "device_relay", Channel: ChannelPrefix + d.Name, Facts: map[string]string{"action_id": id}}
	if err != nil {
		code := http.StatusInternalServerError
		switch {
		case errors.Is(err, browserrelay.ErrUnknown):
			code = http.StatusNotFound
		case errors.Is(err, browserrelay.ErrNotRelay), errors.Is(err, browserrelay.ErrUsed):
			code = http.StatusConflict
		case errors.Is(err, browserrelay.ErrExpired), errors.Is(err, browserrelay.ErrNotWaiting):
			code = http.StatusGone
		case errors.Is(err, browserrelay.ErrMismatch):
			code = http.StatusUnprocessableEntity
		}
		rec.Decision, rec.Error = "refused", err.Error()
		s.record(rec)
		if st.ctx.Err() != nil {
			s.fail(w, r, http.StatusUnauthorized, "device revoked")
			return
		}
		s.fail(w, r, code, err.Error())
		return
	}
	rec.Decision = "relayed"
	rec.Facts["status"] = strconv.Itoa(status)
	s.record(rec)
	s.Wake(false)
	s.writeSigned(w, r, http.StatusOK, RelayResponse{Status: status})
}
