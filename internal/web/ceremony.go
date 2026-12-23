package web

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

type user struct {
	id    []byte
	creds []webauthn.Credential
}

func (u user) WebAuthnID() []byte                         { return u.id }
func (u user) WebAuthnName() string                       { return "gatekeeper" }
func (u user) WebAuthnDisplayName() string                { return "gatekeeper" }
func (u user) WebAuthnCredentials() []webauthn.Credential { return u.creds }

type storedCred struct {
	name string
	cred webauthn.Credential
}

func (s *Server) loadUser() (user, []storedCred, error) {
	id, err := s.store.WebUserID()
	if err != nil {
		return user{}, nil, err
	}
	rows, err := s.store.WebCredentials()
	if err != nil {
		return user{}, nil, err
	}
	u := user{id: id}
	var stored []storedCred
	for _, row := range rows {
		var c webauthn.Credential
		if err := json.Unmarshal(row.Credential, &c); err != nil {
			slog.Warn("stored passkey is unreadable, skipped", "name", row.Name)
			continue
		}
		u.creds = append(u.creds, c)
		stored = append(stored, storedCred{name: row.Name, cred: c})
	}
	return u, stored, nil
}

func writeJSON(w http.ResponseWriter, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		plain(w, http.StatusInternalServerError, "internal error")
		return
	}
	respond(w, http.StatusOK, "application/json", body, false)
}

func (s *Server) ceremonyGuard(w http.ResponseWriter, r *http.Request) bool {
	if !s.ceremony.Allow(clientKeyOf(s, r)) {
		plain(w, http.StatusTooManyRequests, "too many requests")
		return false
	}
	if !s.originOK(r) {
		plain(w, http.StatusForbidden, "forbidden")
		return false
	}
	return true
}

func (s *Server) serveLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.ceremonyGuard(w, r) {
		return
	}
	if _, ok := readBody(w, r, "application/json", maxFormBody); !ok {
		return
	}
	opts, data, ok := s.beginAssertion(w)
	if !ok {
		return
	}
	tok := hexToken()
	now := s.now()
	s.mu.Lock()
	s.sweepLocked(now)
	if len(s.logins) >= maxLogins {
		s.mu.Unlock()
		plain(w, http.StatusServiceUnavailable, "too many logins in progress")
		return
	}
	s.logins[tokenKey(tok)] = &loginCeremony{data: *data, expires: now.Add(loginTTL)}
	s.mu.Unlock()
	s.setCookie(w, loginCookie, tok, loginTTL)
	writeJSON(w, opts)
}

func (s *Server) takeLogin(r *http.Request) (*loginCeremony, bool) {
	c, err := r.Cookie(loginCookie)
	if err != nil || len(c.Value) != 64 {
		return nil, false
	}
	key := tokenKey(c.Value)
	s.mu.Lock()
	defer s.mu.Unlock()
	lc := s.logins[key]
	delete(s.logins, key)
	if lc == nil || !s.now().Before(lc.expires) {
		return nil, false
	}
	return lc, true
}

func (s *Server) serveLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !s.ceremonyGuard(w, r) {
		return
	}
	next := r.URL.Query().Get("next")
	if !validNext(next) {
		next = "/"
	}
	lc, ok := s.takeLogin(r)
	s.clearCookie(w, loginCookie)
	if !ok {
		plain(w, http.StatusUnauthorized, "login failed")
		return
	}
	body, ok := readBody(w, r, "application/json", maxJSONBody)
	if !ok {
		return
	}
	name, ok := s.verifyAssertion(w, body, lc.data)
	if !ok {
		return
	}
	tok, _ := s.newSession(name)
	s.setCookie(w, sessionCookie, tok, s.cfg.SessionMax)
	slog.Info("passkey login", "credential", name)
	writeJSON(w, map[string]string{"redirect": next})
}

// verifyAssertion checks a passkey assertion with user verification against the
// ceremony data and returns the passkey's name; it answers w on failure.
func (s *Server) verifyAssertion(w http.ResponseWriter, body []byte, data webauthn.SessionData) (string, bool) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		plain(w, http.StatusUnauthorized, "login failed")
		return "", false
	}
	u, stored, err := s.loadUser()
	if err != nil {
		plain(w, http.StatusInternalServerError, "internal error")
		return "", false
	}
	var before *storedCred
	for i := range stored {
		if bytes.Equal(stored[i].cred.ID, parsed.RawID) {
			before = &stored[i]
		}
	}
	if before == nil {
		plain(w, http.StatusUnauthorized, "login failed")
		return "", false
	}
	cred, err := s.wa.ValidateLogin(u, data, parsed)
	if err != nil {
		slog.Warn("passkey login refused", "credential", before.name)
		plain(w, http.StatusUnauthorized, "login failed")
		return "", false
	}
	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		plain(w, http.StatusUnauthorized, "login failed")
		return "", false
	}
	if cred.Authenticator.CloneWarning {
		slog.Warn("passkey login refused: the signature counter went back, the passkey may be cloned", "credential", before.name)
		plain(w, http.StatusUnauthorized, "login failed")
		return "", false
	}
	encoded, err := json.Marshal(cred)
	if err != nil {
		plain(w, http.StatusInternalServerError, "internal error")
		return "", false
	}
	if err := s.store.UpdateWebCredential(cred.ID, encoded, s.now()); err != nil {
		plain(w, http.StatusUnauthorized, "login failed")
		return "", false
	}
	return before.name, true
}

func hexToken() string { return hex.EncodeToString(randToken()) }

type CredentialView struct {
	Name           string     `json:"name"`
	CredentialID   string     `json:"credential_id"`
	AAGUID         string     `json:"aaguid,omitempty"`
	Authenticator  string     `json:"authenticator,omitempty"`
	BackupEligible bool       `json:"backup_eligible"`
	BackupState    bool       `json:"backup_state"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
}

func (s *Server) Credentials() ([]CredentialView, error) {
	rows, err := s.store.WebCredentials()
	if err != nil {
		return nil, err
	}
	out := []CredentialView{}
	for _, row := range rows {
		v := CredentialView{
			Name: row.Name, CredentialID: hex.EncodeToString(row.ID), BackupEligible: row.BackupEligible, CreatedAt: row.CreatedAt,
		}
		if id, err := uuid.FromBytes(row.AAGUID); err == nil {
			v.AAGUID = id.String()
			v.Authenticator = authenticatorName(v.AAGUID)
		} else if len(row.AAGUID) > 0 {
			v.AAGUID = hex.EncodeToString(row.AAGUID)
		}
		var c webauthn.Credential
		if json.Unmarshal(row.Credential, &c) == nil {
			v.BackupState = c.Flags.BackupState
		}
		if !row.LastUsedAt.IsZero() {
			t := row.LastUsedAt
			v.LastUsedAt = &t
		}
		out = append(out, v)
	}
	return out, nil
}

func (s *Server) RevokeCredential(name string) (bool, error) {
	ok, err := s.store.RevokeWebCredential(name)
	if err != nil {
		return false, err
	}
	n := s.RevokeSessions(name)
	if ok {
		slog.Info("passkey revoked", "name", name, "ended_sessions", n)
	}
	return ok, nil
}

func (s *Server) CreateEnrollment(name string) (string, time.Time, error) {
	if s.wa == nil {
		return "", time.Time{}, ErrNotConfigured
	}
	if !nameRE.MatchString(name) {
		return "", time.Time{}, ErrInvalidName
	}
	taken, err := s.store.WebCredentialNameTaken(name)
	if err != nil {
		return "", time.Time{}, err
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)
	for _, e := range s.enrolls {
		if e.name == name {
			taken = true
		}
	}
	if taken {
		return "", time.Time{}, ErrNameTaken
	}
	if len(s.enrolls) >= maxEnrollments {
		return "", time.Time{}, errors.New("too many enrollments are pending; let one expire first")
	}
	id := hex.EncodeToString(randToken())
	exp := now.Add(enrollTTL)
	s.enrolls[id] = &enrollment{name: name, expires: exp}
	return s.cfg.Origin + "/enroll/" + id, exp, nil
}

func (s *Server) liveEnrollment(id string) (*enrollment, bool) {
	e := s.enrolls[id]
	if e == nil || !s.now().Before(e.expires) || e.tries >= maxEnrollTries {
		return nil, false
	}
	return e, true
}

func (s *Server) serveEnrollBegin(w http.ResponseWriter, r *http.Request, id string) {
	if !s.ceremonyGuard(w, r) {
		return
	}
	s.mu.Lock()
	_, ok := s.liveEnrollment(id)
	s.mu.Unlock()
	if !ok {
		notFound(w)
		return
	}
	if _, ok := readBody(w, r, "application/json", maxFormBody); !ok {
		return
	}
	u, _, err := s.loadUser()
	if err != nil {
		plain(w, http.StatusInternalServerError, "internal error")
		return
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(u.creds))
	for _, c := range u.creds {
		exclude = append(exclude, c.Descriptor())
	}
	opts, data, err := s.wa.BeginRegistration(u,
		webauthn.WithExclusions(exclude),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementPreferred, UserVerification: protocol.VerificationRequired,
		}),
	)
	if err != nil {
		plain(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.mu.Lock()
	e, ok := s.liveEnrollment(id)
	if ok {
		e.data = data
	}
	s.mu.Unlock()
	if !ok {
		notFound(w)
		return
	}
	writeJSON(w, opts)
}

func (s *Server) serveEnrollFinish(w http.ResponseWriter, r *http.Request, id string) {
	if !s.ceremonyGuard(w, r) {
		return
	}
	s.mu.Lock()
	e, ok := s.liveEnrollment(id)
	var data *webauthn.SessionData
	name := ""
	if ok {
		e.tries++
		data, e.data = e.data, nil
		name = e.name
	}
	s.mu.Unlock()
	if !ok {
		notFound(w)
		return
	}
	if data == nil {
		plain(w, http.StatusBadRequest, "start the enrollment first")
		return
	}
	body, ok := readBody(w, r, "application/json", maxJSONBody)
	if !ok {
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		plain(w, http.StatusBadRequest, "enrollment failed")
		return
	}
	u, _, err := s.loadUser()
	if err != nil {
		plain(w, http.StatusInternalServerError, "internal error")
		return
	}
	cred, err := s.wa.CreateCredential(u, *data, parsed)
	if err != nil || !parsed.Response.AttestationObject.AuthData.Flags.HasUserVerified() {
		plain(w, http.StatusBadRequest, "enrollment failed")
		return
	}
	stored, err := json.Marshal(cred)
	if err != nil {
		plain(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.mu.Lock()
	if cur := s.enrolls[id]; cur != e {
		s.mu.Unlock()
		notFound(w)
		return
	}
	delete(s.enrolls, id)
	s.mu.Unlock()
	err = s.store.AddWebCredential(session.WebCredential{
		Name: name, ID: cred.ID, Credential: stored, AAGUID: cred.Authenticator.AAGUID, BackupEligible: cred.Flags.BackupEligible,
	})
	if err != nil {
		plain(w, http.StatusConflict, "enrollment failed")
		return
	}
	slog.Info("passkey enrolled", "name", name, "backup_eligible", cred.Flags.BackupEligible)
	writeJSON(w, map[string]string{"message": "Passkey " + name + " added. You can log in now.", "redirect": "/login?" + url.Values{"next": {"/"}}.Encode()})
}

func clientKeyOf(s *Server, r *http.Request) string {
	return approval.ClientKey(r, s.cfg.ClientIPHeader)
}
