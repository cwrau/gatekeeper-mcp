package devices

import (
	"errors"
	"net/http"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/oauth"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

type Logins interface {
	Logins() ([]oauth.Login, error)
	Relogin(loginID string) (actionID string, err error)
}

type LoginItem struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Server         string    `json:"server"`
	LoginServer    string    `json:"login_server"`
	Scope          string    `json:"scope"`
	RequestedScope string    `json:"requested_scope"`
	Refreshable    bool      `json:"refreshable"`
	ExpiresAt      time.Time `json:"expires_at,omitzero"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type LoginsResponse struct {
	Logins []LoginItem `json:"logins"`
}

func (s *Service) serveLogins(w http.ResponseWriter, r *http.Request, _ session.Device, _ *devState, _ []byte) {
	out := LoginsResponse{Logins: []LoginItem{}}
	if s.o.Logins != nil {
		list, err := s.o.Logins.Logins()
		if err != nil {
			s.fail(w, r, http.StatusInternalServerError, "internal error")
			return
		}
		for _, l := range list {
			it := LoginItem{
				ID: l.ID, Name: l.Name, Server: l.Server, LoginServer: l.Issuer, Scope: l.Scope, RequestedScope: l.RequestedScope,
				Refreshable: l.Refreshable, UpdatedAt: l.UpdatedAt.UTC(),
			}
			if !l.ExpiresAt.IsZero() {
				it.ExpiresAt = l.ExpiresAt.UTC()
			}
			out.Logins = append(out.Logins, it)
		}
	}
	s.writeSigned(w, r, http.StatusOK, out)
}

func (s *Service) serveRelogin(w http.ResponseWriter, r *http.Request, c caller, id string) {
	rec := audit.Record{Tool: "device_oauth_login", Channel: ChannelPrefix + c.dev.Name, Facts: map[string]string{"login_id": id}}
	refuse := func(status int, msg string) {
		rec.Decision, rec.Error = "refused", msg
		s.record(rec)
		s.fail(w, r, status, msg)
	}
	if !c.confirmed {
		refuse(http.StatusForbidden, "a new login must be confirmed with the phone's screen lock")
		return
	}
	if err := decodeStrict(c.body, &struct{}{}); err != nil {
		refuse(http.StatusBadRequest, "invalid login request")
		return
	}
	if s.o.Logins == nil {
		refuse(http.StatusNotFound, oauth.ErrNoGrant.Error())
		return
	}
	action, err := s.o.Logins.Relogin(id)
	switch {
	case errors.Is(err, oauth.ErrNoGrant):
		refuse(http.StatusNotFound, err.Error())
		return
	case errors.Is(err, oauth.ErrNoDefinition):
		refuse(http.StatusConflict, err.Error())
		return
	case err != nil:
		refuse(http.StatusInternalServerError, "the login could not be started")
		return
	}
	rec.Decision = "started"
	rec.Facts["action_id"] = action
	s.record(rec)
	s.writeSigned(w, r, http.StatusOK, map[string]string{"action_id": action})
}
