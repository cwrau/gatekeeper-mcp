package admin

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/web"
)

type WebAdmin interface {
	CreateEnrollment(name string) (string, time.Time, error)
	Credentials() ([]web.CredentialView, error)
	RevokeCredential(name string) (bool, error)
}

type WebEnrollRequest struct {
	Name string `json:"name"`
}

type WebEnrollResponse struct {
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

var webNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func (a *API) webEnroll(w http.ResponseWriter, r *http.Request) {
	if !isJSON(r) {
		fail(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	var req WebEnrollRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(&req)
	if err == nil {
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
	if !webNameRE.MatchString(req.Name) {
		fail(w, http.StatusBadRequest, "name must match [a-z0-9][a-z0-9-]{0,31}")
		return
	}
	if a.Web == nil {
		fail(w, http.StatusConflict, web.ErrNotConfigured.Error())
		return
	}
	link, exp, err := a.Web.CreateEnrollment(req.Name)
	switch {
	case errors.Is(err, web.ErrNotConfigured), errors.Is(err, web.ErrNameTaken):
		fail(w, http.StatusConflict, err.Error())
	case errors.Is(err, web.ErrInvalidName):
		fail(w, http.StatusBadRequest, err.Error())
	case err != nil:
		fail(w, http.StatusConflict, "the enrollment link could not be created")
	default:
		writeJSON(w, http.StatusOK, WebEnrollResponse{Name: req.Name, URL: link, ExpiresAt: exp})
	}
}

func (a *API) webCredentials(w http.ResponseWriter, _ *http.Request) {
	if a.Web == nil {
		writeJSON(w, http.StatusOK, []web.CredentialView{})
		return
	}
	list, err := a.Web.Credentials()
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (a *API) webRevoke(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if a.Web == nil || !webNameRE.MatchString(name) {
		fail(w, http.StatusNotFound, "no such passkey")
		return
	}
	ok, err := a.Web.RevokeCredential(name)
	switch {
	case err != nil:
		fail(w, http.StatusInternalServerError, "internal error")
	case !ok:
		fail(w, http.StatusNotFound, "no such passkey")
	default:
		writeJSON(w, http.StatusOK, map[string]string{"name": name, "status": "revoked"})
	}
}

func (c *Client) WebEnroll(name string) (WebEnrollResponse, error) {
	var out WebEnrollResponse
	err := c.do("POST", "/web/enrollments", WebEnrollRequest{Name: name}, &out)
	return out, err
}

func (c *Client) WebCredentials() ([]web.CredentialView, error) {
	var out []web.CredentialView
	err := c.do("GET", "/web/credentials", nil, &out)
	return out, err
}

func (c *Client) WebRevoke(name string) error {
	if !webNameRE.MatchString(name) {
		return errors.New("a valid passkey name is required")
	}
	return c.do("DELETE", "/web/credentials/"+url.PathEscape(name), nil, nil)
}
