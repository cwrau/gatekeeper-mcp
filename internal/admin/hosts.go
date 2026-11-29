package admin

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

type HostAddRequest struct {
	Name string `json:"name"`
}

type HostAddResponse struct {
	Name            string `json:"name"`
	Token           string `json:"token"`
	ServerKeySHA256 string `json:"server_key_sha256"`
}

type ServerKeyResponse struct {
	ServerKeySHA256 string `json:"server_key_sha256"`
}

type HostView struct {
	Name      string     `json:"name"`
	Enabled   bool       `json:"enabled"`
	Enrolled  bool       `json:"enrolled"`
	CreatedAt time.Time  `json:"created_at"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
}

func hostView(h session.Host) HostView {
	v := HostView{Name: h.Name, Enabled: h.Enabled, Enrolled: h.PubKey != nil, CreatedAt: h.CreatedAt}
	if !h.LastSeen.IsZero() {
		t := h.LastSeen
		v.LastSeen = &t
	}
	return v
}

func (a *API) addHost(w http.ResponseWriter, r *http.Request) {
	if !isJSON(r) {
		fail(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	var req HostAddRequest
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
	token, err := a.Sessions.AddHost(req.Name)
	switch {
	case errors.Is(err, session.ErrHostName):
		fail(w, http.StatusBadRequest, "name must match [a-z0-9][a-z0-9-]{0,31}")
	case errors.Is(err, session.ErrHostExists):
		fail(w, http.StatusConflict, "host already exists; a revoked name stays taken")
	case err != nil:
		fail(w, http.StatusInternalServerError, "internal error")
	default:
		fp, ferr := a.Sessions.ServerKeyFingerprint()
		if ferr != nil {
			fail(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, HostAddResponse{Name: req.Name, Token: token, ServerKeySHA256: fp})
	}
}

func (a *API) serverKey(w http.ResponseWriter, _ *http.Request) {
	fp, err := a.Sessions.ServerKeyFingerprint()
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, ServerKeyResponse{ServerKeySHA256: fp})
}

func (a *API) listHosts(w http.ResponseWriter, _ *http.Request) {
	out := []HostView{}
	for _, h := range a.Sessions.Hosts() {
		out = append(out, hostView(h))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) revokeHost(w http.ResponseWriter, r *http.Request) {
	ids, err := a.Sessions.DisableHost(r.PathValue("name"))
	switch {
	case errors.Is(err, session.ErrNoHost):
		fail(w, http.StatusNotFound, "no such host")
	case err != nil:
		fail(w, http.StatusInternalServerError, "internal error")
	default:
		if a.Approvals != nil {
			for _, id := range ids {
				a.Approvals.CancelSession(id)
			}
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
		for _, id := range ids {
			a.notifyRevoked(id)
		}
	}
}

func (a *API) setHostUpstreams(w http.ResponseWriter, r *http.Request) {
	defs, ok := decodeUpstreamDefs(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	affected, err := a.Sessions.SetHostUpstreams(name, defs)
	switch {
	case errors.Is(err, session.ErrNoHost):
		fail(w, http.StatusNotFound, "no such host")
	case errors.Is(err, session.ErrHostDisabled):
		fail(w, http.StatusConflict, "host is revoked")
	case err != nil:
		fail(w, http.StatusInternalServerError, "internal error")
	default:
		defer func() {
			for id, kept := range affected {
				a.notifyUpstreamsSet(id, kept)
			}
		}()
		list, lerr := a.Sessions.HostUpstreams(name)
		if lerr != nil {
			fail(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, upstreamViews(list))
	}
}

func (a *API) listHostUpstreams(w http.ResponseWriter, r *http.Request) {
	list, err := a.Sessions.HostUpstreams(r.PathValue("name"))
	switch {
	case errors.Is(err, session.ErrNoHost):
		fail(w, http.StatusNotFound, "no such host")
	case err != nil:
		fail(w, http.StatusInternalServerError, "internal error")
	default:
		writeJSON(w, http.StatusOK, upstreamViews(list))
	}
}

func (c *Client) AddHost(name string) (HostAddResponse, error) {
	var out HostAddResponse
	err := c.do("POST", "/hosts", HostAddRequest{Name: name}, &out)
	return out, err
}

func (c *Client) ServerKey() (ServerKeyResponse, error) {
	var out ServerKeyResponse
	err := c.do("GET", "/server-key", nil, &out)
	return out, err
}

func (c *Client) Hosts() ([]HostView, error) {
	var out []HostView
	err := c.do("GET", "/hosts", nil, &out)
	return out, err
}

func (c *Client) RevokeHost(name string) error {
	if name == "" || name == "." || name == ".." {
		return errors.New("a valid host name is required")
	}
	return c.do("DELETE", "/hosts/"+url.PathEscape(name), nil, nil)
}

func validHostPathName(name string) bool {
	return name != "" && name != "." && name != ".."
}

func (c *Client) SetHostUpstreams(name string, defs map[string]json.RawMessage) ([]UpstreamView, error) {
	if !validHostPathName(name) {
		return nil, errors.New("a valid host name is required")
	}
	var out []UpstreamView
	err := c.do("PUT", "/hosts/"+url.PathEscape(name)+"/upstreams", defs, &out)
	return out, err
}

func (c *Client) HostUpstreams(name string) ([]UpstreamView, error) {
	if !validHostPathName(name) {
		return nil, errors.New("a valid host name is required")
	}
	var out []UpstreamView
	err := c.do("GET", "/hosts/"+url.PathEscape(name)+"/upstreams", nil, &out)
	return out, err
}
