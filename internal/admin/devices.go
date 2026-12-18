package admin

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/cwrau/gatekeeper-mcp/internal/devices"
	"github.com/cwrau/gatekeeper-mcp/internal/pinremote"
)

type DeviceAdmin interface {
	CreateEnrollment(name string) (devices.Enrollment, error)
	Devices() ([]devices.View, error)
	Revoke(name string) (bool, error)
	RotatePINKey() (devices.PINKeyView, error)
}

func (a *API) devicePINKeyRotate(w http.ResponseWriter, _ *http.Request) {
	if a.Devices == nil {
		fail(w, http.StatusConflict, devices.ErrNotConfigured.Error())
		return
	}
	v, err := a.Devices.RotatePINKey()
	switch {
	case errors.Is(err, pinremote.ErrNotApplicable):
		fail(w, http.StatusConflict, "PIN unlock on the phone is not set up")
	case err != nil:
		fail(w, http.StatusInternalServerError, "internal error")
	default:
		writeJSON(w, http.StatusOK, v)
	}
}

func (c *Client) DevicePINKeyRotate() (devices.PINKeyView, error) {
	var out devices.PINKeyView
	err := c.do("POST", "/device-pin-key/rotate", nil, &out)
	return out, err
}

type DeviceAddRequest struct {
	Name string `json:"name"`
}

func (a *API) deviceAdd(w http.ResponseWriter, r *http.Request) {
	if !isJSON(r) {
		fail(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	var req DeviceAddRequest
	err := decodeStrict(r.Body, &req)
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			fail(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		fail(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if !devices.ValidName(req.Name) {
		fail(w, http.StatusBadRequest, devices.ErrInvalidName.Error())
		return
	}
	if a.Devices == nil {
		fail(w, http.StatusConflict, devices.ErrNotConfigured.Error())
		return
	}
	e, err := a.Devices.CreateEnrollment(req.Name)
	switch {
	case errors.Is(err, devices.ErrNotConfigured), errors.Is(err, devices.ErrNameTaken), errors.Is(err, devices.ErrTooMany):
		fail(w, http.StatusConflict, err.Error())
	case errors.Is(err, devices.ErrInvalidName):
		fail(w, http.StatusBadRequest, err.Error())
	case err != nil:
		fail(w, http.StatusConflict, "the device enrollment could not be created")
	default:
		writeJSON(w, http.StatusOK, e)
	}
}

func (a *API) deviceList(w http.ResponseWriter, _ *http.Request) {
	if a.Devices == nil {
		writeJSON(w, http.StatusOK, []devices.View{})
		return
	}
	list, err := a.Devices.Devices()
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (a *API) deviceRevoke(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if a.Devices == nil || !devices.ValidName(name) {
		fail(w, http.StatusNotFound, "no such device")
		return
	}
	ok, err := a.Devices.Revoke(name)
	switch {
	case err != nil:
		fail(w, http.StatusInternalServerError, "internal error")
	case !ok:
		fail(w, http.StatusNotFound, "no such device")
	default:
		writeJSON(w, http.StatusOK, map[string]string{"name": name, "status": "revoked"})
	}
}

func (c *Client) DeviceAdd(name string) (devices.Enrollment, error) {
	var out devices.Enrollment
	err := c.do("POST", "/device-enrollments", DeviceAddRequest{Name: name}, &out)
	return out, err
}

func (c *Client) Devices() ([]devices.View, error) {
	var out []devices.View
	err := c.do("GET", "/devices", nil, &out)
	return out, err
}

func (c *Client) DeviceRevoke(name string) error {
	if !devices.ValidName(name) {
		return errors.New("a valid device name is required")
	}
	return c.do("DELETE", "/devices/"+url.PathEscape(name), nil, nil)
}
