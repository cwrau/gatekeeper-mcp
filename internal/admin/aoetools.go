package admin

import (
	"context"
	"errors"
	"net/http"
	"time"
)

var ErrBadServer = errors.New("not an http or sse server with a valid name and url")

const aoeToolsTimeout = 18 * time.Second

type AoETool struct {
	Name     string `json:"name"`
	ReadOnly bool   `json:"read_only"`
}

type AoEToolsRequest struct {
	Name string `json:"name"`
	Type string `json:"type"`
	URL  string `json:"url"`
}

type AoEToolsResponse struct {
	Tools []AoETool `json:"tools"`
}

func (a *API) aoeTools(w http.ResponseWriter, r *http.Request) {
	if a.AoETools == nil {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	if !isJSON(r) {
		fail(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	var req AoEToolsRequest
	if err := decodeStrict(r.Body, &req); err != nil {
		fail(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), aoeToolsTimeout)
	defer cancel()
	tools, err := a.AoETools(ctx, req.Name, req.Type, req.URL)
	switch {
	case errors.Is(err, ErrBadServer):
		fail(w, http.StatusBadRequest, ErrBadServer.Error())
	case err != nil:
		fail(w, http.StatusBadGateway, "the server's tools could not be listed; see the gatekeeper log and pending logins")
	default:
		writeJSON(w, http.StatusOK, AoEToolsResponse{Tools: tools})
	}
}

func (c *Client) AoETools(name, kind, url string) ([]AoETool, error) {
	var out AoEToolsResponse
	err := c.do("POST", "/aoe/tools", AoEToolsRequest{Name: name, Type: kind, URL: url}, &out)
	return out.Tools, err
}
