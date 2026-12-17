package admin

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/oauth"
)

type OAuthAdmin interface {
	List() ([]oauth.Grant, error)
	Revoke(ctx context.Context, resource string) (bool, error)
}

type OAuthGrantView struct {
	Resource       string    `json:"resource"`
	Issuer         string    `json:"issuer"`
	ClientID       string    `json:"client_id"`
	Scope          string    `json:"scope"`
	RequestedScope string    `json:"requested_scope"`
	Refreshable    bool      `json:"refreshable"`
	ExpiresAt      time.Time `json:"expires_at,omitzero"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type OAuthRevokeRequest struct {
	Resource string `json:"resource"`
}

type OAuthRevokeResponse struct {
	Resource        string `json:"resource"`
	Status          string `json:"status"`
	RevokedAtServer bool   `json:"revoked_at_server"`
}

const maxResourceLen = 4096

func (a *API) oauthGrants(w http.ResponseWriter, _ *http.Request) {
	out := []OAuthGrantView{}
	if a.OAuth != nil {
		list, err := a.OAuth.List()
		if err != nil {
			fail(w, http.StatusInternalServerError, "internal error")
			return
		}
		for _, g := range list {
			out = append(out, OAuthGrantView{
				Resource: g.Resource, Issuer: g.Issuer, ClientID: g.ClientID, Scope: g.Scope, RequestedScope: g.RequestedScope,
				Refreshable: g.Refreshable, ExpiresAt: g.ExpiresAt, UpdatedAt: g.UpdatedAt,
			})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) oauthRevoke(w http.ResponseWriter, r *http.Request) {
	if a.OAuth == nil {
		fail(w, http.StatusNotFound, "no such OAuth login")
		return
	}
	if !isJSON(r) {
		fail(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	var req OAuthRevokeRequest
	err := decodeStrict(r.Body, &req)
	if err != nil || req.Resource == "" || len(req.Resource) > maxResourceLen {
		fail(w, http.StatusBadRequest, "invalid request body")
		return
	}
	atServer, err := a.OAuth.Revoke(r.Context(), req.Resource)
	switch {
	case errors.Is(err, oauth.ErrNoGrant):
		fail(w, http.StatusNotFound, "no such OAuth login")
	case err != nil:
		fail(w, http.StatusInternalServerError, "internal error")
	default:
		writeJSON(w, http.StatusOK, OAuthRevokeResponse{Resource: req.Resource, Status: "revoked", RevokedAtServer: atServer})
	}
}

func (c *Client) OAuthGrants() ([]OAuthGrantView, error) {
	var out []OAuthGrantView
	err := c.do("GET", "/oauth/grants", nil, &out)
	return out, err
}

func (c *Client) OAuthRevoke(resource string) (OAuthRevokeResponse, error) {
	var out OAuthRevokeResponse
	err := c.do("POST", "/oauth/revoke", OAuthRevokeRequest{Resource: resource}, &out)
	return out, err
}
