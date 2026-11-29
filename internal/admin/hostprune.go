package admin

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
)

var (
	ErrNotEnabled  = errors.New("remote hosts are not enabled")
	ErrUnknownHost = errors.New("host has no remote_hosts entry")
)

type HostPruneResponse struct {
	Removed int `json:"removed"`
	Busy    int `json:"busy"`
}

func (a *API) pruneHostScratch(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := a.Sessions.Host(name); !ok {
		fail(w, http.StatusNotFound, "no such host")
		return
	}
	if a.PruneHostScratch == nil {
		fail(w, http.StatusServiceUnavailable, "remote hosts are not enabled")
		return
	}
	removed, busy, err := a.PruneHostScratch(name)
	if errors.Is(err, ErrNotEnabled) {
		fail(w, http.StatusServiceUnavailable, ErrNotEnabled.Error())
		return
	}
	if errors.Is(err, ErrUnknownHost) {
		fail(w, http.StatusNotFound, "host has no remote_hosts entry")
		return
	}
	if err != nil {
		slog.Warn("admin scratch prune failed", "host", name, "error", err)
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, HostPruneResponse{Removed: removed, Busy: busy})
}

func (c *Client) PruneHost(name string) (HostPruneResponse, error) {
	var out HostPruneResponse
	if !validHostPathName(name) {
		return out, errors.New("a valid host name is required")
	}
	err := c.do("DELETE", "/hosts/"+url.PathEscape(name)+"/scratch", nil, &out)
	return out, err
}
