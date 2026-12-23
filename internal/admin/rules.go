package admin

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/cwrau/gatekeeper-mcp/internal/rules"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

type RulesAdmin interface {
	List() ([]rules.Entry, error)
	Delete(id, channel string, confirmed bool) error
}

func (a *API) rulesList(w http.ResponseWriter, _ *http.Request) {
	if a.Rules == nil {
		writeJSON(w, http.StatusOK, []rules.Entry{})
		return
	}
	list, err := a.Rules.List()
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (a *API) rulesDelete(w http.ResponseWriter, r *http.Request) {
	if a.Rules == nil {
		fail(w, http.StatusNotFound, session.ErrNoRemembered.Error())
		return
	}
	err := a.Rules.Delete(r.PathValue("id"), "admin", false)
	switch {
	case errors.Is(err, session.ErrNoRemembered):
		fail(w, http.StatusNotFound, err.Error())
	case errors.Is(err, rules.ErrNeedsConfirmation):
		fail(w, http.StatusForbidden, "removing a deny rule widens permissions: delete it on the web page or in the app")
	case err != nil:
		fail(w, http.StatusInternalServerError, "internal error")
	default:
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	}
}

func (c *Client) Rules() ([]rules.Entry, error) {
	var out []rules.Entry
	err := c.do("GET", "/rules", nil, &out)
	return out, err
}

func (c *Client) RuleDelete(id string) error {
	return c.do("DELETE", "/rules/"+url.PathEscape(id), nil, nil)
}
