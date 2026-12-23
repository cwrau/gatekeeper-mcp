package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/rules"
)

type fakeRules struct{ confirmed []bool }

func (f *fakeRules) List() ([]rules.Entry, error) { return []rules.Entry{}, nil }
func (f *fakeRules) Delete(id, _ string, confirmed bool) error {
	f.confirmed = append(f.confirmed, confirmed)
	if id == "deny" {
		return rules.ErrNeedsConfirmation
	}
	return nil
}

func TestAdminRulesListAndDeleteOnlyNarrows(t *testing.T) {
	f := &fakeRules{}
	h := (&API{Rules: f}).Handler()
	do := func(method, path string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w.Code
	}
	for _, c := range []struct {
		method, path string
		code         int
	}{
		{http.MethodGet, "/rules", http.StatusOK},
		{http.MethodDelete, "/rules/allow", http.StatusOK},
		{http.MethodDelete, "/rules/deny", http.StatusForbidden},
		{http.MethodPost, "/rules", http.StatusMethodNotAllowed},
	} {
		if got := do(c.method, c.path); got != c.code {
			t.Errorf("%s %s = %d, want %d", c.method, c.path, got, c.code)
		}
	}
	for _, c := range f.confirmed {
		if c {
			t.Fatal("the admin socket claimed a confirmation")
		}
	}
}
