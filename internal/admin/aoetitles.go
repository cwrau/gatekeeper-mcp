package admin

import (
	"errors"
	"net/http"

	"github.com/cwrau/gatekeeper-mcp/internal/aoe"
)

const maxAoETitles = 1000

func (a *API) setAoETitles(w http.ResponseWriter, r *http.Request) {
	if !isJSON(r) {
		fail(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	var titles map[string]string
	if err := decodeStrict(r.Body, &titles); err != nil || titles == nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			fail(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		fail(w, http.StatusBadRequest, "body must be a JSON object mapping aoe session ids to titles")
		return
	}
	if len(titles) > maxAoETitles {
		fail(w, http.StatusBadRequest, "too many titles")
		return
	}
	clean := make(map[string]string, len(titles))
	for id, title := range titles {
		if !aoe.ValidID(id) {
			fail(w, http.StatusBadRequest, "aoe session ids must be 16 lowercase hex characters")
			return
		}
		if t := aoe.CleanTitle(title); t != "" {
			clean[id] = t
		}
	}
	if err := a.Sessions.SetAoETitles(clean); err != nil {
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"titles": len(clean)})
}
