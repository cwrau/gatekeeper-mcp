package admin

import (
	"net/http"
	"strings"
	"testing"
)

func TestSetAoETitles(t *testing.T) {
	h, store, _ := newHandler(t)
	const id = "0f826efecdbc4eb4"
	put := func(body string) int {
		return do(h, http.MethodPut, "/aoe/titles", "application/json", body).Code
	}
	if got := put(`{"` + id + `":" Fix\u202e the\nbuild ","1f826efecdbc4eb4":""}`); got != http.StatusOK {
		t.Fatalf("status %d", got)
	}
	if got, err := store.AoETitle(id); err != nil || got != "Fix the build" {
		t.Fatalf("title %q %v", got, err)
	}
	for _, bad := range []string{`null`, `[]`, `{"x":"y"}`, `{"` + id + `":1}`, `{} {}`, `{"` + strings.ToUpper(id) + `":"y"}`} {
		if got := put(bad); got != http.StatusBadRequest {
			t.Errorf("%s: status %d", bad, got)
		}
	}
	if got := put(`{"` + id + `":"` + strings.Repeat("a", maxBodyBytes) + `"}`); got != http.StatusRequestEntityTooLarge {
		t.Errorf("large body: status %d", got)
	}
	if rec := do(h, http.MethodPut, "/aoe/titles", "text/plain", `{}`); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("content type: status %d", rec.Code)
	}
	if got, _ := store.AoETitle(id); got != "Fix the build" {
		t.Fatalf("a refused request changed the titles: %q", got)
	}
	if got := put(`{}`); got != http.StatusOK {
		t.Fatalf("clear: status %d", got)
	}
	if got, _ := store.AoETitle(id); got != "" {
		t.Fatalf("title kept: %q", got)
	}
}
