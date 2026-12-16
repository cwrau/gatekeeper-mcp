package remoteproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

type fakeAdminLink struct {
	mu       sync.Mutex
	next     int
	live     map[string][]string
	catalog  []string
	failWith error
	creates  []string
	deletes  []string
	ttl      time.Duration
	lastExp  time.Duration
}

func newFakeAdminLink(catalog ...string) *fakeAdminLink {
	return &fakeAdminLink{live: map[string][]string{}, catalog: catalog, ttl: 24 * time.Hour}
}

func (f *fakeAdminLink) CreateSession(_ context.Context, label, profile string, expiresIn time.Duration, upstreams ...string) (hostproto.SessionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failWith != nil {
		return hostproto.SessionResponse{}, f.failWith
	}
	for _, u := range upstreams {
		if !slices.Contains(f.catalog, u) {
			return hostproto.SessionResponse{}, &StatusError{Code: http.StatusUnprocessableEntity, Message: hostproto.UnknownUpstreamText}
		}
	}
	f.next++
	id := fmt.Sprintf("main-%d", f.next)
	f.live[id] = slices.Clone(upstreams)
	f.creates = append(f.creates, id)
	f.lastExp = expiresIn
	ttl := f.ttl
	if expiresIn > 0 && expiresIn < ttl {
		ttl = expiresIn
	}
	exp := time.Now().Add(ttl)
	return hostproto.SessionResponse{ID: id, ExpiresAt: &exp, Upstreams: slices.Sorted(slices.Values(upstreams))}, nil
}

func (f *fakeAdminLink) DeleteSession(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.live, id)
	f.deletes = append(f.deletes, id)
	return nil
}

type adminFx struct {
	t     *testing.T
	store *Store
	link  *fakeAdminLink
	h     http.Handler
	dir   string
}

func newAdminFx(t *testing.T) *adminFx {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	store := OpenStore(dir)
	link := newFakeAdminLink("notes", "wiki")
	a := &Admin{Store: store, Link: link, Forbidden: DefaultForbidden(dir, "")}
	return &adminFx{t: t, store: store, link: link, h: a.Handler(), dir: dir}
}

func (a *adminFx) do(method, path, body string) *httptest.ResponseRecorder {
	a.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	a.h.ServeHTTP(rec, req)
	return rec
}

func (a *adminFx) register(label string, extra string) (id, token string) {
	a.t.Helper()
	work := a.t.TempDir()
	rec := a.do("POST", "/sessions", fmt.Sprintf(`{"label":%q,"path_map":[{"container":"/workspace","host":%q}]%s}`, label, work, extra))
	if rec.Code != http.StatusCreated {
		a.t.Fatalf("register: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		ID        string   `json:"id"`
		Token     string   `json:"token"`
		ExpiresAt string   `json:"expires_at"`
		Upstreams []string `json:"upstreams"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.ID == "" || out.Token == "" {
		a.t.Fatalf("answer %s (%v)", rec.Body, err)
	}
	return out.ID, out.Token
}

func TestAdminRegisterStoresASessionWhoseTokenWorks(t *testing.T) {
	a := newAdminFx(t)
	id, token := a.register("aoe:one", `,"expires_in":"2h","upstreams":["notes"]`)
	if len(id) != 16 {
		t.Fatalf("id %q", id)
	}
	sess, ok := a.store.Lookup(token)
	if !ok || sess.ID != id || sess.Label != "aoe:one" || !slices.Equal(sess.Upstreams, []string{"notes"}) || sess.RemoteID != "main-1" {
		t.Fatalf("stored %+v ok=%v", sess, ok)
	}
	if sess.ExpiresAt == nil || time.Until(*sess.ExpiresAt) > 2*time.Hour+time.Minute || time.Until(*sess.ExpiresAt) < time.Hour {
		t.Fatalf("expiry %v", sess.ExpiresAt)
	}
	if a.link.lastExp != 2*time.Hour {
		t.Fatalf("main was asked for %s", a.link.lastExp)
	}
	raw, _ := os.ReadFile(filepath.Join(a.dir, SessionsFile))
	if bytes.Contains(raw, []byte(token)) {
		t.Fatal("the token itself is stored")
	}
}

func TestAdminRegisterAnswersWithTheRealExpiry(t *testing.T) {
	a := newAdminFx(t)
	a.link.ttl = time.Hour
	rec := a.do("POST", "/sessions", fmt.Sprintf(`{"label":"x","path_map":[{"container":"/w","host":%q}],"expires_in":"48h"}`, t.TempDir()))
	var out struct {
		ExpiresAt time.Time `json:"expires_at"`
	}
	if rec.Code != 201 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || time.Until(out.ExpiresAt) > time.Hour+time.Minute {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestAdminRegisterRefusesBadInput(t *testing.T) {
	a := newAdminFx(t)
	work := t.TempDir()
	pm := fmt.Sprintf(`"path_map":[{"container":"/w","host":%q}]`, work)
	for name, body := range map[string]string{
		"profile is not accepted": `{"label":"x","profile":"admin",` + pm + `}`,
		"unknown field":           `{"label":"x","token":"abc",` + pm + `}`,
		"sandboxed false":         `{"label":"x","sandboxed":false,` + pm + `}`,
		"sandboxed true":          `{"label":"x","sandboxed":true,` + pm + `}`,
		"no label":                `{"label":"",` + pm + `}`,
		"long label":              `{"label":"` + strings.Repeat("a", 129) + `",` + pm + `}`,
		"control in label":        `{"label":"a\u0007b",` + pm + `}`,
		"no path map":             `{"label":"x"}`,
		"state dir":               fmt.Sprintf(`{"label":"x","path_map":[{"container":"/w","host":%q}]}`, a.dir),
		"relative host":           `{"label":"x","path_map":[{"container":"/w","host":"relative"}]}`,
		"missing host dir":        `{"label":"x","path_map":[{"container":"/w","host":"/nonexistent-dir-xyz"}]}`,
		"expires not a duration":  `{"label":"x","expires_in":"soon",` + pm + `}`,
		"expires over 720h":       `{"label":"x","expires_in":"721h",` + pm + `}`,
		"expires zero":            `{"label":"x","expires_in":"0s",` + pm + `}`,
		"bad upstream name":       `{"label":"x","upstreams":["Bad Name"],` + pm + `}`,
		"duplicate upstream":      `{"label":"x","upstreams":["notes","notes"],` + pm + `}`,
		"trailing garbage":        `{"label":"x",` + pm + `} {}`,
		"not json":                `label=x`,
	} {
		rec := a.do("POST", "/sessions", body)
		if rec.Code < 400 || rec.Code >= 500 || !strings.Contains(rec.Body.String(), `"error"`) {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if len(a.link.creates) != 0 {
		t.Fatalf("main was asked for sessions: %v", a.link.creates)
	}
	if list, _ := a.store.List(); len(list) != 0 {
		t.Fatalf("stored %v", list)
	}
}

func TestAdminRegisterNeedsAJSONContentType(t *testing.T) {
	a := newAdminFx(t)
	req := httptest.NewRequest(http.MethodPost, "/sessions", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	a.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("%d", rec.Code)
	}
}

func TestAdminRegisterUnknownUpstreamIs422AndLeavesNothing(t *testing.T) {
	a := newAdminFx(t)
	rec := a.do("POST", "/sessions", fmt.Sprintf(`{"label":"x","upstreams":["nope"],"path_map":[{"container":"/w","host":%q}]}`, t.TempDir()))
	if rec.Code != 422 || !strings.Contains(rec.Body.String(), "unknown upstream") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if list, _ := a.store.List(); len(list) != 0 || len(a.link.live) != 0 {
		t.Fatalf("leftovers %v %v", list, a.link.live)
	}
}

func TestAdminRegisterMainDownIs502WithoutDetail(t *testing.T) {
	a := newAdminFx(t)
	a.link.failWith = fmt.Errorf("dial tcp 10.0.0.1:443: connection refused")
	rec := a.do("POST", "/sessions", fmt.Sprintf(`{"label":"x","path_map":[{"container":"/w","host":%q}]}`, t.TempDir()))
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "10.0.0.1") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestAdminListHasNoSecrets(t *testing.T) {
	a := newAdminFx(t)
	_, token := a.register("aoe:one", "")
	a.register("aoe:two", "")
	rec := a.do("GET", "/sessions", "")
	var out []map[string]any
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || len(out) != 2 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	for _, m := range out {
		if len(m) != 2 || m["id"] == nil || m["label"] == nil {
			t.Fatalf("entry %v", m)
		}
	}
	if strings.Contains(rec.Body.String(), token) || strings.Contains(rec.Body.String(), HashToken(token)) {
		t.Fatal("secret in the list")
	}
}

func TestAdminListIsAnEmptyArrayWhenThereAreNone(t *testing.T) {
	a := newAdminFx(t)
	if rec := a.do("GET", "/sessions", ""); strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("%s", rec.Body)
	}
}

func TestAdminDeleteRevokesLocallyAndOnMain(t *testing.T) {
	a := newAdminFx(t)
	id, token := a.register("aoe:one", "")
	if rec := a.do("DELETE", "/sessions/"+id, ""); rec.Code != 204 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if _, ok := a.store.Lookup(token); ok {
		t.Fatal("the token still works")
	}
	if !slices.Equal(a.link.deletes, []string{"main-1"}) {
		t.Fatalf("main deletes %v", a.link.deletes)
	}
	if rec := a.do("DELETE", "/sessions/"+id, ""); rec.Code != 404 {
		t.Fatalf("second delete %d", rec.Code)
	}
	if rec := a.do("DELETE", "/sessions/not-an-id", ""); rec.Code != 404 {
		t.Fatalf("bad id %d", rec.Code)
	}
}

func TestAdminSetUpstreamsReplacesTheSetAndKeepsIDAndToken(t *testing.T) {
	a := newAdminFx(t)
	id, token := a.register("aoe:one", `,"upstreams":["notes"]`)
	before, _ := a.store.Lookup(token)
	rec := a.do("PUT", "/sessions/"+id+"/upstreams", `{"names":["wiki"]}`)
	if rec.Code != 204 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	after, ok := a.store.Lookup(token)
	if !ok || after.ID != id || !slices.Equal(after.Upstreams, []string{"wiki"}) || after.RemoteID == before.RemoteID {
		t.Fatalf("after %+v", after)
	}
	if !slices.Equal(a.link.live[after.RemoteID], []string{"wiki"}) {
		t.Fatalf("main session %v", a.link.live)
	}
	if _, stale := a.link.live[before.RemoteID]; stale {
		t.Fatal("the old main session was not revoked")
	}
	if after.ExpiresAt == nil || before.ExpiresAt == nil || after.ExpiresAt.Sub(*before.ExpiresAt) > time.Minute || before.ExpiresAt.Sub(*after.ExpiresAt) > time.Minute {
		t.Fatalf("the lifetime changed: %v -> %v", before.ExpiresAt, after.ExpiresAt)
	}
	if rec := a.do("PUT", "/sessions/"+id+"/upstreams", `{"names":[]}`); rec.Code != 204 {
		t.Fatalf("clear: %d %s", rec.Code, rec.Body)
	}
	if again, _ := a.store.Lookup(token); len(again.Upstreams) != 0 {
		t.Fatalf("%+v", again)
	}
}

func TestAdminSetUpstreamsUnknownNameIs422AndKeepsTheOldSet(t *testing.T) {
	a := newAdminFx(t)
	id, token := a.register("aoe:one", `,"upstreams":["notes"]`)
	before, _ := a.store.Lookup(token)
	rec := a.do("PUT", "/sessions/"+id+"/upstreams", `{"names":["notes","nope"]}`)
	if rec.Code != 422 || !strings.Contains(rec.Body.String(), "unknown upstream") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	after, _ := a.store.Lookup(token)
	if after.RemoteID != before.RemoteID || !slices.Equal(after.Upstreams, []string{"notes"}) || len(a.link.live) != 1 {
		t.Fatalf("changed: %+v live %v", after, a.link.live)
	}
}

func TestAdminSetUpstreamsErrors(t *testing.T) {
	a := newAdminFx(t)
	id, _ := a.register("aoe:one", "")
	for name, tc := range map[string]struct {
		path, body string
		want       int
	}{
		"unknown session": {"/sessions/0123456789abcdef/upstreams", `{"names":[]}`, 404},
		"missing names":   {"/sessions/" + id + "/upstreams", `{}`, 400},
		"bad name":        {"/sessions/" + id + "/upstreams", `{"names":["Bad Name"]}`, 400},
		"unknown field":   {"/sessions/" + id + "/upstreams", `{"names":[],"x":1}`, 400},
		"duplicate":       {"/sessions/" + id + "/upstreams", `{"names":["notes","notes"]}`, 400},
	} {
		if rec := a.do("PUT", tc.path, tc.body); rec.Code != tc.want {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}

func TestAdminSetUpstreamsOnAnExpiredSessionIs404(t *testing.T) {
	a := newAdminFx(t)
	id, _ := a.register("aoe:one", `,"expires_in":"1h"`)
	a.store.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	adm := &Admin{Store: a.store, Link: a.link, Forbidden: DefaultForbidden(a.dir, ""), Now: a.store.Now}
	req := httptest.NewRequest(http.MethodPut, "/sessions/"+id+"/upstreams", strings.NewReader(`{"names":[]}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	adm.Handler().ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestAdminOnlyKnownRoutesAndMethods(t *testing.T) {
	a := newAdminFx(t)
	id, _ := a.register("aoe:one", "")
	for _, tc := range [][2]string{{"PATCH", "/sessions"}, {"GET", "/sessions/" + id}, {"GET", "/"}, {"POST", "/sessions/" + id + "/upstreams"}, {"GET", "/mcp/notes"}} {
		if rec := a.do(tc[0], tc[1], ""); rec.Code != 404 && rec.Code != 405 {
			t.Errorf("%s %s: %d", tc[0], tc[1], rec.Code)
		}
	}
}

func TestAdminBodyIsBounded(t *testing.T) {
	a := newAdminFx(t)
	rec := a.do("POST", "/sessions", `{"label":"`+strings.Repeat("a", 1<<20)+`"}`)
	if rec.Code != http.StatusRequestEntityTooLarge && rec.Code != http.StatusBadRequest {
		t.Fatalf("%d", rec.Code)
	}
}
