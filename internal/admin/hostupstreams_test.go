package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

func hostUpstreamsHandler(t *testing.T, hook func(string, map[string]string)) (http.Handler, *session.Store) {
	t.Helper()
	store, _ := openStore(t)
	api := &API{Sessions: store, Approvals: approval.NewManager(time.Minute, "https://g", nil), OnUpstreamsSet: hook}
	if _, err := store.AddHost("example-host"); err != nil {
		t.Fatal(err)
	}
	return api.Handler(), store
}

func TestSetAndListHostUpstreams(t *testing.T) {
	h, store := hostUpstreamsHandler(t, nil)
	body := `{"ha":{"command":"npx","args":["x"],"env":{"TOKEN":"` + upstreamSecret + `"}},"docs":{"type":"http","url":"https://e.example/mcp","headers":{"Authorization":"Bearer ` + upstreamSecret + `"}}}`
	rec := putJSON(t, h, "/hosts/example-host/upstreams", body)
	if rec.Code != 200 {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), upstreamSecret) {
		t.Fatalf("PUT leaks a secret: %s", rec.Body)
	}
	var views []UpstreamView
	if err := json.Unmarshal(rec.Body.Bytes(), &views); err != nil || len(views) != 2 || views[0].Name != "docs" || views[0].Type != "http" || views[1].Name != "ha" || views[1].Type != "stdio" || len(views[0].Hash) != 12 {
		t.Fatalf("views = %+v, %v", views, err)
	}
	get := do(h, "GET", "/hosts/example-host/upstreams", "", "")
	if get.Code != 200 || strings.Contains(get.Body.String(), upstreamSecret) {
		t.Fatalf("GET = %d %s", get.Code, get.Body)
	}
	var again []UpstreamView
	if err := json.Unmarshal(get.Body.Bytes(), &again); err != nil || !slices.Equal(again, views) {
		t.Fatalf("GET %+v != PUT %+v (%v)", again, views, err)
	}
	stored, err := store.HostUpstreams("example-host")
	if err != nil || len(stored) != 2 {
		t.Fatalf("stored = %+v, %v", stored, err)
	}
	if empty := do(h, "PUT", "/hosts/example-host/upstreams", "application/json", `{}`); empty.Code != 200 || strings.TrimSpace(empty.Body.String()) != "[]" {
		t.Fatalf("clear = %d %s", empty.Code, empty.Body)
	}
}

func TestSetHostUpstreamsStoresTheCanonicalForm(t *testing.T) {
	h, store := hostUpstreamsHandler(t, nil)
	body := json.RawMessage(`{"env":{"B":"2","A":"1"},"args":["x"],"command":"npx"}`)
	if rec := putJSON(t, h, "/hosts/example-host/upstreams", `{"a":`+string(body)+`}`); rec.Code != 200 {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body)
	}
	def, _ := upstream.ParseDef(body)
	stored, _ := store.HostUpstreams("example-host")
	if len(stored) != 1 || string(stored[0].Definition) != string(def.Canonical()) || stored[0].Hash != def.Hash() {
		t.Fatalf("stored %+v", stored)
	}
}

func TestSetHostUpstreamsRejections(t *testing.T) {
	h, store := hostUpstreamsHandler(t, nil)
	if rec := putJSON(t, h, "/hosts/example-host/upstreams", `{"keep":{"command":"c"}}`); rec.Code != 200 {
		t.Fatalf("seed = %d", rec.Code)
	}
	tooMany := make([]string, 65)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf(`"u%d":{"command":"c"}`, i)
	}
	cases := map[string]string{
		"bad name":              `{"Bad":{"command":"c"}}`,
		"bad name with secret":  `{"` + upstreamSecret + `":{"command":"c"}}`,
		"bad definition":        `{"a":{"command":"c","url":"https://` + upstreamSecret + `"}}`,
		"unknown field":         `{"a":{"command":"c","bogus":"` + upstreamSecret + `"}}`,
		"valid then invalid":    `{"a":{"command":"c"},"b":{"command":"c","url":"https://` + upstreamSecret + `"}}`,
		"not an object":         `[1]`,
		"definition not object": `{"a":"` + upstreamSecret + `"}`,
		"null":                  `null`,
		"too many":              "{" + strings.Join(tooMany, ",") + "}",
		"trailing data":         `{"a":{"command":"c"}} {}`,
	}
	for name, body := range cases {
		rec := putJSON(t, h, "/hosts/example-host/upstreams", body)
		if rec.Code != 400 {
			t.Errorf("%s: status %d, want 400 (%s)", name, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), upstreamSecret) {
			t.Errorf("%s: echoes a value: %s", name, rec.Body)
		}
	}
	if stored, _ := store.HostUpstreams("example-host"); len(stored) != 1 || stored[0].Name != "keep" {
		t.Fatalf("a rejected request changed the catalog: %+v", stored)
	}
	big := `{"a":{"command":"` + strings.Repeat("x", maxBodyBytes) + `"}}`
	if rec := putJSON(t, h, "/hosts/example-host/upstreams", big); rec.Code != 413 {
		t.Fatalf("too large = %d", rec.Code)
	}
	if rec := do(h, "PUT", "/hosts/example-host/upstreams", "text/plain", `{}`); rec.Code != 415 {
		t.Fatalf("content type = %d", rec.Code)
	}
}

func TestHostUpstreamsLimitIsExactly64(t *testing.T) {
	h, store := hostUpstreamsHandler(t, nil)
	parts := make([]string, 64)
	for i := range parts {
		parts[i] = fmt.Sprintf(`"u%d":{"command":"c"}`, i)
	}
	if rec := putJSON(t, h, "/hosts/example-host/upstreams", "{"+strings.Join(parts, ",")+"}"); rec.Code != 200 {
		t.Fatalf("64 = %d %s", rec.Code, rec.Body)
	}
	if stored, _ := store.HostUpstreams("example-host"); len(stored) != 64 {
		t.Fatalf("stored %d", len(stored))
	}
}

func TestHostUpstreamsUnknownAndDisabledHost(t *testing.T) {
	h, store := hostUpstreamsHandler(t, nil)
	for _, p := range []string{"/hosts/nope/upstreams", "/hosts/Bad/upstreams", "/hosts/a%2Fb/upstreams"} {
		if rec := putJSON(t, h, p, `{}`); rec.Code != 404 {
			t.Errorf("PUT %s = %d", p, rec.Code)
		}
		if rec := do(h, "GET", p, "", ""); rec.Code != 404 {
			t.Errorf("GET %s = %d", p, rec.Code)
		}
	}
	if rec := putJSON(t, h, "/hosts/example-host/upstreams", `{"a":{"command":"c"}}`); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if _, err := store.DisableHost("example-host"); err != nil {
		t.Fatal(err)
	}
	rec := putJSON(t, h, "/hosts/example-host/upstreams", `{"a":{"command":"c"}}`)
	if rec.Code != 409 {
		t.Fatalf("disabled PUT = %d %s", rec.Code, rec.Body)
	}
	errText(t, rec)
	get := do(h, "GET", "/hosts/example-host/upstreams", "", "")
	if get.Code != 200 || strings.TrimSpace(get.Body.String()) != "[]" {
		t.Fatalf("disabled GET = %d %s", get.Code, get.Body)
	}
}

func TestHostUpstreamsWrongMethod(t *testing.T) {
	h, _ := hostUpstreamsHandler(t, nil)
	for _, m := range []string{"POST", "DELETE", "PATCH"} {
		if rec := do(h, m, "/hosts/example-host/upstreams", "application/json", `{}`); rec.Code != 405 {
			t.Errorf("%s = %d", m, rec.Code)
		}
	}
}

func TestSetHostUpstreamsCallsTheHookPerAffectedSession(t *testing.T) {
	var mu sync.Mutex
	calls := map[string]map[string]string{}
	h, store := hostUpstreamsHandler(t, func(id string, kept map[string]string) {
		mu.Lock()
		defer mu.Unlock()
		calls[id] = kept
	})
	if _, err := store.AddHost("other-host"); err != nil {
		t.Fatal(err)
	}
	if rec := putJSON(t, h, "/hosts/other-host/upstreams", `{"a":{"command":"c"}}`); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if rec := putJSON(t, h, "/hosts/example-host/upstreams", `{"a":{"command":"c"},"b":{"command":"d"}}`); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	calls = map[string]map[string]string{}
	s1, err := store.RegisterForHostWithUpstreams("example-host", "one", "", 0, []string{"a", "b"})
	if err != nil {
		t.Fatal(err)
	}
	s2, _ := store.RegisterForHostWithUpstreams("example-host", "two", "", 0, []string{"b"})
	_, _ = store.RegisterForHostWithUpstreams("other-host", "three", "", 0, []string{"a"})
	if rec := putJSON(t, h, "/hosts/example-host/upstreams", `{"b":{"command":"d"}}`); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	want := upstream.Def{Command: "d"}.Hash()
	if len(calls) != 2 || len(calls[s1.ID]) != 1 || calls[s1.ID]["b"] != want || calls[s2.ID]["b"] != want {
		t.Fatalf("calls %+v", calls)
	}
	calls = map[string]map[string]string{}
	if rec := putJSON(t, h, "/hosts/example-host/upstreams", `{}`); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if k, ok := calls[s1.ID]; !ok || k == nil || len(k) != 0 {
		t.Fatalf("clearing call %+v", calls)
	}
}

func TestSetHostUpstreamsHookNotCalledOnFailure(t *testing.T) {
	var n int
	h, store := hostUpstreamsHandler(t, func(string, map[string]string) { n++ })
	if _, err := store.SetHostUpstreams("example-host", map[string]session.StoredUpstream{}); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{"Bad":{"command":"c"}}`, `null`, `{"a":{"command":"c","url":"https://x"}}`} {
		putJSON(t, h, "/hosts/example-host/upstreams", body)
	}
	putJSON(t, h, "/hosts/nope/upstreams", `{}`)
	if n != 0 {
		t.Fatalf("hook called %d times", n)
	}
}

func TestPanickingHostUpstreamsHookStillAnswers200(t *testing.T) {
	h, store := hostUpstreamsHandler(t, func(string, map[string]string) { panic("boom") })
	if rec := putJSON(t, h, "/hosts/example-host/upstreams", `{"a":{"command":"c"}}`); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if _, err := store.RegisterForHostWithUpstreams("example-host", "one", "", 0, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	rec := putJSON(t, h, "/hosts/example-host/upstreams", `{"a":{"command":"d"}}`)
	if rec.Code != 200 {
		t.Fatalf("PUT = %d, want 200 (%s)", rec.Code, rec.Body)
	}
	if stored, _ := store.HostUpstreams("example-host"); len(stored) != 1 {
		t.Fatalf("not stored: %+v", stored)
	}
}

func TestHostUpstreamsClientRoundTrip(t *testing.T) {
	c, store, _ := newAPI(t)
	if _, err := c.AddHost("example-host"); err != nil {
		t.Fatal(err)
	}
	views, err := c.SetHostUpstreams("example-host", map[string]json.RawMessage{"a": json.RawMessage(`{"command":"c"}`)})
	if err != nil || len(views) != 1 || views[0].Name != "a" {
		t.Fatalf("%+v %v", views, err)
	}
	listed, err := c.HostUpstreams("example-host")
	if err != nil || !slices.Equal(listed, views) {
		t.Fatalf("%+v %v", listed, err)
	}
	if st, _ := store.HostUpstreams("example-host"); len(st) != 1 {
		t.Fatalf("stored %+v", st)
	}
	var apiErr *Error
	if _, err := c.SetHostUpstreams("nope", map[string]json.RawMessage{}); !errors.As(err, &apiErr) || apiErr.Status != 404 {
		t.Fatalf("unknown host: %v", err)
	}
	for _, bad := range []string{"", ".", ".."} {
		if _, err := c.SetHostUpstreams(bad, nil); err == nil {
			t.Errorf("SetHostUpstreams(%q) accepted", bad)
		}
		if _, err := c.HostUpstreams(bad); err == nil {
			t.Errorf("HostUpstreams(%q) accepted", bad)
		}
	}
}

func TestRevokeHostDropsCatalogAndSessionUpstreams(t *testing.T) {
	h, store := hostUpstreamsHandler(t, nil)
	if rec := putJSON(t, h, "/hosts/example-host/upstreams", `{"a":{"command":"c"}}`); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	sess, err := store.RegisterForHostWithUpstreams("example-host", "one", "", 0, []string{"a"})
	if err != nil {
		t.Fatal(err)
	}
	if rec := do(h, "DELETE", "/hosts/example-host", "", ""); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if _, err := store.Upstreams(sess.ID); !errors.Is(err, session.ErrNoSession) {
		t.Fatalf("session upstreams after revoke: %v", err)
	}
	if got, _ := store.HostUpstreams("example-host"); len(got) != 0 {
		t.Fatalf("catalog after revoke: %v", got)
	}
}
