package admin

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRegisterSandboxedField(t *testing.T) {
	no, yes := false, true
	cases := []struct {
		name string
		in   *bool
		want bool
	}{
		{"missing means sandboxed", nil, true},
		{"explicit true", &yes, true},
		{"explicit false", &no, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cl, store, _ := newAPI(t)
			req := validReq(t)
			req.Sandboxed = c.in
			resp, err := cl.Register(req)
			if err != nil {
				t.Fatal(err)
			}
			sess, ok := store.Lookup(resp.Token)
			if !ok || sess.Sandboxed() != c.want {
				t.Fatalf("stored %+v %v, want sandboxed %v", sess, ok, c.want)
			}
			list, err := cl.Sessions()
			if err != nil || len(list) != 1 || list[0].Sandboxed != c.want {
				t.Fatalf("list %+v %v", list, err)
			}
		})
	}
}

func TestRegisterSandboxedNullIsSandboxed(t *testing.T) {
	h, store, _ := newHandler(t)
	body := strings.Replace(mustJSON(t, validReq(t)), `"label"`, `"sandboxed":null,"label"`, 1)
	rec := do(h, "POST", "/sessions", "application/json", body)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	list := store.List()
	if len(list) != 1 || !list[0].Sandboxed() {
		t.Fatalf("%+v", list)
	}
}

func TestRegisterSandboxedMustBeABoolean(t *testing.T) {
	for _, v := range []string{`"false"`, `0`, `"no"`, `{}`} {
		h, store, _ := newHandler(t)
		body := strings.Replace(mustJSON(t, validReq(t)), `"label"`, `"sandboxed":`+v+`,"label"`, 1)
		rec := do(h, "POST", "/sessions", "application/json", body)
		if rec.Code != 400 {
			t.Fatalf("sandboxed %s: %d %s", v, rec.Code, rec.Body)
		}
		errText(t, rec)
		if n := len(store.List()); n != 0 {
			t.Fatalf("sandboxed %s: %d sessions registered", v, n)
		}
	}
}

func TestSessionListAlwaysShowsSandboxed(t *testing.T) {
	h, _, _ := newHandler(t)
	if rec := do(h, "POST", "/sessions", "application/json", mustJSON(t, validReq(t))); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	rec := do(h, "GET", "/sessions", "", "")
	var raw []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 1 || raw[0]["sandboxed"] != true {
		t.Fatalf("%s", rec.Body)
	}
}
