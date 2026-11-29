package admin

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestHostAddReturnsTheServerKeyFingerprint(t *testing.T) {
	c, store, _ := newAPI(t)
	resp, err := c.AddHost("example-host")
	if err != nil {
		t.Fatal(err)
	}
	want, err := store.ServerKeyFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if resp.ServerKeySHA256 != want || len(want) != 64 {
		t.Fatalf("fingerprint %q, want %q", resp.ServerKeySHA256, want)
	}
}

func TestServerKeyRoute(t *testing.T) {
	c, store, _ := newAPI(t)
	got, err := c.ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	want, _ := store.ServerKeyFingerprint()
	if got.ServerKeySHA256 != want {
		t.Fatalf("got %q, want %q", got.ServerKeySHA256, want)
	}
}

func TestNothingSecretLeavesTheAdminAPI(t *testing.T) {
	h, store, _ := newHandler(t)
	key, err := store.ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	secrets := []string{
		base64.StdEncoding.EncodeToString(key),
		base64.StdEncoding.EncodeToString(key.Seed()),
		base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
	}
	for _, rec := range []struct{ method, path, body string }{
		{"POST", "/hosts", `{"name":"example-host"}`},
		{"GET", "/server-key", ""},
		{"GET", "/hosts", ""},
	} {
		ctype := ""
		if rec.body != "" {
			ctype = "application/json"
		}
		out := do(h, rec.method, rec.path, ctype, rec.body)
		for _, s := range secrets {
			if strings.Contains(out.Body.String(), s) {
				t.Fatalf("%s %s leaks key material", rec.method, rec.path)
			}
		}
	}
	rec := do(h, "GET", "/server-key", "", "")
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil || len(m) != 1 || m["server_key_sha256"] == nil {
		t.Fatalf("body %s", rec.Body)
	}
}

func TestServerKeyRouteOnlyAnswersGet(t *testing.T) {
	h, _, _ := newHandler(t)
	if rec := do(h, "POST", "/server-key", "application/json", "{}"); rec.Code != 405 {
		t.Fatalf("POST: %d", rec.Code)
	}
}
