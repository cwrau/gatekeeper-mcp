package hostauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

type respFixture struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	req  *http.Request
}

func newRespFixture(t *testing.T) respFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/calls?x=1", nil)
	r.Header.Set(HeaderHost, "example-host")
	r.Header.Set(HeaderNonce, "0123456789abcdef0123456789abcdef")
	return respFixture{pub: pub, priv: priv, req: r}
}

func (f respFixture) sign(status int, body []byte) string {
	return SignResponse(f.priv, f.req, status, BodyHash(body))
}

func TestResponseSignVerify(t *testing.T) {
	f := newRespFixture(t)
	body := []byte(`{"ok":true}`)
	sig := f.sign(200, body)
	if err := VerifyResponse(f.pub, f.req, 200, body, sig); err != nil {
		t.Fatalf("valid signature refused: %v", err)
	}
}

func TestResponseVerifyRejects(t *testing.T) {
	f := newRespFixture(t)
	body := []byte(`{"ok":true}`)
	sig := f.sign(200, body)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub := otherPriv.Public().(ed25519.PublicKey)

	mut := func(fn func(r *http.Request)) *http.Request {
		r := f.req.Clone(f.req.Context())
		r.Header = f.req.Header.Clone()
		fn(r)
		return r
	}
	cases := []struct {
		name   string
		pub    ed25519.PublicKey
		req    *http.Request
		status int
		body   []byte
		sig    string
	}{
		{"body", f.pub, f.req, 200, []byte(`{"ok":false}`), sig},
		{"status", f.pub, f.req, 201, body, sig},
		{"method", f.pub, mut(func(r *http.Request) { r.Method = http.MethodGet }), 200, body, sig},
		{"path", f.pub, mut(func(r *http.Request) { r.URL.Path = "/v1/other" }), 200, body, sig},
		{"query", f.pub, mut(func(r *http.Request) { r.URL.RawQuery = "x=2" }), 200, body, sig},
		{"nonce replay", f.pub, mut(func(r *http.Request) { r.Header.Set(HeaderNonce, "ffffffffffffffffffffffffffffffff") }), 200, body, sig},
		{"host", f.pub, mut(func(r *http.Request) { r.Header.Set(HeaderHost, "other-host") }), 200, body, sig},
		{"wrong key", otherPub, f.req, 200, body, sig},
		{"missing", f.pub, f.req, 200, body, ""},
		{"garbage", f.pub, f.req, 200, body, "!!!"},
		{"short", f.pub, f.req, 200, body, "AAAA"},
	}
	for _, c := range cases {
		if err := VerifyResponse(c.pub, c.req, c.status, c.body, c.sig); !errors.Is(err, ErrBadResponseSignature) {
			t.Errorf("%s: err %v, want ErrBadResponseSignature", c.name, err)
		}
	}
}

func TestResponseSignatureDomainSeparated(t *testing.T) {
	f := newRespFixture(t)
	body := []byte("x")
	msg := message("example-host", "POST", "/v1/calls?x=1", "1", "0123456789abcdef0123456789abcdef", BodyHash(body))
	sig := ed25519.Sign(f.priv, msg)
	if ed25519.Verify(f.pub, ResponseMessage("example-host", "0123456789abcdef0123456789abcdef", "POST", "/v1/calls?x=1", 200, BodyHash(body)), sig) {
		t.Fatal("a request signature must not verify as a response signature")
	}
}

func TestFingerprint(t *testing.T) {
	f := newRespFixture(t)
	fp := Fingerprint(f.pub)
	if len(fp) != 64 || !isLowerHex(fp, 64) {
		t.Fatalf("fingerprint %q is not 64 lowercase hex chars", fp)
	}
	if Fingerprint(f.pub) != fp {
		t.Fatal("fingerprint not stable")
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if Fingerprint(other.Public().(ed25519.PublicKey)) == fp {
		t.Fatal("different keys must differ")
	}
}

func TestServerKeySignVerify(t *testing.T) {
	f := newRespFixture(t)
	nonce := "0123456789abcdef0123456789abcdef"
	body := []byte(`{"server_key":"AAAA"}`)
	sig := SignServerKey(f.priv, nonce, BodyHash(body))
	if err := VerifyServerKey(f.pub, nonce, body, sig); err != nil {
		t.Fatalf("valid signature refused: %v", err)
	}
	other := "fedcba9876543210fedcba9876543210"
	cases := map[string]error{
		"other nonce": VerifyServerKey(f.pub, other, body, sig),
		"other body":  VerifyServerKey(f.pub, nonce, append(body, ' '), sig),
		"no sig":      VerifyServerKey(f.pub, nonce, body, ""),
		"garbage":     VerifyServerKey(f.pub, nonce, body, "!!"),
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	cases["other key"] = VerifyServerKey(otherPub, nonce, body, sig)
	for name, err := range cases {
		if !errors.Is(err, ErrBadResponseSignature) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if err := VerifyResponse(f.pub, f.req, 200, body, sig); err == nil {
		t.Error("a server-key signature verifies as a response signature")
	}
}
