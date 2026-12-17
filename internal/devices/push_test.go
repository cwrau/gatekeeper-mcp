package devices

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func b64u(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEncryptRFC8291Vector(t *testing.T) {
	as, err := ecdh.P256().NewPrivateKey(b64u(t, "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
	if err != nil {
		t.Fatal(err)
	}
	p := PushTarget{
		Endpoint: "https://push.example.net/push/JzLQ3raZJfFBR0aqvOMsLrt54w4rJUsV",
		P256DH:   b64u(t, "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"),
		Auth:     b64u(t, "BTBZMqHH6r4Tts7J_aSIgg"),
	}
	got, err := encrypt(p, []byte("When I grow up, I want to be a watermelon"), as, b64u(t, "DGv6ra1nlYgDCS1FRnbzlw"))
	if err != nil {
		t.Fatal(err)
	}
	want := b64u(t, "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN")
	if !bytes.Equal(got, want) {
		t.Fatalf("got  %s\nwant %s", base64.RawURLEncoding.EncodeToString(got), base64.RawURLEncoding.EncodeToString(want))
	}
}

func decryptForTest(t *testing.T, ua *ecdh.PrivateKey, auth, msg []byte) []byte {
	t.Helper()
	salt, idlen := msg[:16], int(msg[20])
	asPub := msg[21 : 21+idlen]
	as, err := ecdh.P256().NewPublicKey(asPub)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := ua.ECDH(as)
	if err != nil {
		t.Fatal(err)
	}
	info := append(append([]byte("WebPush: info\x00"), ua.PublicKey().Bytes()...), asPub...)
	ikm, _ := hkdf.Key(sha256.New, secret, auth, string(info), 32)
	prk, _ := hkdf.Extract(sha256.New, ikm, salt)
	cek, _ := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	nonce, _ := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	block, _ := aes.NewCipher(cek)
	gcm, _ := cipher.NewGCM(block)
	pt, err := gcm.Open(nil, nonce, msg[21+idlen:], nil)
	if err != nil {
		t.Fatal(err)
	}
	if pt[len(pt)-1] != 0x02 {
		t.Fatalf("no last-record delimiter: %x", pt)
	}
	return pt[:len(pt)-1]
}

func newUA(t *testing.T) (*ecdh.PrivateKey, PushTarget) {
	t.Helper()
	ua, err := ecdh.P256().GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return ua, PushTarget{Endpoint: "https://push.example.com/up", P256DH: ua.PublicKey().Bytes(), Auth: bytes.Repeat([]byte{3}, 16)}
}

func TestEncryptRoundTrip(t *testing.T) {
	ua, p := newUA(t)
	msg, err := Encrypt(p, []byte(`{"v":1,"wake":"queue"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := decryptForTest(t, ua, p.Auth, msg); string(got) != `{"v":1,"wake":"queue"}` {
		t.Fatalf("got %q", got)
	}
}

func TestValidatePushTarget(t *testing.T) {
	_, ok := newUA(t)
	if err := ValidatePushTarget(ok); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(p *PushTarget){
		"http":       func(p *PushTarget) { p.Endpoint = "http://push.example.com/up" },
		"loopback":   func(p *PushTarget) { p.Endpoint = "https://127.0.0.1/up" },
		"loopback6":  func(p *PushTarget) { p.Endpoint = "https://[::1]/up" },
		"linklocal":  func(p *PushTarget) { p.Endpoint = "https://169.254.169.254/latest" },
		"userinfo":   func(p *PushTarget) { p.Endpoint = "https://u:p@push.example.com/up" },
		"long":       func(p *PushTarget) { p.Endpoint = "https://push.example.com/" + strings.Repeat("a", 1100) },
		"short auth": func(p *PushTarget) { p.Auth = p.Auth[:8] },
		"bad point":  func(p *PushTarget) { p.P256DH = bytes.Repeat([]byte{4}, 65) },
		"no host":    func(p *PushTarget) { p.Endpoint = "https:///up" },
	} {
		p := ok
		mut(&p)
		if err := ValidatePushTarget(p); !errors.Is(err, ErrBadPush) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestWebPushRefusesLoopbackAtDial(t *testing.T) {
	hit := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer srv.Close()
	_, p := newUA(t)
	p.Endpoint = strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "/up"
	wp := NewWebPush()
	wp.Client.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
	if err := wp.Send(context.Background(), p, []byte("x")); err == nil || hit {
		t.Fatalf("loopback push went through: %v %v", err, hit)
	}
}

func TestWebPushSends(t *testing.T) {
	ua, p := newUA(t)
	var got []byte
	var hdr http.Header
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		hdr = r.Header.Clone()
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	p.Endpoint = srv.URL + "/up"
	wp := &WebPush{Client: srv.Client()}
	if err := wp.send(context.Background(), p, []byte("wake")); err != nil {
		t.Fatal(err)
	}
	if hdr.Get("Content-Encoding") != "aes128gcm" || hdr.Get("TTL") == "" {
		t.Fatalf("headers %v", hdr)
	}
	if pt := decryptForTest(t, ua, p.Auth, got); string(pt) != "wake" {
		t.Fatalf("got %q", pt)
	}
}

func TestWebPushReportsAGoneEndpoint(t *testing.T) {
	for _, code := range []int{http.StatusNotFound, http.StatusGone, http.StatusInternalServerError} {
		_, p := newUA(t)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
		p.Endpoint = srv.URL + "/up"
		err := (&WebPush{Client: srv.Client()}).send(context.Background(), p, []byte("wake"))
		srv.Close()
		if err == nil || errors.Is(err, ErrPushGone) != (code != http.StatusInternalServerError) {
			t.Fatalf("%d: %v", code, err)
		}
	}
}
