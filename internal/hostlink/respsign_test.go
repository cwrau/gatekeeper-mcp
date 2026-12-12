package hostlink

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

const testNonce = "0123456789abcdef0123456789abcdef"

func withEnrollHeaders(req *http.Request, host string) {
	req.Header.Set(hostauth.HeaderHost, host)
	req.Header.Set(hostauth.HeaderNonce, testNonce)
}

func (e *env) serverPub() ed25519.PublicKey {
	e.t.Helper()
	k, err := e.store.ServerKey()
	if err != nil {
		e.t.Fatal(err)
	}
	return k.Public().(ed25519.PublicKey)
}

func (e *env) doReq(s *hostauth.Signer, method, path string, body []byte) (*http.Request, *httptest.ResponseRecorder) {
	e.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.RemoteAddr = "192.0.2.1:1234"
	if s != nil {
		s.Sign(req, body)
	}
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	return req, rec
}

func (e *env) requireSigned(req *http.Request, rec *httptest.ResponseRecorder) {
	e.t.Helper()
	sig := rec.Header().Get(hostauth.HeaderRespSig)
	if sig == "" {
		e.t.Fatalf("%s %s: status %d carries no response signature", req.Method, req.URL.RequestURI(), rec.Code)
	}
	if err := hostauth.VerifyResponse(e.serverPub(), req, rec.Code, rec.Body.Bytes(), sig); err != nil {
		e.t.Fatalf("%s %s: status %d: %v", req.Method, req.URL.RequestURI(), rec.Code, err)
	}
}

func TestEveryAuthenticatedRouteIsSigned(t *testing.T) {
	e := newEnv(t, nil)
	sessID := e.newSession(&e.signer)
	cases := []struct {
		name   string
		method string
		path   string
		body   []byte
		status int
	}{
		{"create session", "POST", hostproto.PathSessions, mustJSON(t, hostproto.SessionRequest{Label: "x"}), http.StatusCreated},
		{"create session bad", "POST", hostproto.PathSessions, []byte("{"), http.StatusBadRequest},
		{"delete unknown", "DELETE", hostproto.SessionPath("deadbeef"), nil, http.StatusNotFound},
		{"call unknown", "GET", hostproto.CallPath("deadbeef") + "?wait=1", nil, http.StatusNotFound},
		{"submit bad", "POST", hostproto.PathCalls, []byte("{"), http.StatusBadRequest},
		{"upstreams", "GET", hostproto.UpstreamsPath(sessID), nil, 0},
		{"have", "GET", hostproto.HavePath(repoID, ""), nil, http.StatusOK},
		{"upload create", "POST", hostproto.UploadsPath(repoID, ""), []byte("{}"), 0},
		{"chunk unknown", "PUT", hostproto.ChunkPath("0123456789abcdef0123456789abcdef", 0), []byte("x"), 0},
		{"commit unknown", "POST", hostproto.UploadCommitPath("0123456789abcdef0123456789abcdef"), []byte("{}"), 0},
		{"download unknown", "GET", hostproto.DownloadChunkPath("0123456789abcdef0123456789abcdef", 0), nil, http.StatusNotFound},
		{"delete session 204", "DELETE", hostproto.SessionPath(sessID), nil, http.StatusNoContent},
	}
	for _, c := range cases {
		req, rec := e.doReq(&e.signer, c.method, c.path, c.body)
		if c.status != 0 && rec.Code != c.status {
			t.Fatalf("%s: status %d, want %d (%s)", c.name, rec.Code, c.status, rec.Body)
		}
		e.requireSigned(req, rec)
	}
}

func TestSignedResponseBoundToItsRequest(t *testing.T) {
	e := newEnv(t, nil)
	reqA, recA := e.doReq(&e.signer, "GET", hostproto.HavePath(repoID, ""), nil)
	reqB, _ := e.doReq(&e.signer, "GET", hostproto.HavePath(repoID, ""), nil)
	sig := recA.Header().Get(hostauth.HeaderRespSig)
	if err := hostauth.VerifyResponse(e.serverPub(), reqA, recA.Code, recA.Body.Bytes(), sig); err != nil {
		t.Fatal(err)
	}
	if err := hostauth.VerifyResponse(e.serverPub(), reqB, recA.Code, recA.Body.Bytes(), sig); err == nil {
		t.Fatal("a response replays for a request with another nonce")
	}
}

func TestFailedAuthIsNotSigned(t *testing.T) {
	e := newEnv(t, nil)
	other := e.addHost("other")
	other.Key = newKey(t)
	for name, s := range map[string]*hostauth.Signer{"unsigned": nil, "wrong key": &other} {
		_, rec := e.doReq(s, "POST", hostproto.PathSessions, mustJSON(t, hostproto.SessionRequest{Label: "x"}))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: %d", name, rec.Code)
		}
		if got := rec.Header().Get(hostauth.HeaderRespSig); got != "" {
			t.Fatalf("%s: the generic 401 is signed", name)
		}
	}
}

func TestResponseTooLargeBecomesASignedError(t *testing.T) {
	e := newEnv(t, nil)
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set(hostauth.HeaderHost, "example-host")
	req.Header.Set(hostauth.HeaderNonce, testNonce)
	rec := httptest.NewRecorder()
	key, _ := e.store.ServerKey()
	rw := newRespWriter(rec, req, key)
	rw.WriteHeader(http.StatusOK)
	chunk := make([]byte, 1<<20)
	var failed bool
	for range 10 {
		if _, err := rw.Write(chunk); err != nil {
			failed = true
			break
		}
	}
	if !failed {
		t.Fatal("writes beyond the bound were accepted")
	}
	rw.finish()
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d", rec.Code)
	}
	e.requireSigned(req, rec)
}

func (e *env) enrollRequest(host, token string, pub ed25519.PublicKey, nonce string) (*http.Request, *httptest.ResponseRecorder) {
	e.t.Helper()
	body := mustJSON(e.t, hostproto.EnrollRequest{Host: host, Token: token, PubKey: base64.StdEncoding.EncodeToString(pub)})
	req := httptest.NewRequest(http.MethodPost, hostproto.PathEnroll, bytes.NewReader(body))
	req.RemoteAddr = "192.0.2.7:1"
	req.Header.Set(hostauth.HeaderHost, host)
	req.Header.Set(hostauth.HeaderNonce, nonce)
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	return req, rec
}

func TestEnrollResponseCarriesTheSignedServerKey(t *testing.T) {
	e := newEnv(t, nil)
	tok, err := e.store.AddHost("fresh")
	if err != nil {
		t.Fatal(err)
	}
	pub := newKey(t).Public().(ed25519.PublicKey)
	req, rec := e.enrollRequest("fresh", tok, pub, testNonce)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	got := decode[hostauth.EnrollResponse](t, rec)
	raw, err := base64.StdEncoding.DecodeString(got.ServerKey)
	if err != nil || !e.serverPub().Equal(ed25519.PublicKey(raw)) {
		t.Fatalf("enrollment returned another key than the server key: %v", err)
	}
	e.requireSigned(req, rec)
	if strings.Contains(rec.Body.String(), "private") {
		t.Fatal("unexpected field in the enrollment response")
	}
}

func TestEnrollRefusalsAreNotSigned(t *testing.T) {
	e := newEnv(t, nil)
	_, rec := e.enrollRequest("nobody", "wrong", newKey(t).Public().(ed25519.PublicKey), testNonce)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get(hostauth.HeaderRespSig) != "" {
		t.Fatalf("status %d, sig %q", rec.Code, rec.Header().Get(hostauth.HeaderRespSig))
	}
}

func TestEnrollNeedsNonceAndMatchingHostHeader(t *testing.T) {
	e := newEnv(t, nil)
	tok, err := e.store.AddHost("fresh")
	if err != nil {
		t.Fatal(err)
	}
	pub := newKey(t).Public().(ed25519.PublicKey)
	for name, nonce := range map[string]string{"empty": "", "short": "abcd", "upper": strings.ToUpper(testNonce)} {
		if _, rec := e.enrollRequest("fresh", tok, pub, nonce); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s nonce: %d", name, rec.Code)
		}
	}
	body := mustJSON(t, hostproto.EnrollRequest{Host: "fresh", Token: tok, PubKey: base64.StdEncoding.EncodeToString(pub)})
	req := httptest.NewRequest(http.MethodPost, hostproto.PathEnroll, bytes.NewReader(body))
	req.Header.Set(hostauth.HeaderHost, "someone-else")
	req.Header.Set(hostauth.HeaderNonce, testNonce)
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("mismatched host header: %d", rec.Code)
	}
	if _, rec := e.enrollRequest("fresh", tok, pub, testNonce); rec.Code != http.StatusOK {
		t.Fatalf("token was burned by the refused attempts: %d %s", rec.Code, rec.Body)
	}
}

func (e *env) serverKeyRequest(nonce, ip string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodGet, hostproto.PathServerKey+"?nonce="+nonce, nil)
	req.RemoteAddr = ip + ":1"
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	return rec
}

func TestServerKeyRouteSignsTheKeyOverTheNonceAndTouchesNoToken(t *testing.T) {
	e := newEnv(t, nil)
	tok, err := e.store.AddHost("fresh")
	if err != nil {
		t.Fatal(err)
	}
	rec := e.serverKeyRequest(testNonce, "192.0.2.7")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	got := decode[hostauth.EnrollResponse](t, rec)
	raw, err := base64.StdEncoding.DecodeString(got.ServerKey)
	if err != nil || !e.serverPub().Equal(ed25519.PublicKey(raw)) {
		t.Fatalf("not the server key: %v", err)
	}
	sig := rec.Header().Get(hostauth.HeaderRespSig)
	if err := hostauth.VerifyServerKey(e.serverPub(), testNonce, rec.Body.Bytes(), sig); err != nil {
		t.Fatalf("signature: %v", err)
	}
	if err := hostauth.VerifyServerKey(e.serverPub(), strings.Repeat("a", 32), rec.Body.Bytes(), sig); err == nil {
		t.Fatal("signature verifies for another nonce")
	}
	key := newKey(t).Public().(ed25519.PublicKey)
	if _, rec := e.enrollRequest("fresh", tok, key, testNonce); rec.Code != http.StatusOK {
		t.Fatalf("the token was burnt by the server-key route: %d", rec.Code)
	}
}

func TestServerKeyRouteNeedsAWellFormedNonce(t *testing.T) {
	e := newEnv(t, nil)
	for name, nonce := range map[string]string{"empty": "", "short": "abcd", "upper": strings.ToUpper(testNonce), "long": testNonce + "0"} {
		if rec := e.serverKeyRequest(nonce, "192.0.2.7"); rec.Code != http.StatusBadRequest || rec.Header().Get(hostauth.HeaderRespSig) != "" {
			t.Fatalf("%s nonce: %d", name, rec.Code)
		}
	}
}

func TestServerKeyRouteIsRateLimitedPerAddress(t *testing.T) {
	e := newEnv(t, nil)
	var last int
	for range 6 {
		last = e.serverKeyRequest(testNonce, "198.51.100.9").Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("6th request: %d", last)
	}
	if rec := e.serverKeyRequest(testNonce, "198.51.100.10"); rec.Code != http.StatusOK {
		t.Fatalf("another address: %d", rec.Code)
	}
}
