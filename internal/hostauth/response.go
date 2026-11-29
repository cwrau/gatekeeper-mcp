package hostauth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
)

const (
	HeaderRespSig = "X-Gk-Resp-Sig"

	responseTag = "gkr1\n"
)

type EnrollResponse struct {
	ServerKey string `json:"server_key"`
}

var ErrBadResponseSignature = errors.New("hostauth: response signature invalid")

func ValidNonce(s string) bool { return isLowerHex(s, 2*nonceBytes) }

func BodyHash(body []byte) string { return bodyHash(body) }

func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

func ResponseMessage(host, nonce, method, requestURI string, status int, bodyHashHex string) []byte {
	return []byte(responseTag + host + "\n" + nonce + "\n" + method + "\n" + requestURI + "\n" + strconv.Itoa(status) + "\n" + bodyHashHex)
}

func requestParts(r *http.Request) (host, nonce, method, uri string) {
	return r.Header.Get(HeaderHost), r.Header.Get(HeaderNonce), r.Method, r.URL.RequestURI()
}

func SignResponse(key ed25519.PrivateKey, r *http.Request, status int, bodyHashHex string) string {
	host, nonce, method, uri := requestParts(r)
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, ResponseMessage(host, nonce, method, uri, status, bodyHashHex)))
}

func VerifyResponse(pub ed25519.PublicKey, r *http.Request, status int, body []byte, sig string) error {
	return VerifyResponseHash(pub, r, status, bodyHash(body), sig)
}

func VerifyResponseHash(pub ed25519.PublicKey, r *http.Request, status int, bodyHashHex, sig string) error {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || len(raw) != ed25519.SignatureSize || len(pub) != ed25519.PublicKeySize {
		return ErrBadResponseSignature
	}
	host, nonce, method, uri := requestParts(r)
	if !ed25519.Verify(pub, ResponseMessage(host, nonce, method, uri, status, bodyHashHex), raw) {
		return ErrBadResponseSignature
	}
	return nil
}

const serverKeyTag = "gks1\n"

func ServerKeyMessage(nonce, bodyHashHex string) []byte {
	return []byte(serverKeyTag + nonce + "\n" + bodyHashHex)
}

func SignServerKey(key ed25519.PrivateKey, nonce, bodyHashHex string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, ServerKeyMessage(nonce, bodyHashHex)))
}

func VerifyServerKey(pub ed25519.PublicKey, nonce string, body []byte, sig string) error {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || len(raw) != ed25519.SignatureSize || len(pub) != ed25519.PublicKeySize {
		return ErrBadResponseSignature
	}
	if !ed25519.Verify(pub, ServerKeyMessage(nonce, bodyHash(body)), raw) {
		return ErrBadResponseSignature
	}
	return nil
}
