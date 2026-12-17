package devices

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	HeaderDevice     = "X-Gk-Device"
	HeaderTime       = "X-Gk-Time"
	HeaderNonce      = "X-Gk-Nonce"
	HeaderSignature  = "X-Gk-Signature"
	HeaderBodySHA256 = "X-Gk-Content-Sha256"
	HeaderRespSig    = "X-Gk-Resp-Sig"

	Skew      = 60 * time.Second
	maxNonces = 4096

	nonceBytes     = 16
	maxSignatureB  = 80
	maxPublicKeyB  = 128
	requestTag     = "gkd1\n"
	responseTag    = "gkdr1\n"
	maxDeviceNonce = 2 * nonceBytes
)

var (
	ErrMalformed    = errors.New("device auth: malformed auth headers")
	ErrSkew         = errors.New("device auth: timestamp outside the allowed window")
	ErrBadSignature = errors.New("device auth: bad signature")
	ErrReplay       = errors.New("device auth: nonce replayed")
	ErrOverloaded   = errors.New("device auth: nonce cache full")
	ErrBadKey       = errors.New("device auth: the key must be an ECDSA P-256 public key (X.509 SubjectPublicKeyInfo, DER)")
)

func RequestMessage(device, method, requestURI, ts, nonce, bodyHash string) []byte {
	return []byte(requestTag + device + "\n" + method + "\n" + requestURI + "\n" + ts + "\n" + nonce + "\n" + bodyHash)
}

func ResponseMessage(device, nonce, method, requestURI string, status int, bodyHash string) []byte {
	return []byte(responseTag + device + "\n" + nonce + "\n" + method + "\n" + requestURI + "\n" + strconv.Itoa(status) + "\n" + bodyHash)
}

func BodyHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func KeyFingerprint(spki []byte) string { return BodyHash(spki) }

func ParsePublicKey(spki []byte) (*ecdsa.PublicKey, error) {
	if len(spki) == 0 || len(spki) > maxPublicKeyB {
		return nil, ErrBadKey
	}
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, ErrBadKey
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, ErrBadKey
	}
	return pub, nil
}

type Signer struct {
	Device string
	Key    *ecdsa.PrivateKey
	Now    func() time.Time
}

func (s Signer) Sign(r *http.Request, body []byte) error {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	ts := strconv.FormatInt(now().Unix(), 10)
	n := make([]byte, nonceBytes)
	if _, err := rand.Read(n); err != nil {
		return err
	}
	nonce := hex.EncodeToString(n)
	bh := BodyHash(body)
	digest := sha256.Sum256(RequestMessage(s.Device, r.Method, r.URL.RequestURI(), ts, nonce, bh))
	sig, err := ecdsa.SignASN1(rand.Reader, s.Key, digest[:])
	if err != nil {
		return err
	}
	r.Header.Set(HeaderDevice, s.Device)
	r.Header.Set(HeaderTime, ts)
	r.Header.Set(HeaderNonce, nonce)
	r.Header.Set(HeaderBodySHA256, bh)
	r.Header.Set(HeaderSignature, base64.StdEncoding.EncodeToString(sig))
	return nil
}

func SignResponse(key ed25519.PrivateKey, r *http.Request, status int, bodyHash string) string {
	msg := ResponseMessage(r.Header.Get(HeaderDevice), r.Header.Get(HeaderNonce), r.Method, r.URL.RequestURI(), status, bodyHash)
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg))
}

func VerifyResponse(pub ed25519.PublicKey, r *http.Request, status int, body []byte, sig string) error {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || len(raw) != ed25519.SignatureSize || len(pub) != ed25519.PublicKeySize {
		return ErrBadSignature
	}
	msg := ResponseMessage(r.Header.Get(HeaderDevice), r.Header.Get(HeaderNonce), r.Method, r.URL.RequestURI(), status, BodyHash(body))
	if !ed25519.Verify(pub, msg, raw) {
		return ErrBadSignature
	}
	return nil
}

type signedHeaders struct {
	device, ts, nonce, bodyHash string
	sig                         []byte
	at                          time.Time
}

func single(h http.Header, key string) (string, bool) {
	v := h.Values(key)
	if len(v) != 1 || v[0] == "" {
		return "", false
	}
	return v[0], true
}

func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func ValidNonce(s string) bool { return lowerHex(s, maxDeviceNonce) }

func parseHeaders(r *http.Request) (signedHeaders, error) {
	dev, ok1 := single(r.Header, HeaderDevice)
	ts, ok2 := single(r.Header, HeaderTime)
	nonce, ok3 := single(r.Header, HeaderNonce)
	sigRaw, ok4 := single(r.Header, HeaderSignature)
	bh, ok5 := single(r.Header, HeaderBodySHA256)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ValidName(dev) || !ValidNonce(nonce) || !lowerHex(bh, 2*sha256.Size) {
		return signedHeaders{}, ErrMalformed
	}
	if len(ts) == 0 || len(ts) > 12 {
		return signedHeaders{}, ErrMalformed
	}
	for i := range len(ts) {
		if ts[i] < '0' || ts[i] > '9' {
			return signedHeaders{}, ErrMalformed
		}
	}
	unix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || len(sigRaw) > 2*maxSignatureB {
		return signedHeaders{}, ErrMalformed
	}
	sig, err := base64.StdEncoding.DecodeString(sigRaw)
	if err != nil || len(sig) == 0 || len(sig) > maxSignatureB {
		return signedHeaders{}, ErrMalformed
	}
	return signedHeaders{device: dev, ts: ts, nonce: nonce, bodyHash: bh, sig: sig, at: time.Unix(unix, 0)}, nil
}

type nonceCache struct {
	mu   sync.Mutex
	seen map[string]map[string]time.Time
}

func (c *nonceCache) remember(device, nonce string, now, expiry time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = map[string]map[string]time.Time{}
	}
	m := c.seen[device]
	if m == nil {
		m = map[string]time.Time{}
		c.seen[device] = m
	}
	if exp, ok := m[nonce]; ok && now.Before(exp) {
		return ErrReplay
	}
	if len(m) >= maxNonces {
		for k, exp := range m {
			if !now.Before(exp) {
				delete(m, k)
			}
		}
		if len(m) >= maxNonces {
			return ErrOverloaded
		}
	}
	m[nonce] = expiry
	return nil
}

func (c *nonceCache) forget(device string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.seen, device)
}

type verifier struct {
	now     func() time.Time
	started time.Time
	nonces  nonceCache
}

func (v *verifier) check(r *http.Request, h signedHeaders, pub *ecdsa.PublicKey, body []byte) error {
	now := v.now()
	if d := now.Sub(h.at); d > Skew || d < -Skew {
		return ErrSkew
	}
	if h.at.Before(v.started.Add(-time.Second)) {
		return ErrSkew
	}
	digest := sha256.Sum256(RequestMessage(h.device, r.Method, r.URL.RequestURI(), h.ts, h.nonce, h.bodyHash))
	if !ecdsa.VerifyASN1(pub, digest[:], h.sig) {
		return ErrBadSignature
	}
	if BodyHash(body) != h.bodyHash {
		return ErrBadSignature
	}
	return v.nonces.remember(h.device, h.nonce, now, h.at.Add(Skew+time.Second))
}
