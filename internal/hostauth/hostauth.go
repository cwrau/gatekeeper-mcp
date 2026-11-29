package hostauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

const (
	HeaderHost       = "X-Gk-Host"
	HeaderTime       = "X-Gk-Time"
	HeaderNonce      = "X-Gk-Nonce"
	HeaderSignature  = "X-Gk-Signature"
	HeaderBodySHA256 = "X-Gk-Content-Sha256"

	DefaultSkew      = 60 * time.Second
	DefaultMaxNonces = 10000

	nonceBytes = 16
	messageTag = "gk2\n"
)

var (
	ErrUnknownHost  = errors.New("hostauth: unknown host")
	ErrDisabled     = errors.New("hostauth: host disabled")
	ErrBadSignature = errors.New("hostauth: bad signature")
	ErrSkew         = errors.New("hostauth: timestamp outside allowed skew")
	ErrReplay       = errors.New("hostauth: nonce replayed")
	ErrNotEnrolled  = errors.New("hostauth: host not enrolled")
	ErrMalformed    = errors.New("hostauth: malformed auth headers")
	ErrOverloaded   = errors.New("hostauth: nonce cache full")
)

var dummyPub = func() ed25519.PublicKey {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return pub
}()

func message(host, method, target, ts, nonce, bodyHash string) []byte {
	return []byte(messageTag + host + "\n" + method + "\n" + target + "\n" + ts + "\n" + nonce + "\n" + bodyHash)
}

func bodyHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

type Signer struct {
	Host  string
	Key   ed25519.PrivateKey
	Now   func() time.Time
	Nonce func() string
}

func (s Signer) Sign(r *http.Request, body []byte) {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	nonce := randomNonce
	if s.Nonce != nil {
		nonce = s.Nonce
	}
	ts := strconv.FormatInt(now().Unix(), 10)
	n := nonce()
	bh := bodyHash(body)
	sig := ed25519.Sign(s.Key, message(s.Host, r.Method, r.URL.RequestURI(), ts, n, bh))
	r.Header.Set(HeaderBodySHA256, bh)
	r.Header.Set(HeaderHost, s.Host)
	r.Header.Set(HeaderTime, ts)
	r.Header.Set(HeaderNonce, n)
	r.Header.Set(HeaderSignature, base64.StdEncoding.EncodeToString(sig))
}

func randomNonce() string {
	b := make([]byte, nonceBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

type Verifier struct {
	Lookup    func(host string) (pub ed25519.PublicKey, enabled bool, ok bool)
	Skew      time.Duration
	Now       func() time.Time
	MaxNonces int
	Started   time.Time

	mu   sync.Mutex
	seen map[string]map[string]time.Time
}

func (v *Verifier) skew() time.Duration {
	if v.Skew > 0 {
		return v.Skew
	}
	return DefaultSkew
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Verifier) maxNonces() int {
	if v.MaxNonces > 0 {
		return v.MaxNonces
	}
	return DefaultMaxNonces
}

func single(h http.Header, key string) (string, bool) {
	vals := h.Values(key)
	if len(vals) != 1 || vals[0] == "" {
		return "", false
	}
	return vals[0], true
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func parseUnix(s string) (int64, bool) {
	if len(s) == 0 || len(s) > 12 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

type Checked struct {
	Host       string
	BodySHA256 string
}

func (c Checked) VerifyBody(body []byte) error {
	want := bodyHash(body)
	if subtle.ConstantTimeCompare([]byte(want), []byte(c.BodySHA256)) != 1 {
		return ErrBadSignature
	}
	return nil
}

func (v *Verifier) Verify(r *http.Request, body []byte) (string, error) {
	c, pending, err := v.verifyHeaders(r)
	if err != nil {
		return "", err
	}
	if err := c.VerifyBody(body); err != nil {
		return "", err
	}
	if err := pending(); err != nil {
		return "", err
	}
	return c.Host, nil
}

func (v *Verifier) VerifyHeaders(r *http.Request) (Checked, error) {
	c, pending, err := v.verifyHeaders(r)
	if err != nil {
		return Checked{}, err
	}
	if err := pending(); err != nil {
		return Checked{}, err
	}
	return c, nil
}

func (v *Verifier) verifyHeaders(r *http.Request) (Checked, func() error, error) {
	host, ok1 := single(r.Header, HeaderHost)
	tsRaw, ok2 := single(r.Header, HeaderTime)
	nonce, ok3 := single(r.Header, HeaderNonce)
	sigRaw, ok4 := single(r.Header, HeaderSignature)
	bh, ok5 := single(r.Header, HeaderBodySHA256)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !hostproto.ValidHostName(host) {
		return Checked{}, nil, ErrMalformed
	}
	ts, ok := parseUnix(tsRaw)
	if !ok || !isLowerHex(nonce, 2*nonceBytes) || !isLowerHex(bh, sha256.Size*2) {
		return Checked{}, nil, ErrMalformed
	}
	sig, err := base64.StdEncoding.DecodeString(sigRaw)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Checked{}, nil, ErrMalformed
	}

	now := v.now()
	delta := now.Sub(time.Unix(ts, 0))
	if delta > v.skew() || delta < -v.skew() {
		return Checked{}, nil, ErrSkew
	}
	if !v.Started.IsZero() && time.Unix(ts, 0).Before(v.Started.Add(-time.Second)) {
		return Checked{}, nil, ErrSkew
	}

	pub, enabled, known := v.Lookup(host)
	enrolled := known && len(pub) == ed25519.PublicKeySize
	if !enrolled {
		pub = dummyPub
	}
	msg := message(host, r.Method, r.URL.RequestURI(), tsRaw, nonce, bh)
	valid := ed25519.Verify(pub, msg, sig)
	switch {
	case !known:
		return Checked{}, nil, ErrUnknownHost
	case !enabled:
		return Checked{}, nil, ErrDisabled
	case !enrolled:
		return Checked{}, nil, ErrNotEnrolled
	case !valid:
		return Checked{}, nil, ErrBadSignature
	}
	expiry := time.Unix(ts, 0).Add(v.skew() + time.Second)
	pending := func() error { return v.remember(host, nonce, now, expiry) }
	return Checked{Host: host, BodySHA256: bh}, pending, nil
}

func (v *Verifier) remember(host, nonce string, now, expiry time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.seen == nil {
		v.seen = map[string]map[string]time.Time{}
	}
	m := v.seen[host]
	if m == nil {
		m = map[string]time.Time{}
		v.seen[host] = m
	}
	if exp, ok := m[nonce]; ok && now.Before(exp) {
		return ErrReplay
	}
	if len(m) >= v.maxNonces() {
		for k, exp := range m {
			if !now.Before(exp) {
				delete(m, k)
			}
		}
		if len(m) >= v.maxNonces() {
			return ErrOverloaded
		}
	}
	m[nonce] = expiry
	return nil
}
