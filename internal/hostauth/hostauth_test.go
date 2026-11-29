package hostauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type hostEntry struct {
	pub     ed25519.PublicKey
	enabled bool
}

type fixture struct {
	clk   *clock
	hosts map[string]hostEntry
	keys  map[string]ed25519.PrivateKey
	v     *Verifier
}

func newFixture(t *testing.T, names ...string) *fixture {
	t.Helper()
	f := &fixture{
		clk:   &clock{t: time.Unix(1_800_000_000, 0)},
		hosts: map[string]hostEntry{},
		keys:  map[string]ed25519.PrivateKey{},
	}
	for _, n := range names {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f.hosts[n] = hostEntry{pub: pub, enabled: true}
		f.keys[n] = priv
	}
	f.v = &Verifier{
		Lookup: func(h string) (ed25519.PublicKey, bool, bool) {
			e, ok := f.hosts[h]
			return e.pub, e.enabled, ok
		},
		Now: f.clk.Now,
	}
	return f
}

func (f *fixture) signer(host string) Signer {
	return Signer{Host: host, Key: f.keys[host], Now: f.clk.Now}
}

func (f *fixture) request(t *testing.T, host, method, target string, body []byte) *http.Request {
	t.Helper()
	r := httptest.NewRequest(method, target, bytes.NewReader(body))
	f.signer(host).Sign(r, body)
	return r
}

func TestRoundTripThroughHandler(t *testing.T) {
	f := newFixture(t, "example-host")
	var gotHost string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		h, err := f.v.Verify(r, body)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		gotHost, gotBody = h, body
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	body := []byte(`{"a":"b"}`)
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/remote/v1/calls?x=1&y=a%20b", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	f.signer("example-host").Sign(req, body)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if gotHost != "example-host" || !bytes.Equal(gotBody, body) {
		t.Fatalf("host %q body %q", gotHost, gotBody)
	}

	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/remote/v1/calls?x=1&y=a%20b", bytes.NewReader(body))
	for k, v := range req.Header {
		req2.Header[k] = v
	}
	resp, err = http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replay status %d", resp.StatusCode)
	}
}

func TestEmptyBodyGet(t *testing.T) {
	f := newFixture(t, "example-host")
	r := f.request(t, "example-host", http.MethodGet, "/remote/v1/calls/abc?wait=45", nil)
	if _, err := f.v.Verify(r, nil); err != nil {
		t.Fatal(err)
	}
}

func TestTamper(t *testing.T) {
	body := []byte(`{"tool":"git_commit"}`)
	tests := []struct {
		name   string
		mutate func(r *http.Request, body []byte) []byte
		want   error
	}{
		{"body flipped", func(r *http.Request, b []byte) []byte {
			c := append([]byte(nil), b...)
			c[3] ^= 1
			return c
		}, ErrBadSignature},
		{"body appended", func(r *http.Request, b []byte) []byte { return append(append([]byte(nil), b...), ' ') }, ErrBadSignature},
		{"path changed", func(r *http.Request, b []byte) []byte {
			r.URL.Path = "/remote/v1/sessions"
			return b
		}, ErrBadSignature},
		{"query changed", func(r *http.Request, b []byte) []byte {
			r.URL.RawQuery = "wait=46"
			return b
		}, ErrBadSignature},
		{"query added", func(r *http.Request, b []byte) []byte {
			r.URL.RawQuery = "wait=45&x=1"
			return b
		}, ErrBadSignature},
		{"method changed", func(r *http.Request, b []byte) []byte {
			r.Method = http.MethodPut
			return b
		}, ErrBadSignature},
		{"time changed", func(r *http.Request, b []byte) []byte {
			ts, _ := strconv.ParseInt(r.Header.Get(HeaderTime), 10, 64)
			r.Header.Set(HeaderTime, strconv.FormatInt(ts+1, 10))
			return b
		}, ErrBadSignature},
		{"nonce changed", func(r *http.Request, b []byte) []byte {
			r.Header.Set(HeaderNonce, strings.Repeat("0", 32))
			return b
		}, ErrBadSignature},
		{"signature zeroed", func(r *http.Request, b []byte) []byte {
			r.Header.Set(HeaderSignature, "AAAA")
			return b
		}, ErrMalformed},
		{"other host name", func(r *http.Request, b []byte) []byte {
			r.Header.Set(HeaderHost, "other-host")
			return b
		}, ErrBadSignature},
		{"unknown host name", func(r *http.Request, b []byte) []byte {
			r.Header.Set(HeaderHost, "nobody")
			return b
		}, ErrUnknownHost},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, "example-host", "other-host")
			r := f.request(t, "example-host", http.MethodGet, "/remote/v1/calls/abc?wait=45", body)
			b := tt.mutate(r, body)
			_, err := f.v.Verify(r, b)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
		})
	}
}

func TestWrongKey(t *testing.T) {
	f := newFixture(t, "example-host")
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	Signer{Host: "example-host", Key: other, Now: f.clk.Now}.Sign(r, nil)
	if _, err := f.v.Verify(r, nil); !errors.Is(err, ErrBadSignature) {
		t.Fatal(err)
	}
}

func TestDisabledHost(t *testing.T) {
	f := newFixture(t, "example-host")
	e := f.hosts["example-host"]
	e.enabled = false
	f.hosts["example-host"] = e
	r := f.request(t, "example-host", http.MethodGet, "/x", nil)
	if _, err := f.v.Verify(r, nil); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
}

func TestDisabledHostBadSignatureStillRejected(t *testing.T) {
	f := newFixture(t, "example-host")
	e := f.hosts["example-host"]
	e.enabled = false
	f.hosts["example-host"] = e
	r := f.request(t, "example-host", http.MethodGet, "/x", nil)
	r.Header.Set(HeaderSignature, strings.Repeat("A", 86)+"==")
	if _, err := f.v.Verify(r, nil); err == nil {
		t.Fatal("accepted")
	}
}

func TestSkew(t *testing.T) {
	tests := []struct {
		name string
		off  time.Duration
		want error
	}{
		{"exact past edge", -60 * time.Second, nil},
		{"past beyond", -61 * time.Second, ErrSkew},
		{"exact future edge", 60 * time.Second, nil},
		{"future beyond", 61 * time.Second, ErrSkew},
		{"far past", -time.Hour, ErrSkew},
		{"far future", time.Hour, ErrSkew},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, "example-host")
			s := f.signer("example-host")
			s.Now = func() time.Time { return f.clk.Now().Add(tt.off) }
			r := httptest.NewRequest(http.MethodGet, "/x", nil)
			s.Sign(r, nil)
			_, err := f.v.Verify(r, nil)
			if !errors.Is(err, tt.want) && !(tt.want == nil && err == nil) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
		})
	}
}

func TestCustomSkew(t *testing.T) {
	f := newFixture(t, "example-host")
	f.v.Skew = 5 * time.Second
	s := f.signer("example-host")
	s.Now = func() time.Time { return f.clk.Now().Add(-6 * time.Second) }
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	s.Sign(r, nil)
	if _, err := f.v.Verify(r, nil); !errors.Is(err, ErrSkew) {
		t.Fatal(err)
	}
}

func TestReplay(t *testing.T) {
	f := newFixture(t, "example-host")
	r := f.request(t, "example-host", http.MethodPost, "/x", []byte("b"))
	if _, err := f.v.Verify(r, []byte("b")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Verify(r, []byte("b")); !errors.Is(err, ErrReplay) {
		t.Fatalf("got %v", err)
	}
}

func TestSameNonceDifferentHostsNotReplay(t *testing.T) {
	f := newFixture(t, "host-a", "host-b")
	nonce := strings.Repeat("ab", 16)
	for _, h := range []string{"host-a", "host-b"} {
		s := f.signer(h)
		s.Nonce = func() string { return nonce }
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		s.Sign(r, nil)
		if _, err := f.v.Verify(r, nil); err != nil {
			t.Fatalf("%s: %v", h, err)
		}
	}
}

func TestBadSignatureDoesNotBurnNonce(t *testing.T) {
	f := newFixture(t, "example-host")
	r := f.request(t, "example-host", http.MethodPost, "/x", []byte("b"))
	if _, err := f.v.Verify(r, []byte("c")); !errors.Is(err, ErrBadSignature) {
		t.Fatal(err)
	}
	if _, err := f.v.Verify(r, []byte("b")); err != nil {
		t.Fatalf("legit request burned: %v", err)
	}
}

func TestNonceEvictionAfterTTL(t *testing.T) {
	f := newFixture(t, "example-host")
	nonce := strings.Repeat("cd", 16)
	send := func() error {
		s := f.signer("example-host")
		s.Nonce = func() string { return nonce }
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		s.Sign(r, nil)
		_, err := f.v.Verify(r, nil)
		return err
	}
	if err := send(); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(60 * time.Second)
	if err := send(); !errors.Is(err, ErrReplay) {
		t.Fatalf("within skew+1s: %v", err)
	}
	f.clk.Advance(2 * time.Second)
	if err := send(); err != nil {
		t.Fatalf("after ttl: %v", err)
	}
}

func TestNonceCacheCap(t *testing.T) {
	f := newFixture(t, "example-host")
	f.v.MaxNonces = 4
	send := func() error {
		r := f.request(t, "example-host", http.MethodGet, "/x", nil)
		_, err := f.v.Verify(r, nil)
		return err
	}
	for i := 0; i < 4; i++ {
		if err := send(); err != nil {
			t.Fatal(err)
		}
	}
	if err := send(); !errors.Is(err, ErrOverloaded) {
		t.Fatalf("got %v", err)
	}
	if n := f.v.cacheSize("example-host"); n != 4 {
		t.Fatalf("cache size %d", n)
	}
	f.clk.Advance(121 * time.Second)
	if err := send(); err != nil {
		t.Fatalf("after eviction: %v", err)
	}
	if n := f.v.cacheSize("example-host"); n != 1 {
		t.Fatalf("cache size %d", n)
	}
}

func TestNonceCapIsPerHost(t *testing.T) {
	f := newFixture(t, "host-a", "host-b")
	f.v.MaxNonces = 2
	for i := 0; i < 2; i++ {
		r := f.request(t, "host-a", http.MethodGet, "/x", nil)
		if _, err := f.v.Verify(r, nil); err != nil {
			t.Fatal(err)
		}
	}
	r := f.request(t, "host-b", http.MethodGet, "/x", nil)
	if _, err := f.v.Verify(r, nil); err != nil {
		t.Fatalf("host-b starved: %v", err)
	}
}

func TestMalformedHeaders(t *testing.T) {
	headers := []string{HeaderHost, HeaderTime, HeaderNonce, HeaderSignature}
	for _, h := range headers {
		t.Run("missing "+h, func(t *testing.T) {
			f := newFixture(t, "example-host")
			r := f.request(t, "example-host", http.MethodGet, "/x", nil)
			r.Header.Del(h)
			if _, err := f.v.Verify(r, nil); !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %v", err)
			}
		})
		t.Run("duplicate "+h, func(t *testing.T) {
			f := newFixture(t, "example-host")
			r := f.request(t, "example-host", http.MethodGet, "/x", nil)
			r.Header.Add(h, r.Header.Get(h))
			if _, err := f.v.Verify(r, nil); !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %v", err)
			}
		})
		t.Run("empty "+h, func(t *testing.T) {
			f := newFixture(t, "example-host")
			r := f.request(t, "example-host", http.MethodGet, "/x", nil)
			r.Header.Set(h, "")
			if _, err := f.v.Verify(r, nil); !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %v", err)
			}
		})
	}
	bad := map[string]map[string]string{
		"time not number":   {HeaderTime: "abc"},
		"time with plus":    {HeaderTime: "+1800000000"},
		"time float":        {HeaderTime: "1800000000.5"},
		"nonce short":       {HeaderNonce: "abcd"},
		"nonce upper":       {HeaderNonce: strings.Repeat("A", 32)},
		"nonce nonhex":      {HeaderNonce: strings.Repeat("z", 32)},
		"signature not b64": {HeaderSignature: "!!!"},
		"signature short":   {HeaderSignature: "AAAA"},
		"host invalid":      {HeaderHost: "Bad Host"},
		"host too long":     {HeaderHost: strings.Repeat("a", 64)},
	}
	for name, kv := range bad {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "example-host")
			r := f.request(t, "example-host", http.MethodGet, "/x", nil)
			for k, v := range kv {
				r.Header.Set(k, v)
			}
			if _, err := f.v.Verify(r, nil); !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestSignerDefaults(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub := priv.Public().(ed25519.PublicKey)
	v := &Verifier{Lookup: func(string) (ed25519.PublicKey, bool, bool) { return pub, true, true }}
	r1 := httptest.NewRequest(http.MethodGet, "/x", nil)
	r2 := httptest.NewRequest(http.MethodGet, "/x", nil)
	s := Signer{Host: "example-host", Key: priv}
	s.Sign(r1, nil)
	s.Sign(r2, nil)
	if r1.Header.Get(HeaderNonce) == r2.Header.Get(HeaderNonce) {
		t.Fatal("nonce repeated")
	}
	if len(r1.Header.Get(HeaderNonce)) != 32 {
		t.Fatalf("nonce %q", r1.Header.Get(HeaderNonce))
	}
	if _, err := v.Verify(r1, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(r2, nil); err != nil {
		t.Fatal(err)
	}
}

func TestSignReplacesExistingHeaders(t *testing.T) {
	f := newFixture(t, "example-host")
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.Header.Add(HeaderNonce, "stale")
	f.signer("example-host").Sign(r, nil)
	if len(r.Header.Values(HeaderNonce)) != 1 {
		t.Fatal("duplicate nonce header")
	}
	if _, err := f.v.Verify(r, nil); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentVerify(t *testing.T) {
	f := newFixture(t, "example-host")
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := f.request(t, "example-host", http.MethodGet, "/x", nil)
			if _, err := f.v.Verify(r, nil); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}

func (v *Verifier) cacheSize(host string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.seen[host])
}

func TestUnenrolledHostRejectedEvenWithZeroSeedKey(t *testing.T) {
	f := newFixture(t, "example-host")
	f.hosts["fresh-host"] = hostEntry{pub: nil, enabled: true}
	zero := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	Signer{Host: "fresh-host", Key: zero, Now: f.clk.Now}.Sign(r, nil)
	if _, err := f.v.Verify(r, nil); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("got %v", err)
	}
	f.hosts["short-host"] = hostEntry{pub: ed25519.PublicKey{1, 2, 3}, enabled: true}
	r = httptest.NewRequest(http.MethodGet, "/x", nil)
	Signer{Host: "short-host", Key: zero, Now: f.clk.Now}.Sign(r, nil)
	if _, err := f.v.Verify(r, nil); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("got %v", err)
	}
}

func TestDummyKeyIsNotZeroSeedKey(t *testing.T) {
	zero := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	if bytes.Equal(dummyPub, zero) {
		t.Fatal("dummy key is derived from zero seed")
	}
}

func TestSignerSetsBodyHashHeader(t *testing.T) {
	f := newFixture(t, "example-host")
	r := f.request(t, "example-host", http.MethodPost, "/x", []byte("abc"))
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := r.Header.Get(HeaderBodySHA256); got != want {
		t.Fatalf("got %q", got)
	}
}

func TestVerifyHeadersBeforeBody(t *testing.T) {
	f := newFixture(t, "example-host")
	r := f.request(t, "example-host", http.MethodPost, "/x", []byte("abc"))
	c, err := f.v.VerifyHeaders(r)
	if err != nil {
		t.Fatal(err)
	}
	if c.Host != "example-host" || c.BodySHA256 == "" {
		t.Fatalf("%+v", c)
	}
	if err := c.VerifyBody([]byte("abd")); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v", err)
	}
	if err := c.VerifyBody([]byte("abc")); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyHeadersRejectsBadSignatureWithoutBody(t *testing.T) {
	f := newFixture(t, "example-host")
	r := f.request(t, "example-host", http.MethodPost, "/x", []byte("abc"))
	r.URL.Path = "/y"
	if _, err := f.v.VerifyHeaders(r); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v", err)
	}
}

func TestBodyHashHeaderMissingOrMalformed(t *testing.T) {
	f := newFixture(t, "example-host")
	for name, mut := range map[string]func(r *http.Request){
		"missing":   func(r *http.Request) { r.Header.Del(HeaderBodySHA256) },
		"upper":     func(r *http.Request) { r.Header.Set(HeaderBodySHA256, strings.ToUpper(r.Header.Get(HeaderBodySHA256))) },
		"short":     func(r *http.Request) { r.Header.Set(HeaderBodySHA256, "ab") },
		"duplicate": func(r *http.Request) { r.Header.Add(HeaderBodySHA256, r.Header.Get(HeaderBodySHA256)) },
	} {
		r := f.request(t, "example-host", http.MethodPost, "/x", []byte("abc"))
		mut(r)
		if _, err := f.v.VerifyHeaders(r); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestHeaderPathBurnsNonceOnSignatureSuccess(t *testing.T) {
	f := newFixture(t, "example-host")
	r := f.request(t, "example-host", http.MethodPost, "/x", []byte("abc"))
	c, err := f.v.VerifyHeaders(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.VerifyBody([]byte("wrong")); err == nil {
		t.Fatal("accepted")
	}
	if _, err := f.v.VerifyHeaders(r); !errors.Is(err, ErrReplay) {
		t.Fatalf("got %v", err)
	}
}

func TestVerifySignedHostBound(t *testing.T) {
	f := newFixture(t, "example-host", "other-host")
	r := f.request(t, "example-host", http.MethodGet, "/x", nil)
	r.Header.Set(HeaderHost, "other-host")
	if _, err := f.v.Verify(r, nil); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v", err)
	}
	f.hosts["other-host"] = hostEntry{pub: f.hosts["example-host"].pub, enabled: true}
	r = f.request(t, "example-host", http.MethodGet, "/x", nil)
	r.Header.Set(HeaderHost, "other-host")
	if _, err := f.v.Verify(r, nil); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("same key, other host name: %v", err)
	}
}

func TestReplayExpiryFromRequestTimestamp(t *testing.T) {
	f := newFixture(t, "example-host")
	r := f.request(t, "example-host", http.MethodGet, "/x", nil)
	f.clk.Advance(-59 * time.Second)
	r2 := f.request(t, "example-host", http.MethodGet, "/x", nil)
	f.clk.Advance(59 * time.Second)
	if _, err := f.v.Verify(r2, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Verify(r2, nil); !errors.Is(err, ErrReplay) {
		t.Fatalf("got %v", err)
	}
	f.clk.Advance(3 * time.Second)
	if _, err := f.v.Verify(r2, nil); !errors.Is(err, ErrSkew) {
		t.Fatalf("got %v", err)
	}
	if _, err := f.v.Verify(r, nil); err != nil {
		t.Fatal(err)
	}
}

func TestVerifierRejectsRequestsSignedBeforeItStarted(t *testing.T) {
	f := newFixture(t, "example-host")
	f.v.Started = f.clk.Now()
	f.clk.Advance(-5 * time.Second)
	old := f.request(t, "example-host", "GET", "/x", nil)
	f.clk.Advance(5 * time.Second)
	if _, err := f.v.Verify(old, nil); !errors.Is(err, ErrSkew) {
		t.Fatalf("a request from before the start: err = %v", err)
	}
	f.clk.Advance(-time.Second)
	edge := f.request(t, "example-host", "GET", "/y", nil)
	f.clk.Advance(time.Second)
	if _, err := f.v.Verify(edge, nil); err != nil {
		t.Fatalf("a request one second before the start: err = %v", err)
	}
	if _, err := f.v.Verify(f.request(t, "example-host", "GET", "/z", nil), nil); err != nil {
		t.Fatal(err)
	}
}
