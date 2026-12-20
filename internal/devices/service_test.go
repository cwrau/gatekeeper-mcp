package devices

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/browserrelay"
	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

type fakeRelay struct {
	mu      sync.Mutex
	items   []browserrelay.Item
	deliver func(ctx context.Context, id, cb string) (int, error)
	opened  func(id string) error
}

func (f *fakeRelay) Opened(id string) error {
	if f.opened == nil {
		return browserrelay.ErrUnknown
	}
	return f.opened(id)
}

func TestOpenedRoute(t *testing.T) {
	h := newHarness(t)
	d := h.enroll("phone")
	var got []string
	h.relay.opened = func(id string) error {
		got = append(got, id)
		switch id {
		case "000000000001":
			return browserrelay.ErrUnknown
		case "000000000002":
			return browserrelay.ErrExpired
		}
		return nil
	}
	for path, want := range map[string]int{
		"0123456789ab/opened": http.StatusOK, "000000000001/opened": http.StatusNotFound, "000000000002/opened": http.StatusGone,
		"XYZ/opened": http.StatusNotFound, "0123456789ab": http.StatusNotFound,
	} {
		if r := d.call(http.MethodPost, "/device/v1/login/"+path, map[string]string{}); r.status != want {
			t.Errorf("%s: %d, want %d", path, r.status, want)
		}
	}
	if r := d.call(http.MethodPost, "/device/v1/login/0123456789ab/opened", map[string]int{"extra": 1}); r.status != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", r.status)
	}
	if len(got) != 3 || !h.audit.has("device_login", "opened") {
		t.Fatalf("relay saw %v", got)
	}
	if r := h.send("phone", newKey(t), time.Now, http.MethodPost, "/device/v1/login/0123456789ab/opened", []byte("{}")); r.status != http.StatusUnauthorized || len(got) != 3 {
		t.Fatalf("wrong key: %d, relay saw %v", r.status, got)
	}
}

func (f *fakeRelay) Queue() []browserrelay.Item {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]browserrelay.Item(nil), f.items...)
}

func (f *fakeRelay) set(items ...browserrelay.Item) {
	f.mu.Lock()
	f.items = items
	f.mu.Unlock()
}

func (f *fakeRelay) Deliver(ctx context.Context, id, cb string) (int, error) {
	if f.deliver == nil {
		return 0, browserrelay.ErrUnknown
	}
	return f.deliver(ctx, id, cb)
}

type fakePush struct {
	mu      sync.Mutex
	sent    []PushTarget
	ch      chan struct{}
	entered chan struct{}
	gate    chan struct{}
}

func (f *fakePush) Send(_ context.Context, p PushTarget, payload []byte) error {
	if string(payload) != pushPayload {
		return errors.New("unexpected payload")
	}
	if f.gate != nil {
		f.entered <- struct{}{}
		<-f.gate
	}
	f.mu.Lock()
	f.sent = append(f.sent, p)
	f.mu.Unlock()
	f.ch <- struct{}{}
	return nil
}

type memAudit struct {
	mu   sync.Mutex
	recs []audit.Record
}

func (m *memAudit) Write(r audit.Record) error {
	m.mu.Lock()
	m.recs = append(m.recs, r)
	m.mu.Unlock()
	return nil
}

func (m *memAudit) has(tool, decision string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.recs {
		if r.Tool == tool && r.Decision == decision {
			return true
		}
	}
	return false
}

type harness struct {
	t     *testing.T
	store *session.Store
	svc   *Service
	relay *fakeRelay
	push  *fakePush
	audit *memAudit
	srv   *httptest.Server
}

const testOrigin = "https://gate.example.com"

func newHarness(t *testing.T) *harness { return newHarnessWith(t, nil) }

func newHarnessWith(t *testing.T, opt func(*Options)) *harness {
	t.Helper()
	st, err := session.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, store: st, relay: &fakeRelay{}, push: &fakePush{ch: make(chan struct{}, 16)}, audit: &memAudit{}}
	o := Options{Store: st, Relay: func() Relay { return h.relay }, Origin: testOrigin, Audit: h.audit, Push: h.push}
	if opt != nil {
		opt(&o)
	}
	h.svc = New(o)
	h.srv = httptest.NewServer(h.svc)
	t.Cleanup(func() {
		h.srv.Close()
		h.svc.Stop()
		_ = st.Close()
	})
	return h
}

func (h *harness) views() []View {
	h.t.Helper()
	v, err := h.svc.Devices()
	if err != nil {
		h.t.Fatal(err)
	}
	return v
}

func (h *harness) serverPub() ed25519.PublicKey {
	k, err := h.store.ServerKey()
	if err != nil {
		h.t.Fatal(err)
	}
	return k.Public().(ed25519.PublicKey)
}

type device struct {
	name string
	key  *ecdsa.PrivateKey
	h    *harness
	now  func() time.Time
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func spki(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

type result struct {
	status int
	body   []byte
	req    *http.Request
	sig    string
}

func (h *harness) send(name string, key *ecdsa.PrivateKey, now func() time.Time, method, path string, body []byte) result {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, h.srv.URL+path, rd)
	if err != nil {
		h.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	} else {
		body = []byte{}
	}
	if key != nil {
		if err := (Signer{Device: name, Key: key, Now: now}).Sign(req, body); err != nil {
			h.t.Fatal(err)
		}
	}
	return h.do(req)
}

func (h *harness) do(req *http.Request) result {
	h.t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return result{status: resp.StatusCode, body: b, req: req, sig: resp.Header.Get(HeaderRespSig)}
}

func (d *device) call(method, path string, body any) result {
	d.h.t.Helper()
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			d.h.t.Fatal(err)
		}
	}
	res := d.h.send(d.name, d.key, d.now, method, path, raw)
	if res.status == http.StatusOK && res.sig == "" {
		d.h.t.Fatalf("%s %s: unsigned success", method, path)
	}
	if res.sig != "" {
		if err := VerifyResponse(d.h.serverPub(), res.req, res.status, res.body, res.sig); err != nil {
			d.h.t.Fatalf("%s %s: response signature: %v (status %d, %s)", method, path, err, res.status, res.body)
		}
	}
	return res
}

func (h *harness) enroll(name string) *device {
	h.t.Helper()
	e, err := h.svc.CreateEnrollment(name)
	if err != nil {
		h.t.Fatal(err)
	}
	d := &device{name: name, key: newKey(h.t), h: h}
	res := h.send(name, d.key, nil, http.MethodPost, "/device/v1/enroll", mustJSON(h.t, EnrollRequest{Name: name, Token: e.Token, PublicKey: spki(h.t, d.key)}))
	if res.status != http.StatusOK {
		h.t.Fatalf("enroll: %d %s", res.status, res.body)
	}
	if err := VerifyResponse(h.serverPub(), res.req, res.status, res.body, res.sig); err != nil {
		h.t.Fatal(err)
	}
	return d
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func item(id string, exp time.Time) browserrelay.Item {
	return browserrelay.Item{ID: id, Kind: "browser_login", Tool: "kubectl-oidc_login", OriginHost: "login.example.com", LoginURL: "https://login.example.com/auth", Relay: true, CallbackPort: 18000, CallbackPath: "/", State: "st", ExpiresAt: exp}
}

func TestServerKeyIsSignedForTheNonce(t *testing.T) {
	h := newHarness(t)
	nonce := strings.Repeat("ab", 16)
	res := h.send("", nil, nil, http.MethodGet, "/device/v1/server-key?nonce="+nonce, nil)
	if res.status != http.StatusOK {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if err := hostauth.VerifyServerKey(h.serverPub(), nonce, res.body, res.sig); err != nil {
		t.Fatal(err)
	}
	var out hostauth.EnrollResponse
	if err := json.Unmarshal(res.body, &out); err != nil || out.ServerKey != base64.StdEncoding.EncodeToString(h.serverPub()) {
		t.Fatalf("%s %v", res.body, err)
	}
	e, err := h.svc.CreateEnrollment("phone")
	if err != nil {
		t.Fatal(err)
	}
	if e.ServerKeySHA256 != hostauth.Fingerprint(h.serverPub()) || e.Origin != testOrigin || len(e.Token) != 64 {
		t.Fatalf("enrollment %+v", e)
	}
	if res := h.send("", nil, nil, http.MethodGet, "/device/v1/server-key?nonce=xyz", nil); res.status != http.StatusBadRequest {
		t.Fatalf("bad nonce: %d", res.status)
	}
}

func TestEnrollmentRules(t *testing.T) {
	h := newHarness(t)
	if _, err := New(Options{Store: h.store}).CreateEnrollment("phone"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("no origin: %v", err)
	}
	if _, err := h.svc.CreateEnrollment("Bad"); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("bad name: %v", err)
	}
	e, err := h.svc.CreateEnrollment("phone")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.CreateEnrollment("phone"); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("pending name reused: %v", err)
	}
	k := newKey(t)
	body := func(tok string, key *ecdsa.PrivateKey) []byte {
		return mustJSON(t, EnrollRequest{Name: "phone", Token: tok, PublicKey: spki(t, key)})
	}
	if res := h.send("phone", newKey(t), nil, http.MethodPost, "/device/v1/enroll", body(e.Token, k)); res.status != http.StatusUnauthorized {
		t.Fatalf("signed by another key than the enrolled one: %d %s", res.status, res.body)
	}
	if res := h.send("tablet", k, nil, http.MethodPost, "/device/v1/enroll", body(e.Token, k)); res.status != http.StatusUnauthorized {
		t.Fatalf("header names another device: %d", res.status)
	}
	if res := h.send("phone", nil, nil, http.MethodPost, "/device/v1/enroll", body(e.Token, k)); res.status != http.StatusUnauthorized {
		t.Fatalf("unsigned: %d", res.status)
	}
	wrong := strings.Repeat("0", 64)
	for range maxEnrollTries {
		if res := h.send("phone", k, nil, http.MethodPost, "/device/v1/enroll", body(wrong, k)); res.status != http.StatusUnauthorized {
			t.Fatalf("wrong token: %d", res.status)
		}
	}
	if !h.audit.has("device_enroll", "refused") {
		t.Fatal("refusal not audited")
	}
	if res := h.send("phone", k, nil, http.MethodPost, "/device/v1/enroll", body(e.Token, k)); res.status != http.StatusUnauthorized {
		t.Fatalf("token survived %d wrong tries: %d", maxEnrollTries, res.status)
	}
	e, err = h.svc.CreateEnrollment("phone")
	if err != nil {
		t.Fatal(err)
	}
	res := h.send("phone", k, nil, http.MethodPost, "/device/v1/enroll", body(e.Token, k))
	if res.status != http.StatusOK {
		t.Fatalf("enroll: %d %s", res.status, res.body)
	}
	if res := h.send("phone", k, nil, http.MethodPost, "/device/v1/enroll", body(e.Token, k)); res.status != http.StatusUnauthorized {
		t.Fatalf("token reused: %d", res.status)
	}
	if _, err := h.svc.CreateEnrollment("phone"); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("enrolled name reused: %v", err)
	}
	e2, err := h.svc.CreateEnrollment("tablet")
	if err != nil {
		t.Fatal(err)
	}
	b2 := mustJSON(t, EnrollRequest{Name: "tablet", Token: e2.Token, PublicKey: spki(t, k)})
	if res := h.send("tablet", k, nil, http.MethodPost, "/device/v1/enroll", b2); res.status != http.StatusConflict {
		t.Fatalf("key reused for a second device: %d %s", res.status, res.body)
	}
	views := h.views()
	if len(views) != 1 || views[0].Name != "phone" || views[0].Revoked || views[0].ConfirmKey {
		t.Fatalf("views %+v", views)
	}
}

func TestEnrollmentExpires(t *testing.T) {
	h := newHarness(t)
	now := time.Now()
	h.svc.o.Now = func() time.Time { return now }
	e, err := h.svc.CreateEnrollment("phone")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(EnrollTTL + time.Second)
	k := newKey(t)
	res := h.send("phone", k, nil, http.MethodPost, "/device/v1/enroll", mustJSON(t, EnrollRequest{Name: "phone", Token: e.Token, PublicKey: spki(t, k)}))
	if res.status != http.StatusUnauthorized {
		t.Fatalf("expired token: %d", res.status)
	}
}

func TestEnrollWithConfirmKeyAndPush(t *testing.T) {
	h := newHarness(t)
	e, err := h.svc.CreateEnrollment("phone")
	if err != nil {
		t.Fatal(err)
	}
	k, ck := newKey(t), newKey(t)
	_, target := newUA(t)
	push := &PushRequest{Endpoint: target.Endpoint, P256DH: base64.RawURLEncoding.EncodeToString(target.P256DH), Auth: base64.RawURLEncoding.EncodeToString(target.Auth)}
	res := h.send("phone", k, nil, http.MethodPost, "/device/v1/enroll", mustJSON(t, EnrollRequest{Name: "phone", Token: e.Token, PublicKey: spki(t, k), ConfirmKey: spki(t, ck), Push: push}))
	if res.status != http.StatusOK {
		t.Fatalf("%d %s", res.status, res.body)
	}
	v := h.views()
	if len(v) != 1 || !v[0].ConfirmKey || v[0].PushHost != "push.example.com" {
		t.Fatalf("%+v", v)
	}
	h.svc.Wake(true)
	select {
	case <-h.push.ch:
	case <-time.After(5 * time.Second):
		t.Fatal("no push")
	}
	if h.push.sent[0].Endpoint != target.Endpoint || !bytes.Equal(h.push.sent[0].Auth, target.Auth) {
		t.Fatalf("pushed %+v", h.push.sent)
	}
	e2, _ := h.svc.CreateEnrollment("tablet")
	k2 := newKey(t)
	bad := &PushRequest{Endpoint: "http://push.example.com/x", P256DH: push.P256DH, Auth: push.Auth}
	res = h.send("tablet", k2, nil, http.MethodPost, "/device/v1/enroll", mustJSON(t, EnrollRequest{Name: "tablet", Token: e2.Token, PublicKey: spki(t, k2), Push: bad}))
	if res.status != http.StatusBadRequest {
		t.Fatalf("http push endpoint: %d", res.status)
	}
}

func TestSignedRequestChecks(t *testing.T) {
	h := newHarness(t)
	d := h.enroll("phone")
	h.relay.set(item("0123456789ab", time.Now().Add(time.Minute)))
	res := d.call(http.MethodGet, "/device/v1/queue", nil)
	var q QueueResponse
	if err := json.Unmarshal(res.body, &q); err != nil || res.status != http.StatusOK || len(q.BrowserLogins) != 1 || q.BrowserLogins[0].State != "st" || len(q.Version) != 32 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	replay := res.req.Clone(context.Background())
	if r := h.do(replay); r.status != http.StatusUnauthorized {
		t.Fatalf("replay: %d", r.status)
	}
	old := &device{name: "phone", key: d.key, h: h, now: func() time.Time { return time.Now().Add(-2 * Skew) }}
	if r := old.call(http.MethodGet, "/device/v1/queue", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("old timestamp: %d", r.status)
	}
	other := &device{name: "phone", key: newKey(t), h: h}
	if r := other.call(http.MethodGet, "/device/v1/queue", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("wrong key: %d", r.status)
	}
	ghost := &device{name: "ghost", key: d.key, h: h}
	if r := ghost.call(http.MethodGet, "/device/v1/queue", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("unknown device: %d", r.status)
	}
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/device/v1/relay/0123456789ab", strings.NewReader(`{"callback_url":"http://localhost:18000/?code=a&state=st"}`))
	req.Header.Set("Content-Type", "application/json")
	if err := (Signer{Device: "phone", Key: d.key}).Sign(req, []byte(`{"callback_url":"http://localhost:18000/?code=EVIL&state=st"}`)); err != nil {
		t.Fatal(err)
	}
	if r := h.do(req); r.status != http.StatusUnauthorized {
		t.Fatalf("body swapped after signing: %d", r.status)
	}
	req, _ = http.NewRequest(http.MethodGet, h.srv.URL+"/device/v1/queue", nil)
	if err := (Signer{Device: "phone", Key: d.key}).Sign(req, nil); err != nil {
		t.Fatal(err)
	}
	req.URL.RawQuery = "wait=1"
	if r := h.do(req); r.status != http.StatusUnauthorized {
		t.Fatalf("URI changed after signing: %d", r.status)
	}
	if r := d.call(http.MethodGet, "/device/v1/queue?wait=61", nil); r.status != http.StatusBadRequest {
		t.Fatalf("wait too long: %d", r.status)
	}
	if r := d.call(http.MethodGet, "/device/v1/queue?x=1", nil); r.status != http.StatusBadRequest {
		t.Fatalf("unknown param: %d", r.status)
	}
	big := map[string]string{"callback_url": strings.Repeat("a", maxBody)}
	if r := d.call(http.MethodPost, "/device/v1/relay/0123456789ab", big); r.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("large body: %d", r.status)
	}
}

func TestQueueLongPoll(t *testing.T) {
	h := newHarness(t)
	d := h.enroll("phone")
	first := d.call(http.MethodGet, "/device/v1/queue", nil)
	var q QueueResponse
	if err := json.Unmarshal(first.body, &q); err != nil || len(q.BrowserLogins) != 0 {
		t.Fatalf("%s", first.body)
	}
	done := make(chan result, 1)
	go func() { done <- d.call(http.MethodGet, "/device/v1/queue?wait=30&seen="+q.Version, nil) }()
	select {
	case r := <-done:
		t.Fatalf("returned before a change: %s", r.body)
	case <-time.After(200 * time.Millisecond):
	}
	h.relay.set(item("0123456789ab", time.Now().Add(time.Minute)))
	h.svc.Wake(false)
	select {
	case r := <-done:
		var q2 QueueResponse
		if err := json.Unmarshal(r.body, &q2); err != nil || len(q2.BrowserLogins) != 1 || q2.Version == q.Version {
			t.Fatalf("%s", r.body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long poll did not wake")
	}
	short := d.call(http.MethodGet, "/device/v1/queue?wait=1&seen="+strings.Repeat("0", 32), nil)
	if short.status != http.StatusOK {
		t.Fatalf("%d", short.status)
	}
	var q3 QueueResponse
	_ = json.Unmarshal(short.body, &q3)
	start := time.Now()
	r := d.call(http.MethodGet, "/device/v1/queue?wait=1&seen="+q3.Version, nil)
	if r.status != http.StatusOK || time.Since(start) < 900*time.Millisecond {
		t.Fatalf("unchanged queue returned early: %d after %s", r.status, time.Since(start))
	}
}

func TestQueueWakesAtExpiry(t *testing.T) {
	h := newHarness(t)
	d := h.enroll("phone")
	h.relay.set(item("0123456789ab", time.Now().Add(300*time.Millisecond)))
	var q QueueResponse
	_ = json.Unmarshal(d.call(http.MethodGet, "/device/v1/queue", nil).body, &q)
	h.relay.mu.Lock()
	h.relay.items = nil
	h.relay.mu.Unlock()
	start := time.Now()
	r := d.call(http.MethodGet, "/device/v1/queue?wait=10&seen="+q.Version, nil)
	var q2 QueueResponse
	if err := json.Unmarshal(r.body, &q2); err != nil || len(q2.BrowserLogins) != 0 || time.Since(start) > 5*time.Second {
		t.Fatalf("%s after %s", r.body, time.Since(start))
	}
}

func TestRelayRoute(t *testing.T) {
	h := newHarness(t)
	d := h.enroll("phone")
	var gotID, gotCB string
	h.relay.deliver = func(_ context.Context, id, cb string) (int, error) {
		gotID, gotCB = id, cb
		switch id {
		case "000000000001":
			return 0, browserrelay.ErrUnknown
		case "000000000002":
			return 0, browserrelay.ErrUsed
		case "000000000003":
			return 0, browserrelay.ErrNotWaiting
		case "000000000004":
			return 0, browserrelay.ErrMismatch
		case "000000000005":
			return 0, browserrelay.ErrNotRelay
		case "000000000006":
			return 0, browserrelay.ErrExpired
		}
		return 200, nil
	}
	cb := map[string]string{"callback_url": "http://localhost:18000/?code=c&state=st"}
	r := d.call(http.MethodPost, "/device/v1/relay/0123456789ab", cb)
	var out RelayResponse
	if err := json.Unmarshal(r.body, &out); err != nil || r.status != http.StatusOK || out.Status != 200 || gotID != "0123456789ab" || gotCB != cb["callback_url"] {
		t.Fatalf("%d %s", r.status, r.body)
	}
	for id, want := range map[string]int{
		"000000000001": http.StatusNotFound, "000000000002": http.StatusConflict, "000000000003": http.StatusGone,
		"000000000004": http.StatusUnprocessableEntity, "000000000005": http.StatusConflict, "000000000006": http.StatusGone,
	} {
		if r := d.call(http.MethodPost, "/device/v1/relay/"+id, cb); r.status != want {
			t.Errorf("%s: %d, want %d", id, r.status, want)
		}
	}
	if r := d.call(http.MethodPost, "/device/v1/relay/XYZ", cb); r.status != http.StatusNotFound {
		t.Fatalf("bad id: %d", r.status)
	}
	if r := d.call(http.MethodPost, "/device/v1/relay/0123456789ab", map[string]any{"callback_url": "x", "extra": 1}); r.status != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", r.status)
	}
	if !h.audit.has("device_relay", "relayed") || !h.audit.has("device_relay", "refused") {
		t.Fatal("relay not audited")
	}
}

func TestRevokeWaitsForDeliveryAndEndsPolls(t *testing.T) {
	h := newHarness(t)
	d := h.enroll("phone")
	entered, returned := make(chan struct{}), make(chan struct{})
	h.relay.deliver = func(ctx context.Context, _, _ string) (int, error) {
		close(entered)
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond)
		close(returned)
		return 0, browserrelay.ErrNotWaiting
	}
	var q QueueResponse
	_ = json.Unmarshal(d.call(http.MethodGet, "/device/v1/queue", nil).body, &q)
	poll := make(chan result, 1)
	go func() { poll <- d.call(http.MethodGet, "/device/v1/queue?wait=30&seen="+q.Version, nil) }()
	relay := make(chan result, 1)
	go func() {
		relay <- d.call(http.MethodPost, "/device/v1/relay/0123456789ab", map[string]string{"callback_url": "http://localhost:1/?state=s&code=c"})
	}()
	<-entered
	ok, err := h.svc.Revoke("phone")
	if err != nil || !ok {
		t.Fatalf("revoke %v %v", ok, err)
	}
	select {
	case <-returned:
	default:
		t.Fatal("revoke returned before the running delivery ended")
	}
	if r := <-relay; r.status != http.StatusUnauthorized {
		t.Fatalf("relay after revoke: %d %s", r.status, r.body)
	}
	select {
	case r := <-poll:
		if r.status != http.StatusUnauthorized {
			t.Fatalf("poll after revoke: %d", r.status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("poll still open after revoke")
	}
	if r := d.call(http.MethodGet, "/device/v1/queue", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("revoked device: %d", r.status)
	}
	if v := h.views(); len(v) != 1 || !v[0].Revoked {
		t.Fatalf("%+v", v)
	}
	h.svc.Wake(true)
	select {
	case <-h.push.ch:
		t.Fatal("pushed to a revoked device")
	case <-time.After(100 * time.Millisecond):
	}
	d2 := h.enroll("phone")
	if r := d2.call(http.MethodGet, "/device/v1/queue", nil); r.status != http.StatusOK {
		t.Fatalf("re-enrolled device: %d", r.status)
	}
	if r := d.call(http.MethodGet, "/device/v1/queue", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("old key after re-enroll: %d", r.status)
	}
	if ok, _ := h.svc.Revoke("nobody"); ok {
		t.Fatal("revoked an unknown device")
	}
}

func TestPushUpdate(t *testing.T) {
	h := newHarness(t)
	d := h.enroll("phone")
	_, target := newUA(t)
	req := PushRequest{Endpoint: target.Endpoint, P256DH: base64.RawURLEncoding.EncodeToString(target.P256DH), Auth: base64.RawURLEncoding.EncodeToString(target.Auth)}
	if r := d.call(http.MethodPost, "/device/v1/push", req); r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.body)
	}
	got, _ := h.store.Device("phone")
	if got.Push.Endpoint != target.Endpoint {
		t.Fatalf("%+v", got.Push)
	}
	req.Endpoint = "https://127.0.0.1/x"
	if r := d.call(http.MethodPost, "/device/v1/push", req); r.status != http.StatusBadRequest {
		t.Fatalf("loopback endpoint: %d", r.status)
	}
}

func TestPushDuringAPushIsSentAfterIt(t *testing.T) {
	h := newHarness(t)
	h.push.entered = make(chan struct{}, 4)
	h.push.gate = make(chan struct{})
	d := h.enroll("phone")
	_, target := newUA(t)
	req := PushRequest{Endpoint: target.Endpoint, P256DH: base64.RawURLEncoding.EncodeToString(target.P256DH), Auth: base64.RawURLEncoding.EncodeToString(target.Auth)}
	if r := d.call(http.MethodPost, "/device/v1/push", req); r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.body)
	}
	h.svc.Wake(true)
	select {
	case <-h.push.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no push")
	}
	h.svc.Wake(true)
	h.svc.Wake(true)
	close(h.push.gate)
	for range 2 {
		select {
		case <-h.push.ch:
		case <-time.After(5 * time.Second):
			t.Fatal("the wake during the first push was dropped")
		}
	}
	h.svc.Stop()
	h.push.mu.Lock()
	defer h.push.mu.Unlock()
	if len(h.push.sent) != 2 {
		t.Fatalf("pushes: %d, want the first and one coalesced repeat", len(h.push.sent))
	}
}

func TestLimits(t *testing.T) {
	h := newHarness(t)
	for i := range maxEnrollments {
		if _, err := h.svc.CreateEnrollment("d" + hex.EncodeToString([]byte{byte(i)})); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.svc.CreateEnrollment("one-more"); !errors.Is(err, ErrTooMany) {
		t.Fatalf("enrollment cap: %v", err)
	}
	h2 := newHarness(t)
	dev := h2.enroll("phone")
	h2.svc.lim = newLimiters(3)
	codes := []int{}
	for range 4 {
		codes = append(codes, dev.call(http.MethodGet, "/device/v1/queue", nil).status)
	}
	if codes[3] != http.StatusTooManyRequests {
		t.Fatalf("per-device limit: %v", codes)
	}
	for range openLimit {
		h2.send("", nil, nil, http.MethodGet, "/device/v1/server-key?nonce="+strings.Repeat("a", 32), nil)
	}
	if r := h2.send("", nil, nil, http.MethodGet, "/device/v1/server-key?nonce="+strings.Repeat("a", 32), nil); r.status != http.StatusTooManyRequests {
		t.Fatalf("open limit: %d", r.status)
	}
}

func TestPushReachableNeedsAnActiveDeviceWithAnEndpoint(t *testing.T) {
	h := newHarness(t)
	if h.svc.PushReachable() {
		t.Fatal("no device")
	}
	d := h.enroll("phone")
	if h.svc.PushReachable() {
		t.Fatal("device without push endpoint")
	}
	_, target := newUA(t)
	req := PushRequest{Endpoint: target.Endpoint, P256DH: base64.RawURLEncoding.EncodeToString(target.P256DH), Auth: base64.RawURLEncoding.EncodeToString(target.Auth)}
	if r := d.call(http.MethodPost, "/device/v1/push", req); r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if !h.svc.PushReachable() {
		t.Fatal("device with push endpoint")
	}
	if ok, err := h.svc.Revoke("phone"); !ok || err != nil {
		t.Fatalf("revoke %v %v", ok, err)
	}
	if h.svc.PushReachable() {
		t.Fatal("revoked device")
	}
	if New(Options{Store: h.store}).PushReachable() {
		t.Fatal("no push sender")
	}
}

type gonePush struct{ ch chan struct{} }

func (g *gonePush) Send(context.Context, PushTarget, []byte) error {
	g.ch <- struct{}{}
	return fmt.Errorf("%w (410)", ErrPushGone)
}

type pushFunc func(context.Context, PushTarget) error

func (f pushFunc) Send(ctx context.Context, p PushTarget, _ []byte) error { return f(ctx, p) }

func TestPushTellsWhetherAPhoneWasReached(t *testing.T) {
	h := newHarness(t)
	if h.svc.Push(context.Background()) {
		t.Fatal("reached without a device")
	}
	bad := map[string]bool{}
	for _, name := range []string{"one", "two"} {
		d := h.enroll(name)
		_, target := newUA(t)
		target.Endpoint = "https://push.example.com/" + name
		req := PushRequest{Endpoint: target.Endpoint, P256DH: base64.RawURLEncoding.EncodeToString(target.P256DH), Auth: base64.RawURLEncoding.EncodeToString(target.Auth)}
		if r := d.call(http.MethodPost, "/device/v1/push", req); r.status != http.StatusOK {
			t.Fatalf("%d %s", r.status, r.body)
		}
	}
	h.svc.o.Push = pushFunc(func(_ context.Context, p PushTarget) error {
		if bad[p.Endpoint] {
			return errors.New("refused")
		}
		return nil
	})
	if !h.svc.Push(context.Background()) {
		t.Fatal("not reached")
	}
	bad["https://push.example.com/one"] = true
	if !h.svc.Push(context.Background()) {
		t.Fatal("one of two phones is enough")
	}
	bad["https://push.example.com/two"] = true
	if h.svc.Push(context.Background()) {
		t.Fatal("reached although every push failed")
	}
	h.svc.Stop()
	clear(bad)
	if h.svc.Push(context.Background()) {
		t.Fatal("pushed after the stop")
	}
}

func TestPushEndsWithItsContextAndTheService(t *testing.T) {
	for _, stop := range []string{"context", "service"} {
		t.Run(stop, func(t *testing.T) {
			h := newHarness(t)
			d := h.enroll("phone")
			_, target := newUA(t)
			req := PushRequest{Endpoint: target.Endpoint, P256DH: base64.RawURLEncoding.EncodeToString(target.P256DH), Auth: base64.RawURLEncoding.EncodeToString(target.Auth)}
			if r := d.call(http.MethodPost, "/device/v1/push", req); r.status != http.StatusOK {
				t.Fatalf("%d %s", r.status, r.body)
			}
			entered := make(chan struct{})
			h.svc.o.Push = pushFunc(func(ctx context.Context, _ PushTarget) error {
				close(entered)
				<-ctx.Done()
				return ctx.Err()
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			got := make(chan bool, 1)
			go func() { got <- h.svc.Push(ctx) }()
			<-entered
			if stop == "context" {
				cancel()
			} else {
				go h.svc.Stop()
			}
			select {
			case ok := <-got:
				if ok {
					t.Fatal("reached")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the push did not end")
			}
		})
	}
}

func TestAGonePushEndpointIsDropped(t *testing.T) {
	h := newHarness(t)
	gone := &gonePush{ch: make(chan struct{}, 4)}
	h.svc.o.Push = gone
	d := h.enroll("phone")
	_, target := newUA(t)
	req := PushRequest{Endpoint: target.Endpoint, P256DH: base64.RawURLEncoding.EncodeToString(target.P256DH), Auth: base64.RawURLEncoding.EncodeToString(target.Auth)}
	if r := d.call(http.MethodPost, "/device/v1/push", req); r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if !h.svc.PushReachable() {
		t.Fatal("not reachable before the push")
	}
	h.svc.Wake(true)
	<-gone.ch
	h.svc.Stop()
	if got, _ := h.store.Device("phone"); got.Push.Endpoint != "" {
		t.Fatalf("gone endpoint kept: %+v", got.Push)
	}
	if h.svc.PushReachable() || !h.audit.has("device_push", "endpoint_gone") {
		t.Fatal("gone endpoint still counts or was not audited")
	}
}
