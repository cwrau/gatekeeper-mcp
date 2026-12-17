package devices

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/pgpsig"
	"github.com/cwrau/gatekeeper-mcp/internal/phonesign"
)

type fakePhone struct {
	mu      sync.Mutex
	items   []phonesign.Item
	view    phonesign.View
	answers []phonesign.Answer
	refused []string
	revoked []string
	err     error
	changed chan struct{}
}

func (f *fakePhone) Pending() []phonesign.Item {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]phonesign.Item(nil), f.items...)
}

func (f *fakePhone) Get(id string) (phonesign.View, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if id != f.view.ID {
		return phonesign.View{}, phonesign.ErrUnknown
	}
	return f.view, nil
}

func (f *fakePhone) Submit(_ context.Context, a phonesign.Answer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers = append(f.answers, a)
	return f.err
}

func (f *fakePhone) Refuse(id, device, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refused = append(f.refused, id+"/"+device+"/"+reason)
	return f.err
}

func (f *fakePhone) DeviceRevoked(d string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = append(f.revoked, d)
}

func (f *fakePhone) Changed() <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.changed
}

func (f *fakePhone) set(items ...phonesign.Item) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.items = items
	close(f.changed)
	f.changed = make(chan struct{})
}

func phoneHarness(t *testing.T) (*harness, *fakePhone) {
	t.Helper()
	f := &fakePhone{changed: make(chan struct{}), view: phonesign.View{ID: "aaaaaaaaaaaa", SignedAt: 1797545729}}
	h := newHarnessWith(t, func(o *Options) { o.Phone = f })
	return h, f
}

func (h *harness) enrollConfirm(name string) (*device, *ecdsa.PrivateKey) {
	h.t.Helper()
	e, err := h.svc.CreateEnrollment(name)
	if err != nil {
		h.t.Fatal(err)
	}
	d := &device{name: name, key: newKey(h.t), h: h}
	ck := newKey(h.t)
	res := h.send(name, d.key, nil, http.MethodPost, "/device/v1/enroll", mustJSON(h.t, EnrollRequest{Name: name, Token: e.Token, PublicKey: spki(h.t, d.key), ConfirmKey: spki(h.t, ck)}))
	if res.status != http.StatusOK {
		h.t.Fatalf("enroll: %d %s", res.status, res.body)
	}
	return d, ck
}

func TestQueueListsSigningRequests(t *testing.T) {
	h, f := phoneHarness(t)
	d := h.enroll("phone")
	res := d.call(http.MethodGet, "/device/v1/queue", nil)
	var q QueueResponse
	if err := json.Unmarshal(res.body, &q); err != nil || q.Signing == nil || len(q.Signing) != 0 {
		t.Fatalf("queue %s", res.body)
	}
	exp := time.Now().Add(time.Minute).Truncate(time.Second)
	f.set(phonesign.Item{ID: "aaaaaaaaaaaa", ExpiresAt: exp, Repo: "example/repo"})
	var q2 QueueResponse
	_ = json.Unmarshal(d.call(http.MethodGet, "/device/v1/queue", nil).body, &q2)
	if len(q2.Signing) != 1 || q2.Signing[0].Repo != "example/repo" || q2.Version == q.Version {
		t.Fatalf("queue %+v (before %s)", q2, q.Version)
	}
	f.set(phonesign.Item{ID: "aaaaaaaaaaaa", ExpiresAt: exp, Repo: "example/repo", Waiting: true})
	var q3 QueueResponse
	_ = json.Unmarshal(d.call(http.MethodGet, "/device/v1/queue", nil).body, &q3)
	if q3.Version == q2.Version {
		t.Fatal("version ignores the waiting state")
	}
}

func TestQueueLongPollWakesOnSigningRequest(t *testing.T) {
	h, f := phoneHarness(t)
	d := h.enroll("phone")
	var q QueueResponse
	_ = json.Unmarshal(d.call(http.MethodGet, "/device/v1/queue", nil).body, &q)
	done := make(chan QueueResponse, 1)
	go func() {
		var r QueueResponse
		_ = json.Unmarshal(d.call(http.MethodGet, "/device/v1/queue?wait=30&seen="+q.Version, nil).body, &r)
		done <- r
	}()
	time.Sleep(100 * time.Millisecond)
	f.set(phonesign.Item{ID: "aaaaaaaaaaaa", ExpiresAt: time.Now().Add(time.Minute)})
	select {
	case r := <-done:
		if len(r.Signing) != 1 {
			t.Fatalf("queue %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long poll did not wake")
	}
}

func TestGetSigningRequest(t *testing.T) {
	h, f := phoneHarness(t)
	d := h.enroll("phone")
	res := d.call(http.MethodGet, "/device/v1/sign/aaaaaaaaaaaa", nil)
	var v phonesign.View
	if res.status != http.StatusOK || json.Unmarshal(res.body, &v) != nil || v.ID != "aaaaaaaaaaaa" || v.SignedAt != 1797545729 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if res := d.call(http.MethodGet, "/device/v1/sign/bbbbbbbbbbbb", nil); res.status != http.StatusNotFound {
		t.Fatalf("unknown: %d", res.status)
	}
	f.mu.Lock()
	f.view.Device = "tablet"
	f.mu.Unlock()
	if res := d.call(http.MethodGet, "/device/v1/sign/aaaaaaaaaaaa", nil); res.status != http.StatusConflict {
		t.Fatalf("other device's request: %d", res.status)
	}
}

func TestSubmitSignatureWithConfirmAndDeviceKey(t *testing.T) {
	h, f := phoneHarness(t)
	d, ck := h.enrollConfirm("phone")
	sig := bytes.Repeat([]byte{7}, 64)
	body := SignAnswerRequest{Index: 2, Key: "3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7", Signature: base64.StdEncoding.EncodeToString(sig), CardCounter: 284}
	if res := d.call(http.MethodPost, "/device/v1/sign/aaaaaaaaaaaa", body); res.status != http.StatusOK {
		t.Fatalf("device key: %d %s", res.status, res.body)
	}
	confirm := &device{name: "phone", key: ck, h: h}
	if res := confirm.call(http.MethodPost, "/device/v1/sign/aaaaaaaaaaaa", body); res.status != http.StatusOK {
		t.Fatalf("confirm key: %d %s", res.status, res.body)
	}
	if len(f.answers) != 2 || f.answers[0].Confirmed || !f.answers[1].Confirmed {
		t.Fatalf("answers %+v", f.answers)
	}
	a := f.answers[1]
	if a.ID != "aaaaaaaaaaaa" || a.Device != "phone" || a.Index != 2 || a.Key != body.Key || !bytes.Equal(a.Signature, sig) || a.Counter != 284 {
		t.Fatalf("answer %+v", a)
	}
	stranger := &device{name: "phone", key: newKey(t), h: h}
	if res := stranger.call(http.MethodPost, "/device/v1/sign/aaaaaaaaaaaa", body); res.status != http.StatusUnauthorized {
		t.Fatalf("unknown key: %d", res.status)
	}
}

func TestSubmitErrorsAndBadBodies(t *testing.T) {
	h, f := phoneHarness(t)
	d := h.enroll("phone")
	good := SignAnswerRequest{Key: "3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7", Signature: base64.StdEncoding.EncodeToString(make([]byte, 64))}
	for name, body := range map[string]any{
		"short signature": SignAnswerRequest{Key: good.Key, Signature: base64.StdEncoding.EncodeToString(make([]byte, 63))},
		"bad base64":      SignAnswerRequest{Key: good.Key, Signature: "!!"},
		"short key":       SignAnswerRequest{Key: "3617", Signature: good.Signature},
		"negative index":  SignAnswerRequest{Index: -1, Key: good.Key, Signature: good.Signature},
		"unknown field":   map[string]any{"key": good.Key, "signature": good.Signature, "extra": 1},
	} {
		if res := d.call(http.MethodPost, "/device/v1/sign/aaaaaaaaaaaa", body); res.status != http.StatusBadRequest {
			t.Errorf("%s: %d", name, res.status)
		}
	}
	for err, code := range map[error]int{
		phonesign.ErrUnknown:      http.StatusNotFound,
		phonesign.ErrOtherDevice:  http.StatusConflict,
		phonesign.ErrNotCurrent:   http.StatusConflict,
		phonesign.ErrNotConfirmed: http.StatusForbidden,
		phonesign.ErrUnknownKey:   http.StatusUnprocessableEntity,
		pgpsig.ErrBadSignature:    http.StatusUnprocessableEntity,
	} {
		f.mu.Lock()
		f.err = err
		f.mu.Unlock()
		if res := d.call(http.MethodPost, "/device/v1/sign/aaaaaaaaaaaa", good); res.status != code {
			t.Errorf("%v: %d, want %d", err, res.status, code)
		}
	}
}

func TestRefuseSigningRequest(t *testing.T) {
	h, f := phoneHarness(t)
	d := h.enroll("phone")
	if res := d.call(http.MethodPost, "/device/v1/sign/aaaaaaaaaaaa/refuse", RefuseRequest{Reason: "not mine"}); res.status != http.StatusOK {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if len(f.refused) != 1 || f.refused[0] != "aaaaaaaaaaaa/phone/not mine" {
		t.Fatalf("refused %q", f.refused)
	}
	long := RefuseRequest{Reason: string(bytes.Repeat([]byte("x"), 201))}
	if res := d.call(http.MethodPost, "/device/v1/sign/aaaaaaaaaaaa/refuse", long); res.status != http.StatusBadRequest {
		t.Fatalf("long reason: %d", res.status)
	}
}

func TestRevokeCancelsSigningRequests(t *testing.T) {
	h, f := phoneHarness(t)
	h.enroll("phone")
	if _, err := h.svc.Revoke("phone"); err != nil {
		t.Fatal(err)
	}
	if len(f.revoked) != 1 || f.revoked[0] != "phone" {
		t.Fatalf("revoked %q", f.revoked)
	}
}

func TestSignRoutesWithoutPhoneSigning(t *testing.T) {
	h := newHarness(t)
	d := h.enroll("phone")
	if res := d.call(http.MethodGet, "/device/v1/sign/aaaaaaaaaaaa", nil); res.status != http.StatusNotFound {
		t.Fatalf("%d", res.status)
	}
	var q QueueResponse
	if json.Unmarshal(d.call(http.MethodGet, "/device/v1/queue", nil).body, &q) != nil || q.Signing == nil {
		t.Fatal("queue without a signing list")
	}
}
