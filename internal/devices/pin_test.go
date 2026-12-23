package devices

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/pinremote"
)

type fakePINs struct {
	mu      sync.Mutex
	items   []pinremote.Item
	view    pinremote.View
	answers []string
	refused []string
	err     error
	keyErr  error
	changed chan struct{}
}

func (f *fakePINs) Pending() []pinremote.Item {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]pinremote.Item(nil), f.items...)
}

func (f *fakePINs) Get(id, device string) (pinremote.View, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case id != f.view.ID:
		return pinremote.View{}, pinremote.ErrUnknown
	case f.view.Device != "" && f.view.Device != device:
		return pinremote.View{}, pinremote.ErrOtherDevice
	}
	return f.view, nil
}

func (f *fakePINs) Submit(id, device string, confirmed bool, enc, ct []byte, verify bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers = append(f.answers, id+"/"+device+"/"+map[bool]string{true: "confirmed", false: "device"}[confirmed]+"/"+base64.StdEncoding.EncodeToString(enc[:2])+"/"+base64.StdEncoding.EncodeToString(ct[:2])+map[bool]string{true: "/verify"}[verify])
	return f.err
}

func (f *fakePINs) Refuse(id, device, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refused = append(f.refused, id+"/"+device+"/"+reason)
	return f.err
}

func (f *fakePINs) Changed() <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.changed
}

func (f *fakePINs) PublicKey() ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.keyErr != nil {
		return nil, f.keyErr
	}
	return bytes.Repeat([]byte{9}, 32), nil
}

func (f *fakePINs) RotateKey() ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.keyErr != nil {
		return nil, f.keyErr
	}
	return bytes.Repeat([]byte{8}, 32), nil
}

func TestRotatePINKey(t *testing.T) {
	h, f := pinHarness(t)
	v, err := h.svc.RotatePINKey()
	if err != nil || v.PINKey != base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32)) || v.PINKeySHA256 != KeyFingerprint(bytes.Repeat([]byte{8}, 32)) {
		t.Fatalf("%+v %v", v, err)
	}
	f.keyErr = errors.New("db gone")
	if _, err := h.svc.RotatePINKey(); err == nil {
		t.Fatal("rotation error lost")
	}
	if _, err := newHarness(t).svc.RotatePINKey(); !errors.Is(err, pinremote.ErrNotApplicable) {
		t.Fatalf("without PIN unlock: %v", err)
	}
}

func (f *fakePINs) set(items ...pinremote.Item) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.items = items
	close(f.changed)
	f.changed = make(chan struct{})
}

func pinHarness(t *testing.T) (*harness, *fakePINs) {
	t.Helper()
	f := &fakePINs{changed: make(chan struct{}), view: pinremote.View{ID: "aaaaaaaaaaaa", Serial: "12345678", State: pinremote.StateWaiting}}
	h := newHarnessWith(t, func(o *Options) { o.PIN = f })
	return h, f
}

func pinAnswer() PINAnswerRequest {
	return PINAnswerRequest{Enc: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), Ciphertext: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, pinremote.PadLen+16))}
}

func TestQueueListsPINUnlocksAndTheSealingKey(t *testing.T) {
	h, f := pinHarness(t)
	d := h.enroll("phone")
	var q QueueResponse
	if err := json.Unmarshal(d.call(http.MethodGet, "/device/v1/queue", nil).body, &q); err != nil || q.PINUnlocks == nil || len(q.PINUnlocks) != 0 {
		t.Fatalf("queue %+v %v", q, err)
	}
	if q.PINKey != base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)) {
		t.Fatalf("pin key %q", q.PINKey)
	}
	done := make(chan QueueResponse, 1)
	go func() {
		var r QueueResponse
		_ = json.Unmarshal(d.call(http.MethodGet, "/device/v1/queue?wait=30&seen="+q.Version, nil).body, &r)
		done <- r
	}()
	time.Sleep(100 * time.Millisecond)
	exp := time.Now().Add(time.Minute).Truncate(time.Second)
	f.set(pinremote.Item{ID: "aaaaaaaaaaaa", ExpiresAt: exp, Repo: "example/repo", State: pinremote.StateWaiting})
	var q2 QueueResponse
	select {
	case q2 = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("long poll did not wake")
	}
	if len(q2.PINUnlocks) != 1 || q2.PINUnlocks[0].Repo != "example/repo" || q2.Version == q.Version {
		t.Fatalf("queue %+v", q2)
	}
	f.set(pinremote.Item{ID: "aaaaaaaaaaaa", ExpiresAt: exp, Repo: "example/repo", State: pinremote.StateUnlocked})
	var q3 QueueResponse
	_ = json.Unmarshal(d.call(http.MethodGet, "/device/v1/queue", nil).body, &q3)
	if q3.Version == q2.Version {
		t.Fatal("version ignores the PIN request state")
	}
	f.mu.Lock()
	f.keyErr = errors.New("db gone")
	f.mu.Unlock()
	var q4 QueueResponse
	_ = json.Unmarshal(d.call(http.MethodGet, "/device/v1/queue", nil).body, &q4)
	if q4.PINKey != "" || q4.Version == q3.Version {
		t.Fatalf("queue without key %+v", q4)
	}
}

func TestEnrollReturnsThePINKey(t *testing.T) {
	h, _ := pinHarness(t)
	e, err := h.svc.CreateEnrollment("phone")
	if err != nil {
		t.Fatal(err)
	}
	key := newKey(t)
	res := h.send("phone", key, nil, http.MethodPost, "/device/v1/enroll", mustJSON(t, EnrollRequest{Name: "phone", Token: e.Token, PublicKey: spki(t, key)}))
	var er EnrollResponse
	if res.status != http.StatusOK || json.Unmarshal(res.body, &er) != nil || er.PINKey != base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)) {
		t.Fatalf("%d %s", res.status, res.body)
	}
}

func TestGetPINRequest(t *testing.T) {
	h, f := pinHarness(t)
	d := h.enroll("phone")
	res := d.call(http.MethodGet, "/device/v1/pin/aaaaaaaaaaaa", nil)
	var v pinremote.View
	if res.status != http.StatusOK || json.Unmarshal(res.body, &v) != nil || v.Serial != "12345678" {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if res := d.call(http.MethodGet, "/device/v1/pin/bbbbbbbbbbbb", nil); res.status != http.StatusNotFound {
		t.Fatalf("unknown: %d", res.status)
	}
	if res := d.call(http.MethodGet, "/device/v1/pin/AAAAAAAAAAAA", nil); res.status != http.StatusNotFound {
		t.Fatalf("bad id: %d", res.status)
	}
	f.mu.Lock()
	f.view.Device = "tablet"
	f.mu.Unlock()
	if res := d.call(http.MethodGet, "/device/v1/pin/aaaaaaaaaaaa", nil); res.status != http.StatusConflict {
		t.Fatalf("other device's request: %d", res.status)
	}
}

func TestSubmitSealedPIN(t *testing.T) {
	h, f := pinHarness(t)
	d, ck := h.enrollConfirm("phone")
	if res := d.call(http.MethodPost, "/device/v1/pin/aaaaaaaaaaaa", pinAnswer()); res.status != http.StatusOK {
		t.Fatalf("device key: %d %s", res.status, res.body)
	}
	confirm := &device{name: "phone", key: ck, h: h}
	toSave := pinAnswer()
	toSave.Verify = true
	if res := confirm.call(http.MethodPost, "/device/v1/pin/aaaaaaaaaaaa", toSave); res.status != http.StatusOK {
		t.Fatalf("confirm key: %d %s", res.status, res.body)
	}
	if len(f.answers) != 2 || f.answers[0] != "aaaaaaaaaaaa/phone/device/AQE=/AgI=" || f.answers[1] != "aaaaaaaaaaaa/phone/confirmed/AQE=/AgI=/verify" {
		t.Fatalf("answers %q", f.answers)
	}
	good := pinAnswer()
	for name, body := range map[string]any{
		"short enc":     PINAnswerRequest{Enc: base64.StdEncoding.EncodeToString(make([]byte, 31)), Ciphertext: good.Ciphertext},
		"long ct":       PINAnswerRequest{Enc: good.Enc, Ciphertext: base64.StdEncoding.EncodeToString(make([]byte, pinremote.PadLen+17))},
		"bad base64":    PINAnswerRequest{Enc: "!!", Ciphertext: good.Ciphertext},
		"unknown field": map[string]any{"enc": good.Enc, "ciphertext": good.Ciphertext, "pin": "123456"},
	} {
		if res := confirm.call(http.MethodPost, "/device/v1/pin/aaaaaaaaaaaa", body); res.status != http.StatusBadRequest {
			t.Errorf("%s: %d", name, res.status)
		}
	}
	for err, code := range map[error]int{
		pinremote.ErrUnknown:      http.StatusNotFound,
		pinremote.ErrOtherDevice:  http.StatusConflict,
		pinremote.ErrAnswered:     http.StatusConflict,
		pinremote.ErrNotConfirmed: http.StatusForbidden,
		pinremote.ErrBadSeal:      http.StatusUnprocessableEntity,
	} {
		f.mu.Lock()
		f.err = err
		f.mu.Unlock()
		if res := confirm.call(http.MethodPost, "/device/v1/pin/aaaaaaaaaaaa", good); res.status != code {
			t.Errorf("%v: %d, want %d", err, res.status, code)
		}
	}
}

func TestRefusePINRequest(t *testing.T) {
	h, f := pinHarness(t)
	d := h.enroll("phone")
	if res := d.call(http.MethodPost, "/device/v1/pin/aaaaaaaaaaaa/refuse", RefuseRequest{Reason: "not now"}); res.status != http.StatusOK {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if len(f.refused) != 1 || f.refused[0] != "aaaaaaaaaaaa/phone/not now" {
		t.Fatalf("refused %q", f.refused)
	}
	long := RefuseRequest{Reason: string(bytes.Repeat([]byte("x"), 201))}
	if res := d.call(http.MethodPost, "/device/v1/pin/aaaaaaaaaaaa/refuse", long); res.status != http.StatusBadRequest {
		t.Fatalf("long reason: %d", res.status)
	}
}

func TestPINRoutesWithoutPINUnlock(t *testing.T) {
	h := newHarness(t)
	d := h.enroll("phone")
	if res := d.call(http.MethodGet, "/device/v1/pin/aaaaaaaaaaaa", nil); res.status != http.StatusNotFound {
		t.Fatalf("%d", res.status)
	}
	if res := d.call(http.MethodPost, "/device/v1/pin/aaaaaaaaaaaa", pinAnswer()); res.status != http.StatusNotFound {
		t.Fatalf("%d", res.status)
	}
	var q QueueResponse
	if json.Unmarshal(d.call(http.MethodGet, "/device/v1/queue", nil).body, &q) != nil || q.PINUnlocks == nil || q.PINKey != "" {
		t.Fatalf("queue %+v", q)
	}
}
