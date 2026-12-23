package pinremote

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/pgpsig"
	"github.com/cwrau/gatekeeper-mcp/internal/phonesign"
)

const fpr = "3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7"

type fakeActions struct {
	mu     sync.Mutex
	raised []actions.Request
	closed map[string]actions.Outcome
}

func (f *fakeActions) Raise(r actions.Request) (actions.Action, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.raised = append(f.raised, r)
	return actions.Action{ID: "act1", Kind: r.Kind}, true, nil
}

func (f *fakeActions) Close(id string, o actions.Outcome) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed == nil {
		f.closed = map[string]actions.Outcome{}
	}
	f.closed[id] = o
	return true
}

type harness struct {
	t     *testing.T
	s     *Service
	key   *ecdh.PrivateKey
	tries int
	acts  *fakeActions
	mu    sync.Mutex
	audit []audit.Record
	woken int
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	h := &harness{t: t, key: k, tries: 3, acts: &fakeActions{}}
	fp, _ := hex.DecodeString(fpr)
	h.s = New(Options{
		Key: func() (*ecdh.PrivateKey, error) { h.mu.Lock(); defer h.mu.Unlock(); return h.key, nil },
		Rotate: func() (*ecdh.PrivateKey, error) {
			k, err := ecdh.X25519().GenerateKey(rand.Reader)
			h.mu.Lock()
			defer h.mu.Unlock()
			h.key = k
			return k, err
		},
		Keys: func(context.Context, string) ([]pgpsig.Key, error) { return []pgpsig.Key{{Fingerprint: fp}}, nil },
		Tries: func(_ context.Context, serial string) (int, error) {
			if serial != "D2760001240103040006123456780000" && serial != "1" {
				return 0, errors.New("other card")
			}
			return h.tries, nil
		},
		Describe: func(_ context.Context, c phonesign.Call) (phonesign.Description, error) {
			return phonesign.Description{Ctx: c.Ctx, Entries: []phonesign.Entry{{Tree: "t", Author: "A", Message: "m"}}}, nil
		},
		Reachable: func() bool { return true },
		Wake:      func() { h.mu.Lock(); h.woken++; h.mu.Unlock() },
		Actions:   h.acts,
		Audit:     func(r audit.Record) { h.mu.Lock(); h.audit = append(h.audit, r); h.mu.Unlock() },
		Timeout:   func() time.Duration { return 5 * time.Second },
	})
	t.Cleanup(h.s.Stop)
	return h
}

func (h *harness) has(decision string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.audit {
		if r.Tool == auditTool && r.Decision == decision {
			return true
		}
	}
	return false
}

type unlockResult struct {
	pin []byte
	id  string
	err error
}

func (h *harness) start(ctx context.Context) (<-chan unlockResult, string) {
	h.t.Helper()
	out := make(chan unlockResult, 1)
	go func() {
		pin, id, err := h.s.Unlock(ctx, Call{KeyArg: "KEY", Payload: []byte("tree t\n\nm"), Serial: "D2760001240103040006123456780000", Ctx: phonesign.Context{Repo: "example/repo"}})
		out <- unlockResult{pin, id, err}
	}()
	deadline := time.After(5 * time.Second)
	for {
		ch := h.s.Changed()
		for _, it := range h.s.Pending() {
			if it.State == StateWaiting {
				return out, it.ID
			}
		}
		select {
		case <-ch:
		case r := <-out:
			h.t.Fatalf("unlock ended early: %+v", r)
		case <-deadline:
			h.t.Fatal("no request")
		}
	}
}

func (h *harness) seal(v View, device, pin string) ([]byte, []byte) {
	h.t.Helper()
	content, _ := hex.DecodeString(v.ContentSHA256)
	h.mu.Lock()
	pub := h.key.PublicKey()
	h.mu.Unlock()
	enc, ct, err := Seal(pub, []byte(pin), BindInfo(v.ID, v.Serial, v.Fingerprint, content, device, v.ExpiresAt))
	if err != nil {
		h.t.Fatal(err)
	}
	return enc, ct
}

func TestUnlockDeliversThePINOnceAndReportsTheResult(t *testing.T) {
	h := newHarness(t)
	out, id := h.start(context.Background())
	v, err := h.s.Get(id, "phone")
	if err != nil || v.Serial != "D2760001240103040006123456780000" || v.Fingerprint != fpr || v.TriesLeft != 3 || v.Repo != "example/repo" || len(v.Entries) != 1 || !bytes.Equal(v.Payload, []byte("tree t\n\nm")) {
		t.Fatalf("view %+v %v", v, err)
	}
	enc, ct := h.seal(v, "phone", "pä$wörd€")
	if err := h.s.Submit(id, "phone", false, enc, ct, false); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("unconfirmed: %v", err)
	}
	if err := h.s.Submit(id, "phone", true, enc, ct, false); err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.Get(id, "tablet"); !errors.Is(err, ErrOtherDevice) {
		t.Fatalf("other device: %v", err)
	}
	if err := h.s.Submit(id, "tablet", true, enc, ct, false); !errors.Is(err, ErrOtherDevice) {
		t.Fatalf("other device: %v", err)
	}
	r := <-out
	if r.err != nil || string(r.pin) != "pä$wörd€" || r.id != id {
		t.Fatalf("unlock %+v", r)
	}
	if err := h.s.Submit(id, "phone", true, enc, ct, false); !errors.Is(err, ErrAnswered) {
		t.Fatalf("second answer: %v", err)
	}
	h.s.Report(id, StateWaiting, true, 1)
	if v, _ = h.s.Get(id, "phone"); v.State != StateDelivered || v.PINUsed != nil {
		t.Fatalf("a non-result state is ignored: %+v", v)
	}
	h.s.Report(id, StateWrongPIN, true, 2)
	v, _ = h.s.Get(id, "phone")
	if v.State != StateWrongPIN || v.TriesAfter == nil || *v.TriesAfter != 2 || v.PINUsed == nil || !*v.PINUsed {
		t.Fatalf("after report %+v", v)
	}
	h.s.Report(id, StateUnlocked, false, 3)
	if v, _ = h.s.Get(id, "phone"); v.State != StateWrongPIN || !*v.PINUsed {
		t.Fatal("a result is reported once")
	}
	if !h.has("requested") || !h.has("delivered") || !h.has("wrong_pin") || h.acts.raised[0].Kind != actions.PINUnlock || h.acts.closed["act1"] != actions.Done {
		t.Fatalf("audit %+v actions %+v", h.audit, h.acts)
	}
}

func TestASealForOtherContentFailsAndConsumesTheRequest(t *testing.T) {
	h := newHarness(t)
	out, id := h.start(context.Background())
	v, _ := h.s.Get(id, "phone")
	v.ExpiresAt = v.ExpiresAt.Add(time.Second)
	enc, ct := h.seal(v, "phone", "123456")
	if err := h.s.Submit(id, "phone", true, enc, ct, false); !errors.Is(err, ErrBadSeal) {
		t.Fatalf("submit %v", err)
	}
	if r := <-out; !errors.Is(r.err, ErrBadSeal) || r.pin != nil {
		t.Fatalf("unlock %+v", r)
	}
	v, _ = h.s.Get(id, "phone")
	good := v
	enc, ct = h.seal(good, "phone", "123456")
	if err := h.s.Submit(id, "phone", true, enc, ct, false); !errors.Is(err, ErrAnswered) {
		t.Fatalf("retry after a bad seal: %v", err)
	}
}

func TestRotateKeyChangesThePublicKeyAndWakesDevices(t *testing.T) {
	h := newHarness(t)
	before, err := h.s.PublicKey()
	if err != nil || len(before) != 32 {
		t.Fatalf("key %x %v", before, err)
	}
	ch := h.s.Changed()
	out, id := h.start(context.Background())
	v, _ := h.s.Get(id, "phone")
	old, oldCT := h.seal(v, "phone", "123456")
	after, err := h.s.RotateKey()
	if err != nil || bytes.Equal(after, before) {
		t.Fatalf("rotate %x %v", after, err)
	}
	if now, _ := h.s.PublicKey(); !bytes.Equal(now, after) {
		t.Fatal("public key not rotated")
	}
	select {
	case <-ch:
	default:
		t.Fatal("rotation did not wake the device queue")
	}
	if err := h.s.Submit(id, "phone", true, old, oldCT, false); !errors.Is(err, ErrBadSeal) {
		t.Fatalf("PIN sealed to the old key: %v", err)
	}
	<-out
	if !h.has("key_rotated") {
		t.Fatal("rotation not audited")
	}
	if _, err := New(Options{}).RotateKey(); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("no rotate: %v", err)
	}
}

func TestRefuseTimeoutCancelAndStop(t *testing.T) {
	h := newHarness(t)
	out, id := h.start(context.Background())
	if err := h.s.Refuse(id, "phone", "not me"); err != nil {
		t.Fatal(err)
	}
	if r := <-out; !errors.Is(r.err, ErrRefused) {
		t.Fatalf("refuse %+v", r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	out, _ = h.start(ctx)
	cancel()
	if r := <-out; !errors.Is(r.err, context.Canceled) {
		t.Fatalf("cancel %+v", r)
	}
	out, id = h.start(context.Background())
	if err := h.s.Refuse(id, "phone", ""); err != nil {
		t.Fatal(err)
	}
	if r := <-out; !errors.Is(r.err, ErrRefused) {
		t.Fatalf("refuse without reason %+v", r)
	}
	out, _ = h.start(context.Background())
	h.s.Stop()
	if r := <-out; !errors.Is(r.err, ErrStopped) {
		t.Fatalf("stop %+v", r)
	}
	h2 := newHarness(t)
	h2.s.o.Timeout = func() time.Duration { return 50 * time.Millisecond }
	if _, _, err := h2.s.Unlock(context.Background(), Call{KeyArg: "KEY", Payload: []byte("x"), Serial: "1"}); !errors.Is(err, ErrTimeout) {
		t.Fatalf("timeout %v", err)
	}
}

func TestOneOpenRequestPerCard(t *testing.T) {
	h := newHarness(t)
	out, id := h.start(context.Background())
	call := Call{KeyArg: "KEY", Payload: []byte("x"), Serial: "D2760001240103040006123456780000"}
	if _, _, err := h.s.Unlock(context.Background(), call); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("second request while waiting: %v", err)
	}
	v, _ := h.s.Get(id, "phone")
	enc, ct := h.seal(v, "phone", "123456")
	if err := h.s.Submit(id, "phone", true, enc, ct, false); err != nil {
		t.Fatal(err)
	}
	<-out
	if _, _, err := h.s.Unlock(context.Background(), call); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("second request while delivered: %v", err)
	}
	h.s.Report(id, StateWrongPIN, true, 2)
	ctx, cancel := context.WithCancel(context.Background())
	out, _ = h.start(ctx)
	cancel()
	if r := <-out; !errors.Is(r.err, context.Canceled) {
		t.Fatalf("after the result a new request opens: %+v", r)
	}
}

func TestNotApplicable(t *testing.T) {
	h := newHarness(t)
	h.tries = 1
	call := Call{KeyArg: "KEY", Payload: []byte("x"), Serial: "1"}
	if _, _, err := h.s.Unlock(context.Background(), call); !errors.Is(err, ErrNotApplicable) || !h.has("refused") {
		t.Fatalf("one try left: %v", err)
	}
	h.tries = 3
	for _, serial := range []string{"", "a b", "x\n"} {
		c := call
		c.Serial = serial
		if _, _, err := h.s.Unlock(context.Background(), c); !errors.Is(err, ErrNotApplicable) {
			t.Fatalf("serial %q: %v", serial, err)
		}
	}
	h.s.o.Reachable = func() bool { return false }
	if _, _, err := h.s.Unlock(context.Background(), call); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("unreachable: %v", err)
	}
	h.s.o.Reachable = func() bool { return true }
	h.s.o.Keys = func(context.Context, string) ([]pgpsig.Key, error) { return nil, nil }
	if _, _, err := h.s.Unlock(context.Background(), call); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("not a card key: %v", err)
	}
	h.s.o.Keys = func(context.Context, string) ([]pgpsig.Key, error) {
		return []pgpsig.Key{{Fingerprint: make([]byte, 20)}}, nil
	}
	h.s.o.Describe = func(context.Context, phonesign.Call) (phonesign.Description, error) {
		return phonesign.Description{}, phonesign.ErrBadCommit
	}
	if _, _, err := h.s.Unlock(context.Background(), call); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("commit the phone cannot show: %v", err)
	}
	if len(h.s.Pending()) != 0 {
		t.Fatal("no request may stay open")
	}
}

func TestACommitFromAnAbsoluteUglyDirectoryGetsAValidActionNameAndAnAuditedCaller(t *testing.T) {
	h := newHarness(t)
	dir := "/home/u/work/my repo (old)"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = h.s.Unlock(ctx, Call{KeyArg: "KEY", Payload: []byte("tree t\n\nm"), Serial: "D2760001240103040006123456780000", Ctx: phonesign.Context{Repo: dir, Session: "aoe session abc"}})
	}()
	deadline := time.After(5 * time.Second)
	for len(h.s.Pending()) == 0 {
		select {
		case <-h.s.Changed():
		case <-deadline:
			t.Fatal("no request")
		}
	}
	h.acts.mu.Lock()
	name := h.acts.raised[0].Name
	h.acts.mu.Unlock()
	if name != "my-repo--old-" {
		t.Fatalf("action name %q", name)
	}
	v, err := h.s.Get(h.s.Pending()[0].ID, "")
	if err == nil && v.Repo != dir {
		t.Fatalf("app sees repo %q", v.Repo)
	}
	cancel()
	<-done
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.audit {
		if r.Decision == "requested" {
			if r.Facts["repo"] != dir || r.Facts["caller"] != "aoe session abc" {
				t.Fatalf("audit facts %+v", r.Facts)
			}
			return
		}
	}
	t.Fatal("no requested record")
}

func TestATagPINRequestIsAuditedAsATagAndStaysACommitForTheApp(t *testing.T) {
	h := newHarness(t)
	h.s.o.Describe = func(_ context.Context, c phonesign.Call) (phonesign.Description, error) {
		return phonesign.Description{Ctx: c.Ctx, Entries: []phonesign.Entry{{Kind: phonesign.KindTag, Tag: "v1.0", Author: "T", Message: "m"}}}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	out, id := h.start(ctx)
	v, err := h.s.Get(id, "")
	if err != nil || v.Kind != KindCommit {
		t.Fatalf("view kind %q, %v", v.Kind, err)
	}
	cancel()
	<-out
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.audit {
		if r.Decision == "requested" {
			if r.Facts["kind"] != "tag" {
				t.Fatalf("audit facts %+v", r.Facts)
			}
			return
		}
	}
	t.Fatal("no requested record")
}
