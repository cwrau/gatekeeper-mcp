package pinunlock

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTestHandles() (*Handles, *clock) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	h := NewHandles()
	h.now = c.now
	return h, c
}

func TestBeginGivesDistinctValidHandles(t *testing.T) {
	h, _ := newTestHandles()
	a, err := h.Begin()
	if err != nil {
		t.Fatal(err)
	}
	b, err := h.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if a.Handle() == b.Handle() || !ValidHandle(a.Handle()) || !ValidHandle(b.Handle()) {
		t.Fatalf("handles %q %q", a.Handle(), b.Handle())
	}
	if a.Env() != EnvUserData+"="+UserDataPrefix+a.Handle() {
		t.Fatalf("env %q", a.Env())
	}
}

func TestUnknownHandleGetsNothing(t *testing.T) {
	h, _ := newTestHandles()
	if pin := h.Answer(strings.Repeat("a", handleLen), EventGetPIN, "0006 12345678"); pin != nil {
		t.Fatal("unknown handle got a PIN")
	}
}

func TestEventsAreRecorded(t *testing.T) {
	h, _ := newTestHandles()
	r, _ := h.Begin()
	defer r.End()
	h.Answer(r.Handle(), EventConfirm, "")
	if s := r.Seen(); !s.Confirm || s.GetPIN || s.Timeout {
		t.Fatalf("seen %+v", s)
	}
	h.Answer(r.Handle(), EventGetPIN, "12345678")
	h.Answer(r.Handle(), EventGetPIN, "")
	h.Answer(r.Handle(), EventTimeout, "")
	if s := r.Seen(); !s.Confirm || !s.GetPIN || !s.Timeout || s.Serial != "12345678" {
		t.Fatalf("seen %+v", s)
	}
}

func TestOfferedPINIsHandedOutOnceForTheMatchingCard(t *testing.T) {
	h, _ := newTestHandles()
	r, _ := h.Begin()
	defer r.End()
	pin := []byte("123456")
	if err := r.Offer(pin, "0006 12345678", 30*time.Second); err != nil {
		t.Fatal(err)
	}
	pin[0] = 'X'
	got := h.Answer(r.Handle(), EventGetPIN, "0006 12345678")
	if string(got) != "123456" {
		t.Fatalf("got %q", got)
	}
	if again := h.Answer(r.Handle(), EventGetPIN, "0006 12345678"); again != nil {
		t.Fatal("PIN handed out twice")
	}
}

func TestOfferedPINIsDroppedForAnotherCard(t *testing.T) {
	h, _ := newTestHandles()
	r, _ := h.Begin()
	defer r.End()
	if err := r.Offer([]byte("123456"), "0006 12345678", 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := h.Answer(r.Handle(), EventGetPIN, "0006 87654321"); got != nil {
		t.Fatal("PIN handed to another card")
	}
	if got := h.Answer(r.Handle(), EventGetPIN, "0006 12345678"); got != nil {
		t.Fatal("PIN kept after a mismatch")
	}
	if got := h.Answer(r.Handle(), EventGetPIN, ""); got != nil {
		t.Fatal("PIN handed out without a serial")
	}
}

func TestOfferedPINIsNotHandedForAConfirm(t *testing.T) {
	h, _ := newTestHandles()
	r, _ := h.Begin()
	defer r.End()
	_ = r.Offer([]byte("123456"), "0006 12345678", 30*time.Second)
	if got := h.Answer(r.Handle(), EventConfirm, "0006 12345678"); got != nil {
		t.Fatal("PIN answered a confirm")
	}
	if got := h.Answer(r.Handle(), EventGetPIN, "0006 12345678"); string(got) != "123456" {
		t.Fatalf("got %q", got)
	}
}

func TestOfferedPINExpires(t *testing.T) {
	h, c := newTestHandles()
	r, _ := h.Begin()
	defer r.End()
	_ = r.Offer([]byte("123456"), "0006 12345678", 10*time.Second)
	c.t = c.t.Add(10 * time.Second)
	if got := h.Answer(r.Handle(), EventGetPIN, "0006 12345678"); got != nil {
		t.Fatal("expired PIN handed out")
	}
}

func TestOfferChecks(t *testing.T) {
	h, _ := newTestHandles()
	r, _ := h.Begin()
	defer r.End()
	for name, tc := range map[string]struct {
		pin    []byte
		serial string
		ttl    time.Duration
	}{
		"empty PIN":    {nil, "0006 12345678", time.Second},
		"long PIN":     {bytes.Repeat([]byte{'1'}, maxPIN+1), "0006 12345678", time.Second},
		"NUL in PIN":   {[]byte("12\x0034"), "0006 12345678", time.Second},
		"no serial":    {[]byte("1234"), "", time.Second},
		"zero ttl":     {[]byte("1234"), "0006 12345678", 0},
		"ttl too long": {[]byte("1234"), "0006 12345678", MaxPINTTL + time.Second},
	} {
		if err := r.Offer(tc.pin, tc.serial, tc.ttl); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err %v", name, err)
		}
	}
	if err := r.Offer([]byte("1234"), "0006 12345678", time.Second); err != nil {
		t.Fatal(err)
	}
	if err := r.Offer([]byte("1234"), "0006 12345678", time.Second); !errors.Is(err, ErrInvalid) {
		t.Fatalf("second offer: %v", err)
	}
}

func TestEndForgetsTheHandleAndZeroesThePIN(t *testing.T) {
	h, _ := newTestHandles()
	r, _ := h.Begin()
	_ = r.Offer([]byte("123456"), "0006 12345678", 30*time.Second)
	stored := h.runs[r.Handle()].pin
	r.End()
	r.End()
	if !bytes.Equal(stored, make([]byte, len(stored))) {
		t.Fatalf("PIN not zeroed: %q", stored)
	}
	if got := h.Answer(r.Handle(), EventGetPIN, "0006 12345678"); got != nil {
		t.Fatal("ended handle got a PIN")
	}
	if err := r.Offer([]byte("1"), "0006 12345678", time.Second); !errors.Is(err, ErrInvalid) {
		t.Fatalf("offer after end: %v", err)
	}
}

func TestBeginIsBounded(t *testing.T) {
	h, _ := newTestHandles()
	var runs []*Run
	for range maxRuns {
		r, err := h.Begin()
		if err != nil {
			t.Fatal(err)
		}
		runs = append(runs, r)
	}
	if _, err := h.Begin(); !errors.Is(err, ErrTooMany) {
		t.Fatalf("err %v", err)
	}
	runs[0].End()
	if _, err := h.Begin(); err != nil {
		t.Fatal(err)
	}
}

func TestValidHandle(t *testing.T) {
	for in, want := range map[string]bool{
		strings.Repeat("0", handleLen):          true,
		strings.Repeat("a", handleLen):          true,
		strings.Repeat("A", handleLen):          false,
		strings.Repeat("0", handleLen-1):        false,
		strings.Repeat("0", handleLen+1):        false,
		strings.Repeat("g", handleLen):          false,
		"":                                      false,
		strings.Repeat("0", handleLen-1) + "\n": false,
	} {
		if ValidHandle(in) != want {
			t.Errorf("ValidHandle(%q) != %v", in, want)
		}
	}
}
