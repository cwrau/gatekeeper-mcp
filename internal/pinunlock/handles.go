package pinunlock

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	EnvUserData    = "PINENTRY_USER_DATA"
	UserDataPrefix = "gatekeeper:"
	cautiousSuffix = ":cautious"
	MaxPINTTL      = 60 * time.Second
	maxPIN         = 127
	maxRuns        = 64
	handleBytes    = 16
	handleLen      = 2 * handleBytes
)

type Event string

const (
	EventGetPIN  Event = "getpin"
	EventConfirm Event = "confirm"
	EventTimeout Event = "timeout"
)

var (
	ErrInvalid = errors.New("invalid PIN offer")
	ErrTooMany = errors.New("too many signing runs at once")
)

type Seen struct {
	GetPIN, Confirm, Timeout bool
	Handed                   bool
	Serial                   string
}

func (s Seen) Any() bool { return s.GetPIN || s.Confirm || s.Timeout }

type run struct {
	seen    Seen
	pin     []byte
	serial  string
	until   time.Time
	offered bool
}

type Handles struct {
	now  func() time.Time
	mu   sync.Mutex
	runs map[string]*run
}

func NewHandles() *Handles {
	return &Handles{now: time.Now, runs: map[string]*run{}}
}

type Run struct {
	h      *Handles
	handle string
}

func ValidHandle(s string) bool {
	if len(s) != handleLen {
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

func (h *Handles) Begin() (*Run, error) {
	b := make([]byte, handleBytes)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(b)
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.runs) >= maxRuns {
		return nil, ErrTooMany
	}
	h.runs[id] = &run{}
	return &Run{h: h, handle: id}, nil
}

func (r *Run) Handle() string { return r.handle }

func (r *Run) Env() string { return EnvUserData + "=" + UserDataPrefix + r.handle }

func (r *Run) CautiousEnv() string { return r.Env() + cautiousSuffix }

func (r *Run) Offer(pin []byte, serial string, ttl time.Duration) error {
	switch {
	case len(pin) == 0 || len(pin) > maxPIN || bytes.IndexByte(pin, 0) >= 0:
		return fmt.Errorf("%w: the PIN must have 1 to %d bytes and no NUL", ErrInvalid, maxPIN)
	case serial == "":
		return fmt.Errorf("%w: the card serial is required", ErrInvalid)
	case ttl <= 0 || ttl > MaxPINTTL:
		return fmt.Errorf("%w: the PIN may be held for at most %s", ErrInvalid, MaxPINTTL)
	}
	r.h.mu.Lock()
	defer r.h.mu.Unlock()
	st := r.h.runs[r.handle]
	if st == nil || st.offered {
		return fmt.Errorf("%w: the signing run ended or already had a PIN", ErrInvalid)
	}
	st.pin = bytes.Clone(pin)
	st.serial = serial
	st.until = r.h.now().Add(ttl)
	st.offered = true
	return nil
}

func (r *Run) Seen() Seen {
	r.h.mu.Lock()
	defer r.h.mu.Unlock()
	if st := r.h.runs[r.handle]; st != nil {
		return st.seen
	}
	return Seen{}
}

func (r *Run) End() {
	r.h.mu.Lock()
	defer r.h.mu.Unlock()
	if st := r.h.runs[r.handle]; st != nil {
		st.drop()
		delete(r.h.runs, r.handle)
	}
}

func (st *run) drop() {
	clear(st.pin)
	st.pin = nil
}

func (h *Handles) Answer(handle string, ev Event, serial string) []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.runs[handle]
	if st == nil {
		return nil
	}
	switch ev {
	case EventGetPIN:
		st.seen.GetPIN = true
		if serial != "" {
			st.seen.Serial = serial
		}
	case EventConfirm:
		st.seen.Confirm = true
		return nil
	case EventTimeout:
		st.seen.Timeout = true
		return nil
	default:
		return nil
	}
	if st.pin == nil {
		return nil
	}
	defer st.drop()
	if serial == "" || serial != st.serial || !h.now().Before(st.until) {
		return nil
	}
	st.seen.Handed = true
	return bytes.Clone(st.pin)
}
