package pinremote

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/pgpsig"
	"github.com/cwrau/gatekeeper-mcp/internal/phonesign"
)

const (
	MinTries       = 2
	MaxOpen        = 2
	DefaultTimeout = 5 * time.Minute
	ResultHold     = 2 * time.Minute
	maxSerial      = 64
	maxReason      = 200
	idBytes        = 6
	auditTool      = "pin_unlock"
	channelPrefix  = "device:"
)

const (
	StateWaiting   = "waiting"
	StateDelivered = "delivered"
	StateUnlocked  = "unlocked"
	StateWrongPIN  = "wrong_pin"
	StateFailed    = "failed"
	StateClosed    = "closed"
)

var (
	ErrNotApplicable = errors.New("the PIN cannot be asked for on the phone")
	ErrBusy          = fmt.Errorf("%w: a PIN request for this card is still open", ErrNotApplicable)
	ErrUnknown       = errors.New("unknown or finished PIN request")
	ErrOtherDevice   = errors.New("another device answers this PIN request")
	ErrNotConfirmed  = errors.New("the PIN must be sent with the confirmation key")
	ErrAnswered      = errors.New("the PIN request was already answered")
	ErrRefused       = errors.New("the PIN was refused on the phone")
	ErrTimeout       = errors.New("the phone did not send the PIN in time")
	ErrStopped       = errors.New("PIN unlock is shut down")
)

type ActionRaiser interface {
	Raise(actions.Request) (actions.Action, bool, error)
	Close(id string, o actions.Outcome) bool
}

type Options struct {
	Key       func() (*ecdh.PrivateKey, error)
	Rotate    func() (*ecdh.PrivateKey, error)
	Keys      func(ctx context.Context, keyArg string) ([]pgpsig.Key, error)
	Tries     func(ctx context.Context, serial string) (int, error)
	Describe  func(ctx context.Context, call phonesign.Call) (phonesign.Description, error)
	Reachable func() bool
	Wake      func()
	Actions   ActionRaiser
	Audit     func(audit.Record)
	Timeout   func() time.Duration
	Now       func() time.Time
}

type Call struct {
	KeyArg  string
	Payload []byte
	Serial  string
	Ctx     phonesign.Context
	Batch   *phonesign.Batch
	Index   int
}

type View struct {
	ID            string            `json:"id"`
	Kind          string            `json:"kind"`
	SSH           *SSHLogin         `json:"ssh,omitempty"`
	Terminal      *TerminalPrompt   `json:"terminal,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	ExpiresAt     time.Time         `json:"expires_at"`
	Repo          string            `json:"repo,omitempty"`
	Session       string            `json:"session,omitempty"`
	Host          string            `json:"host,omitempty"`
	Serial        string            `json:"serial"`
	Fingerprint   string            `json:"fingerprint"`
	TriesLeft     int               `json:"tries_left"`
	Start         int               `json:"start"`
	Entries       []phonesign.Entry `json:"entries"`
	Payload       []byte            `json:"payload"`
	ContentSHA256 string            `json:"content_sha256"`
	State         string            `json:"state"`
	TriesAfter    *int              `json:"tries_after,omitempty"`
	PINUsed       *bool             `json:"pin_used,omitempty"`
	CanVerify     bool              `json:"can_verify,omitempty"`
	PINVerified   bool              `json:"pin_verified,omitempty"`
	Device        string            `json:"device,omitempty"`
}

type Item struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Target    string    `json:"target,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Repo      string    `json:"repo,omitempty"`
	State     string    `json:"state"`
}

type outcome struct {
	pin []byte
	err error
}

type request struct {
	id         string
	created    time.Time
	expires    time.Time
	serial     string
	fpr        string
	tries      int
	desc       phonesign.Description
	ssh        *SSHLogin
	terminal   *TerminalPrompt
	payload    []byte
	content    [32]byte
	device     string
	state      string
	triesAfter *int
	pinUsed    *bool
	closeAt    time.Time
	actionID   string
	done       chan outcome

	verify      bool
	pinVerified bool
}

type Service struct {
	o Options

	mu      sync.Mutex
	reqs    map[string]*request
	changed chan struct{}
	stopped bool
}

func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Service{o: o, reqs: map[string]*request{}, changed: make(chan struct{})}
}

func (s *Service) timeout() time.Duration {
	if s.o.Timeout != nil {
		if t := s.o.Timeout(); t > 0 {
			return t
		}
	}
	return DefaultTimeout
}

func (s *Service) Changed() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changed
}

func (s *Service) notifyLocked() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *Service) record(r audit.Record) {
	if s.o.Audit != nil {
		r.Tool = auditTool
		s.o.Audit(r)
	}
}

func validSerial(s string) bool {
	if s == "" || len(s) > maxSerial {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

func contentHash(d phonesign.Description, payload []byte) ([32]byte, error) {
	b, err := json.Marshal(struct {
		Repo    string            `json:"repo"`
		Session string            `json:"session"`
		Host    string            `json:"host"`
		Start   int               `json:"start"`
		Entries []phonesign.Entry `json:"entries"`
		Payload []byte            `json:"payload"`
	}{d.Ctx.Repo, d.Ctx.Session, d.Ctx.Host, d.Start, d.Entries, payload})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(append([]byte("gatekeeper pin content v1\x00"), b...)), nil
}

func newID() (string, error) {
	b := make([]byte, idBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func notApplicable(why string) error { return fmt.Errorf("%w: %s", ErrNotApplicable, why) }

func (s *Service) Unlock(ctx context.Context, call Call) ([]byte, string, error) {
	if s.o.Reachable == nil || !s.o.Reachable() || s.o.Keys == nil || s.o.Tries == nil || s.o.Describe == nil || s.o.Key == nil {
		return nil, "", notApplicable("no device can take it")
	}
	keys, err := s.o.Keys(ctx, call.KeyArg)
	if err != nil {
		return nil, "", notApplicable("looking up the card keys: " + err.Error())
	}
	if len(keys) == 0 {
		return nil, "", notApplicable("the key is not one of signing.card_keys")
	}
	tries, err := s.checkCard(ctx, call.Serial)
	if err != nil {
		return nil, "", err
	}
	desc, err := s.o.Describe(ctx, phonesign.Call{KeyArg: call.KeyArg, Payload: call.Payload, Ctx: call.Ctx, Batch: call.Batch, Index: call.Index})
	if err != nil {
		return nil, "", notApplicable(err.Error())
	}
	content, err := contentHash(desc, call.Payload)
	if err != nil {
		return nil, "", err
	}
	name := actions.NameFor(desc.Ctx.Repo, "commit")
	return s.ask(ctx, &request{
		serial: call.Serial, fpr: strings.ToUpper(hex.EncodeToString(keys[0].Fingerprint)), tries: tries,
		desc: desc, payload: bytes.Clone(call.Payload), content: content,
	}, name)
}

func (s *Service) checkCard(ctx context.Context, serial string) (int, error) {
	if !validSerial(serial) {
		return 0, notApplicable("the card serial is unknown")
	}
	tries, err := s.o.Tries(ctx, serial)
	if err != nil {
		return 0, notApplicable("reading the PIN tries: " + err.Error())
	}
	if tries < MinTries {
		s.record(audit.Record{Decision: "refused", Error: "too few PIN tries left", Facts: map[string]string{"serial": serial, "tries_left": strconv.Itoa(tries)}})
		return 0, notApplicable(fmt.Sprintf("the card has %d PIN tries left; the phone asks only with at least %d", tries, MinTries))
	}
	return tries, nil
}

func (s *Service) ask(ctx context.Context, r *request, name string) ([]byte, string, error) {
	if err := s.open(r, name); err != nil {
		return nil, "", err
	}
	if s.o.Wake != nil {
		s.o.Wake()
	}
	t := time.NewTimer(max(r.expires.Sub(s.o.Now()), 0))
	defer t.Stop()
	select {
	case out := <-r.done:
		return out.pin, r.id, out.err
	case <-t.C:
		s.finishWaiting(r, ErrTimeout, actions.Expired)
	case <-ctx.Done():
		s.finishWaiting(r, ctx.Err(), actions.Canceled)
	}
	out := <-r.done
	return out.pin, r.id, out.err
}

func (s *Service) open(n *request, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return ErrStopped
	}
	now := s.o.Now()
	s.sweepLocked(now)
	open := 0
	for _, r := range s.reqs {
		if r.state == StateWaiting {
			open++
		}
		if r.serial == n.serial && (r.state == StateWaiting || r.state == StateDelivered) {
			return ErrBusy
		}
	}
	if open >= MaxOpen {
		return notApplicable("too many PIN requests wait on the phone")
	}
	id, err := newID()
	if err != nil {
		return err
	}
	n.id, n.created, n.expires = id, now, now.Add(s.timeout()).Truncate(time.Second)
	n.state, n.done = StateWaiting, make(chan outcome, 1)
	if s.o.Actions != nil {
		a, _, err := s.o.Actions.Raise(actions.Request{Kind: actions.PINUnlock, Name: name, DedupKey: "pin_unlock:" + id, TTL: s.timeout()})
		if err != nil {
			slog.Warn("raising the PIN unlock action failed", "error", err)
		} else {
			n.actionID = a.ID
		}
	}
	s.reqs[id] = n
	facts := map[string]string{"request_id": id, "kind": n.kind(), "serial": n.serial, "fingerprint": n.fpr, "tries_left": strconv.Itoa(n.tries)}
	if len(n.desc.Entries) > 0 && n.desc.Entries[0].Kind == phonesign.KindTag {
		facts["kind"] = phonesign.KindTag
	}
	switch {
	case n.terminal != nil:
		facts["program"], facts["caller"], facts["repo"] = n.terminal.Program, n.terminal.Caller, n.terminal.Directory
	case n.ssh != nil:
		facts["target"], facts["caller"], facts["host_key"] = n.ssh.Target(), n.ssh.Caller, n.ssh.HostKey
	default:
		facts["repo"], facts["caller"] = n.desc.Ctx.Repo, n.desc.Ctx.Session
	}
	s.record(audit.Record{Decision: "requested", Facts: facts})
	s.notifyLocked()
	return nil
}

func (r *request) kind() string {
	if r.terminal != nil {
		return KindTerminal
	}
	if r.ssh != nil {
		return KindSSH
	}
	return KindCommit
}

func (r *request) target() string {
	if r.terminal != nil {
		return r.terminal.Program
	}
	if r.ssh != nil {
		return r.ssh.Target()
	}
	return ""
}

func (s *Service) sweepLocked(now time.Time) {
	for id, r := range s.reqs {
		if r.state != StateWaiting && !now.Before(r.closeAt) {
			delete(s.reqs, id)
		}
	}
}

func (s *Service) endLocked(r *request, state string, pin []byte, err error, o actions.Outcome) {
	r.state = state
	r.closeAt = s.o.Now().Add(ResultHold)
	r.done <- outcome{pin: pin, err: err}
	if r.actionID != "" && s.o.Actions != nil {
		s.o.Actions.Close(r.actionID, o)
	}
	s.notifyLocked()
}

func (s *Service) finishWaiting(r *request, err error, o actions.Outcome) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reqs[r.id] != r || r.state != StateWaiting {
		return
	}
	s.record(audit.Record{Decision: string(o), Channel: deviceChannel(r.device), Error: err.Error(), Facts: map[string]string{"request_id": r.id}})
	state := StateFailed
	if errors.Is(err, ErrRefused) || errors.Is(err, context.Canceled) {
		state = StateClosed
	}
	s.endLocked(r, state, nil, err, o)
}

func deviceChannel(d string) string {
	if d == "" {
		return ""
	}
	return channelPrefix + d
}

func (s *Service) Pending() []Item {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(s.o.Now())
	out := make([]Item, 0, len(s.reqs))
	for _, r := range s.reqs {
		exp := r.expires
		if r.state != StateWaiting {
			exp = r.closeAt
		}
		out = append(out, Item{ID: r.id, Kind: r.kind(), Target: r.target(), CreatedAt: r.created, ExpiresAt: exp, Repo: r.desc.Ctx.Repo, State: r.state})
	}
	return out
}

func (s *Service) viewLocked(r *request) View {
	return View{
		ID: r.id, Kind: r.kind(), SSH: r.ssh, Terminal: r.terminal, CreatedAt: r.created, ExpiresAt: r.expires, Repo: r.desc.Ctx.Repo, Session: r.desc.Ctx.Session, Host: r.desc.Ctx.Host,
		Serial: r.serial, Fingerprint: r.fpr, TriesLeft: r.tries, Start: r.desc.Start, Entries: r.desc.Entries, Payload: r.payload,
		ContentSHA256: hex.EncodeToString(r.content[:]), State: r.state, TriesAfter: r.triesAfter, PINUsed: r.pinUsed, CanVerify: r.terminal != nil, PINVerified: r.pinVerified, Device: r.device,
	}
}

func (s *Service) Get(id, device string) (View, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(s.o.Now())
	r := s.reqs[id]
	if r == nil {
		return View{}, ErrUnknown
	}
	if r.device != "" && r.device != device {
		return View{}, ErrOtherDevice
	}
	return s.viewLocked(r), nil
}

func (s *Service) VerifyWanted(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reqs[id]
	return r != nil && r.state == StateDelivered && r.verify
}

func (s *Service) Verified(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.reqs[id]; r != nil && r.state == StateDelivered {
		r.pinVerified = true
	}
}

func (s *Service) Submit(id, device string, confirmed bool, enc, ct []byte, verify bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reqs[id]
	rec := audit.Record{Channel: deviceChannel(device), Facts: map[string]string{"request_id": id}}
	switch {
	case r == nil:
		return ErrUnknown
	case r.device != "" && r.device != device:
		rec.Decision, rec.Error = "refused", ErrOtherDevice.Error()
		s.record(rec)
		return ErrOtherDevice
	case r.state != StateWaiting:
		rec.Decision, rec.Error = "refused", ErrAnswered.Error()
		s.record(rec)
		return ErrAnswered
	case !confirmed:
		rec.Decision, rec.Error = "refused", ErrNotConfirmed.Error()
		s.record(rec)
		return ErrNotConfirmed
	case !s.o.Now().Before(r.expires):
		return ErrUnknown
	}
	r.device = device
	key, err := s.o.Key()
	if err != nil {
		return err
	}
	pin, err := Open(key, enc, ct, BindInfo(r.id, r.serial, r.fpr, r.content[:], device, r.expires))
	if err != nil {
		rec.Decision, rec.Error = "refused", ErrBadSeal.Error()
		s.record(rec)
		s.endLocked(r, StateFailed, nil, ErrBadSeal, actions.Canceled)
		return ErrBadSeal
	}
	r.verify = verify && r.terminal != nil
	rec.Decision = "delivered"
	s.record(rec)
	s.endLocked(r, StateDelivered, pin, nil, actions.Done)
	return nil
}

func (s *Service) Refuse(id, device, reason string) error {
	if len(reason) > maxReason {
		reason = reason[:maxReason]
	}
	s.mu.Lock()
	r := s.reqs[id]
	switch {
	case r == nil || r.state != StateWaiting:
		s.mu.Unlock()
		return ErrUnknown
	case r.device != "" && r.device != device:
		s.mu.Unlock()
		return ErrOtherDevice
	}
	r.device = device
	s.mu.Unlock()
	err := ErrRefused
	if reason != "" {
		err = fmt.Errorf("%w: %s", ErrRefused, reason)
	}
	s.finishWaiting(r, err, actions.Canceled)
	return nil
}

func (s *Service) Report(id, state string, used bool, triesAfter int) {
	switch state {
	case StateUnlocked, StateWrongPIN, StateFailed:
	default:
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reqs[id]
	if r == nil || r.state != StateDelivered {
		return
	}
	r.state = state
	r.pinUsed = &used
	decision := state
	facts := map[string]string{"request_id": id, "pin_used": strconv.FormatBool(used)}
	if triesAfter >= 0 {
		t := triesAfter
		r.triesAfter = &t
		facts["tries_left"] = strconv.Itoa(t)
	}
	r.closeAt = s.o.Now().Add(ResultHold)
	s.record(audit.Record{Decision: decision, Channel: deviceChannel(r.device), Facts: facts})
	s.notifyLocked()
}

func (s *Service) PublicKey() ([]byte, error) {
	if s.o.Key == nil {
		return nil, ErrNotApplicable
	}
	k, err := s.o.Key()
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

func (s *Service) RotateKey() ([]byte, error) {
	if s.o.Rotate == nil {
		return nil, ErrNotApplicable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.o.Rotate()
	if err != nil {
		s.record(audit.Record{Decision: "refused", Error: "rotating the sealing key failed"})
		return nil, err
	}
	pub := k.PublicKey().Bytes()
	sum := sha256.Sum256(pub)
	s.record(audit.Record{Decision: "key_rotated", Facts: map[string]string{"key_sha256": hex.EncodeToString(sum[:])}})
	s.notifyLocked()
	return pub, nil
}

func (s *Service) Stop() {
	s.mu.Lock()
	s.stopped = true
	var hit []*request
	for _, r := range s.reqs {
		if r.state == StateWaiting {
			hit = append(hit, r)
		}
	}
	s.mu.Unlock()
	for _, r := range hit {
		s.finishWaiting(r, ErrStopped, actions.Canceled)
	}
}
