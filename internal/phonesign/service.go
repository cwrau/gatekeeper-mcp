package phonesign

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/pgpsig"
)

const (
	MaxPayload     = 40 << 10
	MaxBatch       = 50
	MaxOpen        = 2
	MaxFiles       = 100
	DefaultTimeout = 5 * time.Minute
	idBytes        = 6
	maxReason      = 200
	auditTool      = "phone_sign"
	channelPrefix  = "device:"
)

var (
	ErrNotApplicable = errors.New("phone signing does not apply to this signature")
	ErrUnknown       = errors.New("unknown or finished signing request")
	ErrNotCurrent    = errors.New("no signature is waiting for that entry")
	ErrNotConfirmed  = errors.New("the first signature of a request needs the confirmation key")
	ErrOtherDevice   = errors.New("another device answers this signing request")
	ErrUnknownKey    = errors.New("the card key is not allowed for this request")
	ErrRefused       = errors.New("the signature was refused on the phone")
	ErrTimeout       = errors.New("the phone did not sign in time")
	ErrRevoked       = errors.New("the device answering the signing request was revoked")
	ErrTooMany       = errors.New("too many signing requests wait on the phone")
	ErrClosed        = errors.New("the signing request was closed")
	ErrStopped       = errors.New("phone signing is shut down")
)

type ActionRaiser interface {
	Raise(actions.Request) (actions.Action, bool, error)
	Close(id string, o actions.Outcome) bool
}

type Options struct {
	Keys      func(ctx context.Context, keyArg string) ([]pgpsig.Key, error)
	Verify    func(ctx context.Context, armor string, payload []byte) error
	Reachable func() bool
	Wake      func()
	Actions   ActionRaiser
	Audit     func(audit.Record)
	Timeout   func() time.Duration
	Now       func() time.Time
}

type Context struct {
	Repo      string
	Session   string
	Host      string
	ChangesOf func(ctx context.Context, from, to string) (Changes, error)
}

type Call struct {
	KeyArg  string
	Payload []byte
	Ctx     Context
	Batch   *Batch
	Index   int
}

type Result struct {
	Armor     string
	Status    string
	Device    string
	RequestID string
}

type Answer struct {
	ID        string
	Device    string
	Confirmed bool
	Index     int
	Key       string
	Signature []byte
	Counter   int
}

type KeyView struct {
	Fingerprint string `json:"fingerprint"`
	PublicKey   []byte `json:"public_key"`
}

type CurrentView struct {
	Index   int    `json:"index"`
	Payload []byte `json:"payload"`
}

type View struct {
	ID        string       `json:"id"`
	CreatedAt time.Time    `json:"created_at"`
	ExpiresAt time.Time    `json:"expires_at"`
	SignedAt  int64        `json:"signed_at"`
	Repo      string       `json:"repo,omitempty"`
	Session   string       `json:"session,omitempty"`
	Host      string       `json:"host,omitempty"`
	Keys      []KeyView    `json:"keys"`
	Start     int          `json:"start"`
	Entries   []Entry      `json:"entries"`
	Current   *CurrentView `json:"current,omitempty"`
	Accepted  bool         `json:"accepted"`
	Signed    int          `json:"signed"`
	Device    string       `json:"device,omitempty"`
}

type Item struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Repo      string    `json:"repo,omitempty"`
	Waiting   bool      `json:"waiting"`
}

type outcomeMsg struct {
	res Result
	err error
}

type current struct {
	index   int
	payload []byte
	done    chan outcomeMsg
}

type request struct {
	id        string
	created   time.Time
	expires   time.Time
	keys      []pgpsig.Key
	ctx       Context
	start     int
	entries   []Entry
	cur       *current
	accepted  bool
	device    string
	signed    int
	actionID  string
	batch     *Batch
	answering bool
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

type Batch struct {
	s       *Service
	ctx     Context
	entries []Entry
	signed  map[int]string
	req     *request
	closed  bool
}

func validEntry(e Entry, i int) error {
	if !objectID(e.Tree) || e.Author == "" || strings.ContainsRune(e.Author, '\n') {
		return fmt.Errorf("entry %d: invalid tree or author", i)
	}
	for _, p := range e.Parents {
		switch {
		case p.Entry != nil && p.SHA != "":
			return fmt.Errorf("entry %d: a parent is either a commit or an entry", i)
		case p.Entry != nil && (*p.Entry < 0 || *p.Entry >= i):
			return fmt.Errorf("entry %d: a parent entry must come earlier", i)
		case p.Entry == nil && !objectID(p.SHA):
			return fmt.Errorf("entry %d: invalid parent", i)
		}
	}
	return nil
}

func (c Context) changes(ctx context.Context, from, to string) (*Changes, error) {
	if c.ChangesOf == nil {
		return nil, nil
	}
	ch, err := c.ChangesOf(ctx, from, to)
	if err != nil {
		return nil, fmt.Errorf("listing the changed files: %w", err)
	}
	if len(ch.Files) > MaxFiles {
		ch.Files = ch.Files[:MaxFiles]
	}
	if ch.Files == nil {
		ch.Files = []FileChange{}
	}
	return &ch, nil
}

func (s *Service) NewBatch(ctx context.Context, c Context, entries []Entry) (*Batch, error) {
	if len(entries) == 0 || len(entries) > MaxBatch {
		return nil, fmt.Errorf("a batch has 1 to %d entries", MaxBatch)
	}
	out := make([]Entry, len(entries))
	for i, e := range entries {
		if err := validEntry(e, i); err != nil {
			return nil, err
		}
		from := ""
		if len(e.Parents) > 0 {
			from = e.Parents[0].SHA
			if p := e.Parents[0].Entry; p != nil {
				from = entries[*p].Tree
			}
		}
		ch, err := c.changes(ctx, from, e.Tree)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		e.Changes = ch
		out[i] = e
	}
	return &Batch{s: s, ctx: c, entries: out, signed: map[int]string{}}, nil
}

func (b *Batch) Done(index int, id string) {
	b.s.mu.Lock()
	defer b.s.mu.Unlock()
	if index >= 0 && index < len(b.entries) {
		b.signed[index] = id
	}
}

func (b *Batch) Close() {
	s := b.s
	s.mu.Lock()
	defer s.mu.Unlock()
	b.closed = true
	if r := b.req; r != nil && s.reqs[r.id] == r {
		s.finishLocked(r, ErrClosed, actions.Done)
	}
}

func newID() (string, error) {
	b := make([]byte, idBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func entryOf(c Commit) Entry {
	ps := make([]Parent, len(c.Parents))
	for i, p := range c.Parents {
		ps[i] = Parent{SHA: p}
	}
	return Entry{Tree: c.Tree, Parents: ps, Author: c.Author, Message: c.Message}
}

func (b *Batch) remainingLocked(from int) []Entry {
	out := make([]Entry, 0, len(b.entries)-from)
	for _, e := range b.entries[from:] {
		ps := make([]Parent, len(e.Parents))
		for i, p := range e.Parents {
			ps[i] = p
			if p.Entry != nil && *p.Entry < from {
				ps[i] = Parent{SHA: b.signed[*p.Entry]}
			}
		}
		e.Parents = ps
		out = append(out, e)
	}
	return out
}

type Description struct {
	Ctx     Context
	Start   int
	Entries []Entry
}

func (s *Service) Describe(ctx context.Context, call Call) (Description, error) {
	if len(call.Payload) > MaxPayload {
		return Description{}, fmt.Errorf("the commit has %d bytes, the phone shows at most %d", len(call.Payload), MaxPayload)
	}
	c, single, err := ParsePayload(call.Payload)
	if err != nil {
		return Description{}, err
	}
	if single.Kind == KindTag {
		if call.Batch != nil {
			return Description{}, errors.New("a tag cannot be part of a batch")
		}
		return Description{Ctx: call.Ctx, Entries: []Entry{single}}, nil
	}
	if b := call.Batch; b != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if b.closed || call.Index < 0 || call.Index >= len(b.entries) {
			return Description{}, ErrClosed
		}
		if err := b.entries[call.Index].Match(c, b.signed); err != nil {
			return Description{}, fmt.Errorf("re-signed commit %d: %w", call.Index+1, err)
		}
		return Description{Ctx: b.ctx, Start: call.Index, Entries: b.remainingLocked(call.Index)}, nil
	}
	from := ""
	if len(c.Parents) > 0 {
		from = c.Parents[0]
	}
	if single.Changes, err = call.Ctx.changes(ctx, from, c.Tree); err != nil {
		return Description{}, err
	}
	return Description{Ctx: call.Ctx, Entries: []Entry{single}}, nil
}

func (s *Service) Sign(ctx context.Context, call Call) (Result, error) {
	if s.o.Reachable == nil || !s.o.Reachable() || s.o.Keys == nil {
		return Result{}, fmt.Errorf("%w: no device can take it", ErrNotApplicable)
	}
	keys, err := s.o.Keys(ctx, call.KeyArg)
	if err != nil {
		return Result{}, fmt.Errorf("looking up the card keys: %w", err)
	}
	if len(keys) == 0 {
		return Result{}, fmt.Errorf("%w: the key is not one of signing.card_keys", ErrNotApplicable)
	}
	if len(call.Payload) > MaxPayload {
		return Result{}, fmt.Errorf("the commit has %d bytes, the phone shows at most %d", len(call.Payload), MaxPayload)
	}
	c, single, err := ParsePayload(call.Payload)
	if err != nil {
		return Result{}, err
	}
	if single.Kind == KindTag && call.Batch != nil {
		return Result{}, errors.New("a tag cannot be part of a batch")
	}
	if call.Batch == nil && single.Kind == "" {
		from := ""
		if len(c.Parents) > 0 {
			from = c.Parents[0]
		}
		if single.Changes, err = call.Ctx.changes(ctx, from, c.Tree); err != nil {
			return Result{}, err
		}
	}
	s.mu.Lock()
	cur, r, err := s.enqueueLocked(call, c, single, keys)
	s.mu.Unlock()
	if err != nil {
		return Result{}, err
	}
	if s.o.Wake != nil {
		s.o.Wake()
	}
	t := time.NewTimer(s.timeout())
	defer t.Stop()
	select {
	case out := <-cur.done:
		return out.res, out.err
	case <-t.C:
		s.fail(r, cur, ErrTimeout, actions.Expired)
	case <-ctx.Done():
		s.fail(r, cur, ctx.Err(), actions.Canceled)
	}
	out := <-cur.done
	return out.res, out.err
}

func kindOf(e Entry) string {
	if e.Kind == KindTag {
		return KindTag
	}
	return "commit"
}

func (s *Service) enqueueLocked(call Call, c Commit, single Entry, keys []pgpsig.Key) (*current, *request, error) {
	if s.stopped {
		return nil, nil, ErrStopped
	}
	now := s.o.Now()
	cur := &current{index: call.Index, payload: bytes.Clone(call.Payload), done: make(chan outcomeMsg, 1)}
	b := call.Batch
	if b != nil {
		if b.closed || call.Index < 0 || call.Index >= len(b.entries) {
			return nil, nil, ErrClosed
		}
		if err := b.entries[call.Index].Match(c, b.signed); err != nil {
			return nil, nil, fmt.Errorf("re-signed commit %d: %w", call.Index+1, err)
		}
		if r := b.req; r != nil && s.reqs[r.id] == r && r.accepted {
			if r.cur != nil {
				return nil, nil, errors.New("the batch already waits for a signature")
			}
			r.cur, r.expires = cur, now.Add(s.timeout())
			s.notifyLocked()
			return cur, r, nil
		}
	}
	if len(s.reqs) >= MaxOpen {
		return nil, nil, ErrTooMany
	}
	id, err := newID()
	if err != nil {
		return nil, nil, err
	}
	r := &request{id: id, created: now, expires: now.Add(s.timeout()), keys: keys, ctx: call.Ctx, cur: cur, batch: b}
	if b != nil {
		r.ctx, r.start, r.entries = b.ctx, call.Index, b.remainingLocked(call.Index)
		b.req = r
	} else {
		cur.index = 0
		r.entries = []Entry{single}
	}
	if s.o.Actions != nil {
		a, _, err := s.o.Actions.Raise(actions.Request{Kind: actions.PhoneSign, Name: actions.NameFor(r.ctx.Repo, "commit"), DedupKey: "phone_sign:" + id, TTL: s.timeout()})
		if err != nil {
			slog.Warn("raising the phone signing action failed", "error", err)
		} else {
			r.actionID = a.ID
		}
	}
	s.reqs[id] = r
	s.record(audit.Record{Decision: "requested", Facts: map[string]string{"request_id": id, "kind": kindOf(single), "repo": r.ctx.Repo, "caller": r.ctx.Session}})
	s.notifyLocked()
	return cur, r, nil
}

func (s *Service) finishLocked(r *request, err error, o actions.Outcome) {
	if r.cur != nil {
		r.cur.done <- outcomeMsg{err: err}
		r.cur = nil
	}
	delete(s.reqs, r.id)
	if r.batch != nil && r.batch.req == r {
		r.batch.req = nil
		if !errors.Is(err, ErrClosed) {
			r.batch.closed = true
		}
	}
	if r.actionID != "" && s.o.Actions != nil {
		s.o.Actions.Close(r.actionID, o)
	}
	s.notifyLocked()
}

func (s *Service) fail(r *request, cur *current, err error, o actions.Outcome) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reqs[r.id] != r || r.cur != cur {
		return
	}
	s.record(audit.Record{Decision: string(o), Channel: deviceChannel(r.device), Error: err.Error(), Facts: map[string]string{"request_id": r.id, "index": strconv.Itoa(cur.index)}})
	s.finishLocked(r, err, o)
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
	out := make([]Item, 0, len(s.reqs))
	for _, r := range s.reqs {
		out = append(out, Item{ID: r.id, CreatedAt: r.created, ExpiresAt: r.expires, Repo: r.ctx.Repo, Waiting: r.cur != nil})
	}
	return out
}

func (s *Service) Get(id string) (View, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.reqs[id]
	if !ok {
		return View{}, ErrUnknown
	}
	v := View{
		ID: r.id, CreatedAt: r.created, ExpiresAt: r.expires, SignedAt: r.created.Unix(),
		Repo: r.ctx.Repo, Session: r.ctx.Session, Host: r.ctx.Host,
		Start: r.start, Entries: r.entries, Accepted: r.accepted, Signed: r.signed, Device: r.device,
	}
	for _, k := range r.keys {
		v.Keys = append(v.Keys, KeyView{Fingerprint: strings.ToUpper(hex.EncodeToString(k.Fingerprint)), PublicKey: bytes.Clone(k.Public)})
	}
	if r.cur != nil {
		v.Current = &CurrentView{Index: r.cur.index, Payload: bytes.Clone(r.cur.payload)}
	}
	return v, nil
}

func (s *Service) keyFor(r *request, fpr string) (pgpsig.Key, bool) {
	want, err := hex.DecodeString(fpr)
	if err != nil {
		return pgpsig.Key{}, false
	}
	for _, k := range r.keys {
		if bytes.Equal(k.Fingerprint, want) {
			return k, true
		}
	}
	return pgpsig.Key{}, false
}

func (s *Service) Submit(ctx context.Context, a Answer) error {
	s.mu.Lock()
	r, ok := s.reqs[a.ID]
	switch {
	case !ok:
		s.mu.Unlock()
		return ErrUnknown
	case r.device != "" && r.device != a.Device:
		s.mu.Unlock()
		return ErrOtherDevice
	case r.cur == nil || r.cur.index != a.Index || r.answering:
		s.mu.Unlock()
		return ErrNotCurrent
	case !r.accepted && !a.Confirmed:
		s.mu.Unlock()
		return ErrNotConfirmed
	}
	key, ok := s.keyFor(r, a.Key)
	if !ok {
		s.mu.Unlock()
		return ErrUnknownKey
	}
	cur, created := r.cur, r.created
	facts := map[string]string{"request_id": r.id, "index": strconv.Itoa(cur.index), "key": strings.ToUpper(a.Key), "card_counter": strconv.Itoa(a.Counter)}
	if r.ctx.Repo != "" {
		facts["repo"] = r.ctx.Repo
	}
	h, err := pgpsig.Hashed(key.Fingerprint, created)
	var armor string
	if err == nil {
		armor, err = pgpsig.Assemble(key, h, cur.payload, a.Signature)
	}
	if err != nil {
		s.record(audit.Record{Decision: "invalid", Channel: channelPrefix + a.Device, Error: err.Error(), Facts: facts})
		s.finishLocked(r, err, actions.Canceled)
		s.mu.Unlock()
		return err
	}
	r.answering = true
	s.mu.Unlock()

	if s.o.Verify != nil {
		err = s.o.Verify(ctx, armor, cur.payload)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	r.answering = false
	if s.reqs[r.id] != r || r.cur != cur {
		return ErrClosed
	}
	if err != nil {
		err = fmt.Errorf("the final gpg check refused the phone signature: %w", err)
		s.record(audit.Record{Decision: "invalid", Channel: channelPrefix + a.Device, Error: err.Error(), Facts: facts})
		s.finishLocked(r, err, actions.Canceled)
		return err
	}
	s.record(audit.Record{Decision: "signed", Channel: channelPrefix + a.Device, Facts: facts})
	cur.done <- outcomeMsg{res: Result{Armor: armor, Status: pgpsig.StatusLine(key.Fingerprint, created), Device: a.Device, RequestID: r.id}}
	r.cur, r.accepted, r.device = nil, true, a.Device
	r.signed++
	if r.batch == nil || cur.index == len(r.batch.entries)-1 {
		s.finishLocked(r, ErrClosed, actions.Done)
		return nil
	}
	s.notifyLocked()
	return nil
}

func (s *Service) Refuse(id, device, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.reqs[id]
	if !ok {
		return ErrUnknown
	}
	if r.device != "" && r.device != device {
		return ErrOtherDevice
	}
	if len(reason) > maxReason {
		reason = reason[:maxReason]
	}
	facts := map[string]string{"request_id": r.id}
	if reason != "" {
		facts["reason"] = reason
	}
	s.record(audit.Record{Decision: "refused", Channel: channelPrefix + device, Facts: facts})
	s.finishLocked(r, ErrRefused, actions.Canceled)
	return nil
}

func (s *Service) DeviceRevoked(device string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range maps.Clone(s.reqs) {
		if r.device == device {
			s.record(audit.Record{Decision: "revoked", Channel: channelPrefix + device, Facts: map[string]string{"request_id": r.id}})
			s.finishLocked(r, ErrRevoked, actions.Canceled)
		}
	}
}

func (s *Service) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	for _, r := range maps.Clone(s.reqs) {
		s.finishLocked(r, ErrStopped, actions.Exited)
	}
}
