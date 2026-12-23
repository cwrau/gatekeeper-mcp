package actions

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
)

type Kind string

const (
	OAuthLogin     Kind = "oauth_login"
	OAuthScope     Kind = "oauth_scope"
	OAuthRelogin   Kind = "oauth_relogin"
	OAuthClientDoc Kind = "oauth_client_doc"
	BrowserLogin   Kind = "browser_login"
	DeviceCode     Kind = "device_code"
	CardMissing    Kind = "card_missing"
	PINNeeded      Kind = "pin_needed"
	PhoneSign      Kind = "phone_sign"
	PINUnlock      Kind = "pin_unlock"
)

const (
	NotifiedCommand = "notify_command"
	NotifiedDevice  = "device"
)

type Outcome string

const (
	Done     Outcome = "done"
	Canceled Outcome = "canceled"
	Expired  Outcome = "expired"
	Replaced Outcome = "replaced"
	Exited   Outcome = "exited"
)

const (
	maxOpen           = 64
	maxClosed         = 256
	maxNotifyInFlight = 8
	maxDedupKey       = 256
	maxName           = 64
	maxHost           = 253
	maxTTL            = time.Hour
	notifyTimeout     = 30 * time.Second
	stopWait          = 5 * time.Second
)

var (
	ErrInvalid = errors.New("invalid human action request")
	ErrTooMany = errors.New("too many open human actions")
	ErrStopped = errors.New("human actions are shut down")
)

type kindSpec struct {
	name, host bool
	ttl        time.Duration
	summary    func(name, host string) string
}

var kinds = map[Kind]kindSpec{
	OAuthLogin: {name: true, ttl: 10 * time.Minute, summary: func(n, _ string) string {
		return "upstream " + n + " needs a login"
	}},
	OAuthScope: {name: true, ttl: 10 * time.Minute, summary: func(n, _ string) string {
		return "upstream " + n + " needs a login with more permissions"
	}},
	OAuthRelogin: {name: true, ttl: 10 * time.Minute, summary: func(n, _ string) string {
		return "log in again to upstream " + n
	}},
	OAuthClientDoc: {name: true, host: true, ttl: 10 * time.Minute, summary: func(n, h string) string {
		return "the login server of upstream " + n + " could not fetch gatekeeper's client document: is " + h + " reachable from the internet?"
	}},
	BrowserLogin: {name: true, host: true, ttl: 10 * time.Minute, summary: func(n, h string) string {
		return n + " needs a browser login at " + h
	}},
	DeviceCode: {name: true, host: true, ttl: 10 * time.Minute, summary: func(n, h string) string {
		return n + " needs a device login at " + h
	}},
	CardMissing: {ttl: 10 * time.Minute, summary: func(_, _ string) string {
		return "the OpenPGP card is not connected"
	}},
	PINNeeded: {ttl: 10 * time.Minute, summary: func(_, _ string) string {
		return "the OpenPGP card needs its PIN"
	}},
	PhoneSign: {name: true, ttl: 5 * time.Minute, summary: func(n, _ string) string {
		return "a signature for " + n + " waits on the phone"
	}},
	PINUnlock: {name: true, ttl: 5 * time.Minute, summary: func(n, _ string) string {
		return "the OpenPGP card needs its PIN for " + n + ": enter it in the phone app"
	}},
}

type Request struct {
	Kind     Kind
	Name     string
	Host     string
	DedupKey string
	TTL      time.Duration
	Replace  bool
	Silent   bool
}

type Action struct {
	ID        string
	Kind      Kind
	Summary   string
	CreatedAt time.Time
	ExpiresAt time.Time
	Quiet     bool
	Notified  string
}

type Closed struct {
	Outcome Outcome
	Next    string
}

type closedEntry struct {
	key     string
	outcome Outcome
	at      time.Time
}

type NeededError struct {
	ID      string
	Kind    Kind
	Summary string
}

func (e *NeededError) Error() string { return e.Summary + "; the user was notified" }

func (e *NeededError) LoginAction() string {
	switch e.Kind {
	case OAuthLogin, OAuthScope, OAuthRelogin:
		return e.ID
	default:
		return ""
	}
}

func (a Action) Needed() error { return &NeededError{ID: a.ID, Kind: a.Kind, Summary: a.Summary} }

type Log interface {
	PutAction(approval.ActionView)
	DoneAction(id, outcome string)
}

type entry struct {
	Action
	key    string
	stop   func()
	silent bool
	done   chan struct{}
}

type Registry struct {
	log      Log
	notifier approval.Notifier
	url      func(id string) string
	toDevice func(Kind) bool
	now      func() time.Time
	after    func(time.Duration, func()) func()

	mu          sync.Mutex
	byID        map[string]*entry
	byKey       map[string]*entry
	notified    map[string]time.Time
	closed      map[string]closedEntry
	closedOrder []string
	stopped     bool
	sem         chan struct{}
	wg          sync.WaitGroup
	ctx         context.Context
	cancel      context.CancelFunc
}

func New(log Log, n approval.Notifier, url func(id string) string) *Registry {
	ctx, cancel := context.WithCancel(context.Background())
	return &Registry{
		log: log, notifier: n, url: url, now: time.Now, after: afterFunc,
		byID: map[string]*entry{}, byKey: map[string]*entry{},
		notified: map[string]time.Time{}, closed: map[string]closedEntry{},
		sem: make(chan struct{}, maxNotifyInFlight), ctx: ctx, cancel: cancel,
	}
}

func (r *Registry) RouteToDevices(f func(Kind) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.toDevice = f
}

func afterFunc(d time.Duration, f func()) func() {
	t := time.AfterFunc(d, f)
	return func() { t.Stop() }
}

func NameFor(s, fallback string) string {
	if validName(s) {
		return s
	}
	s = strings.TrimRight(s, "/")
	name := []byte{}
	for _, r := range s[strings.LastIndexByte(s, '/')+1:] {
		if len(name) == maxName {
			break
		}
		if r < utf8.RuneSelf && validName(string(r)) {
			name = utf8.AppendRune(name, r)
		} else {
			name = append(name, '-')
		}
	}
	if len(name) == 0 {
		return fallback
	}
	return string(name)
}

func validName(s string) bool {
	if s == "" || len(s) > maxName || s[0] == '/' || s[len(s)-1] == '/' || strings.Contains(s, "//") {
		return false
	}
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '_', c == '-', c == '@', c == '+', c == '/':
		default:
			return false
		}
	}
	return true
}

func validHost(s string) bool {
	if s == "" || len(s) > maxHost {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func (req Request) check() (kindSpec, time.Duration, error) {
	spec, ok := kinds[req.Kind]
	if !ok {
		return kindSpec{}, 0, fmt.Errorf("%w: unknown kind %q", ErrInvalid, req.Kind)
	}
	if req.DedupKey == "" || len(req.DedupKey) > maxDedupKey {
		return kindSpec{}, 0, fmt.Errorf("%w: dedup key must have 1 to %d bytes", ErrInvalid, maxDedupKey)
	}
	if spec.name != validName(req.Name) || (!spec.name && req.Name != "") {
		return kindSpec{}, 0, fmt.Errorf("%w: bad or unexpected name for %s", ErrInvalid, req.Kind)
	}
	if spec.host != validHost(req.Host) || (!spec.host && req.Host != "") {
		return kindSpec{}, 0, fmt.Errorf("%w: bad or unexpected host for %s", ErrInvalid, req.Kind)
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = spec.ttl
	}
	if ttl < 0 || ttl > maxTTL {
		return kindSpec{}, 0, fmt.Errorf("%w: ttl must be at most %s", ErrInvalid, maxTTL)
	}
	return spec, ttl, nil
}

func newID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (r *Registry) Raise(req Request) (Action, bool, error) {
	req.Host = strings.ToLower(req.Host)
	spec, ttl, err := req.check()
	if err != nil {
		return Action{}, false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return Action{}, false, ErrStopped
	}
	now := r.now()
	if old := r.byKey[req.DedupKey]; old != nil {
		switch {
		case !now.Before(old.ExpiresAt):
			r.closeLocked(old, Expired)
		case req.Replace:
			r.closeLocked(old, Replaced)
		default:
			if old.silent && !req.Silent {
				old.silent = false
				r.notified[old.key] = old.ExpiresAt
				old.Notified = r.notifyLocked(old.Action)
			}
			return old.Action, false, nil
		}
	}
	if len(r.byID) >= maxOpen {
		return Action{}, false, ErrTooMany
	}
	r.pruneNotifiedLocked(now)
	e := &entry{key: req.DedupKey, silent: req.Silent, done: make(chan struct{})}
	e.Action = Action{ID: newID(), Kind: req.Kind, Summary: spec.summary(req.Name, req.Host), CreatedAt: now, ExpiresAt: now.Add(ttl)}
	e.Quiet = now.Before(r.notified[e.key])
	id := e.ID
	e.stop = r.after(ttl, func() { r.expire(id) })
	r.byID[e.ID] = e
	r.byKey[e.key] = e
	r.log.PutAction(approval.ActionView{
		ID: e.ID, Kind: string(e.Kind), Summary: e.Summary, CreatedAt: e.CreatedAt, ExpiresAt: e.ExpiresAt,
	})
	if !e.Quiet && !e.silent {
		r.notified[e.key] = e.ExpiresAt
		e.Notified = r.notifyLocked(e.Action)
	}
	slog.Info("human action raised", "action_id", e.ID, "kind", e.Kind, "summary", e.Summary, "quiet", e.Quiet, "notified", e.Notified)
	return e.Action, true, nil
}

func (r *Registry) pruneNotifiedLocked(now time.Time) {
	for k, until := range r.notified {
		if !now.Before(until) {
			delete(r.notified, k)
		}
	}
}

func (r *Registry) pruneClosedLocked(now time.Time) {
	n := 0
	for n < len(r.closedOrder) {
		c, ok := r.closed[r.closedOrder[n]]
		if ok && len(r.closedOrder)-n <= maxClosed && now.Before(c.at.Add(maxTTL)) {
			break
		}
		delete(r.closed, r.closedOrder[n])
		n++
	}
	r.closedOrder = r.closedOrder[n:]
}

func (r *Registry) notifyLocked(a Action) string {
	if r.toDevice != nil && r.toDevice(a.Kind) {
		return NotifiedDevice
	}
	if r.notifier == nil {
		return ""
	}
	select {
	case r.sem <- struct{}{}:
	default:
		slog.Warn("human action notification dropped: too many in flight; the action stays open", "action_id", a.ID)
		return ""
	}
	n := approval.Notification{Kind: "action", Action: string(a.Kind), ID: a.ID, Summary: a.Summary}
	if r.url != nil {
		n.URL = r.url(a.ID)
	}
	r.wg.Add(1)
	go r.notify(n)
	return NotifiedCommand
}

func (r *Registry) notify(n approval.Notification) {
	defer r.wg.Done()
	defer func() { <-r.sem }()
	defer func() {
		if p := recover(); p != nil {
			slog.Error("human action notifier panicked", "action_id", n.ID, "panic_type", fmt.Sprintf("%T", p))
		}
	}()
	ctx, cancel := context.WithTimeout(r.ctx, notifyTimeout)
	defer cancel()
	if err := r.notifier.Notify(ctx, n); err != nil {
		slog.Warn("human action notification failed", "action_id", n.ID, "error", err)
	}
}

func (r *Registry) expire(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.byID[id]; e != nil {
		r.closeLocked(e, Expired)
	}
}

func (r *Registry) closeLocked(e *entry, o Outcome) {
	e.stop()
	delete(r.byID, e.ID)
	if r.byKey[e.key] == e {
		delete(r.byKey, e.key)
	}
	if o == Done || o == Canceled {
		delete(r.notified, e.key)
	}
	now := r.now()
	r.closed[e.ID] = closedEntry{key: e.key, outcome: o, at: now}
	r.closedOrder = append(r.closedOrder, e.ID)
	r.pruneClosedLocked(now)
	r.log.DoneAction(e.ID, string(o))
	close(e.done)
	slog.Info("human action closed", "action_id", e.ID, "kind", e.Kind, "outcome", o)
}

func (r *Registry) Close(id string, o Outcome) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.byID[id]
	if e == nil {
		return false
	}
	r.closeLocked(e, o)
	return true
}

func (r *Registry) Wait(ctx context.Context, id string) (Outcome, error) {
	r.mu.Lock()
	e := r.byID[id]
	r.mu.Unlock()
	if e != nil {
		select {
		case <-e.done:
		case <-ctx.Done():
			return "", ctx.Err()
		case <-r.ctx.Done():
			return "", ErrStopped
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.closed[id]; ok {
		return c.outcome, nil
	}
	return Expired, nil
}

func (r *Registry) Lookup(id string) (Action, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.byID[id]
	if e == nil || !r.now().Before(e.ExpiresAt) {
		return Action{}, false
	}
	return e.Action, true
}

func (r *Registry) Closed(id string) (Closed, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.pruneClosedLocked(now)
	c, ok := r.closed[id]
	if !ok {
		return Closed{}, false
	}
	out := Closed{Outcome: c.outcome}
	if cur := r.byKey[c.key]; cur != nil && now.Before(cur.ExpiresAt) {
		out.Next = cur.ID
	}
	return out, true
}

func (r *Registry) Open() []Action {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	out := make([]Action, 0, len(r.byID))
	for _, e := range r.byID {
		if now.Before(e.ExpiresAt) {
			out = append(out, e.Action)
		}
	}
	return out
}

func (r *Registry) Stop() error {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return nil
	}
	r.stopped = true
	for _, e := range r.byID {
		e.stop()
	}
	r.mu.Unlock()
	r.cancel()
	done := make(chan struct{})
	go func() { r.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-time.After(stopWait):
		return fmt.Errorf("human action notifiers still running after %s", stopWait)
	}
}
