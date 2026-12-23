package approval

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// DefaultTimeout replaces a zero or negative timeout passed to NewManager, so
// a misconfiguration can never produce instantly expired approvals.
const DefaultTimeout = 10 * time.Minute

const (
	notifyTimeout = 30 * time.Second
	// maxNotifyInFlight bounds concurrent notifier calls; beyond it a notification
	// is dropped (and logged) while the approval stays pending and listed.
	maxNotifyInFlight = 8
	maxFactRunes      = 60
	maxKeyRunes       = 40
	maxSummaryRune    = 300
)

type Desc struct {
	Tool  string            `json:"tool"`
	Facts map[string]string `json:"facts"`
}

// Hash is a canonical, length-prefixed digest of the description. A nil and an
// empty Facts map hash identically; keys are sorted.
func (d Desc) Hash() string {
	keys := make([]string, 0, len(d.Facts))
	for k := range d.Facts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	buf := []byte("gatekeeper-approval-desc-v1\x00")
	put := func(s string) {
		buf = binary.BigEndian.AppendUint64(buf, uint64(len(s)))
		buf = append(buf, s...)
	}
	put(d.Tool)
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(keys)))
	for _, k := range keys {
		put(k)
		put(d.Facts[k])
	}
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])
}

type Outcome int

const (
	Approved Outcome = iota
	Denied
	TimedOut
	Canceled
)

type Result struct {
	Outcome Outcome
	Channel string
	Hash    string
	// Reason is the sanitized reason given with a denial, or empty.
	Reason string
}

type View struct {
	ID        string
	SessionID string
	Desc      Desc
	ExpiresAt time.Time
	// Tier, Rule, SessionLabel and RequestedAt describe how the approval came to be; see Meta.
	Tier         int
	Rule         string
	SessionLabel string
	RequestedAt  time.Time
	Remember     any
}

var ErrNotPending = errors.New("approval not pending")

type pending struct {
	id, secret, sessionID string
	desc                  Desc
	hash                  string
	expires               time.Time
	tier                  int
	decided               bool
	registered            bool
	rule, label, reason   string
	remember              any
	requested             time.Time
	announced             bool
	seen                  bool
	outcome               Outcome
	channel               string
	done                  chan struct{}
}

type Manager struct {
	mu      sync.Mutex
	timeout time.Duration
	baseURL string
	// notifyURLTpl is approval.notify_url_template ("" = the default page URL); guarded by mu.
	notifyURLTpl string
	notifier     Notifier
	now          func() time.Time
	byID         map[string]*pending
	bySecret     map[string]*pending
	// revoked holds every session id passed to CancelSession (one entry per
	// revoked session for the process lifetime).
	revoked map[string]bool

	// events is the replay buffer (the last maxEvents events), lastID the id of the newest one.
	events []Event
	lastID uint64
	subs   map[*Stream]struct{}

	actions map[string]ActionView
	changed chan struct{}

	toDevice  func() bool
	wake      func()
	afterFunc func(time.Duration, func())

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	closed bool
	sem    chan struct{}
}

// closeWait bounds how long Close waits for running notifiers.
var closeWait = 5 * time.Second

const deviceFallback = time.Minute

// NewManager returns a Manager whose approvals expire after timeout. A timeout
// <= 0 is replaced by DefaultTimeout.
func NewManager(timeout time.Duration, baseURL string, n Notifier) *Manager {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{
		timeout: timeout, baseURL: strings.TrimRight(baseURL, "/"), notifier: n, now: time.Now,
		byID: map[string]*pending{}, bySecret: map[string]*pending{}, revoked: map[string]bool{},
		subs:    map[*Stream]struct{}{},
		actions: map[string]ActionView{}, changed: make(chan struct{}),
		afterFunc: func(d time.Duration, f func()) { time.AfterFunc(d, f) },
		lastID:    uint64(time.Now().UnixMilli()), ctx: ctx, cancel: cancel, sem: make(chan struct{}, maxNotifyInFlight),
	}
}

// cloneFacts copies facts so neither callers nor View readers share the internal map; nil becomes empty.
func cloneFacts(f map[string]string) map[string]string {
	out := make(map[string]string, len(f))
	maps.Copy(out, f)
	return out
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func NewID() string { return randHex(6) }

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

type Handle struct {
	ID string
	m  *Manager
	p  *pending
}

// Create is Reserve followed by Announce.
func (m *Manager) Create(sessionID string, tier int, desc Desc) *Handle {
	h := m.Reserve(sessionID, tier, desc)
	h.Announce()
	return h
}

// Reserve registers a pending approval without notifying anyone: it counts in
// PendingViews, can be decided and its TTL starts now. Announce sends the notification.
// For a session passed to CancelSession before, the handle is already canceled
// (channel "session-revoked") and never registered.
func (m *Manager) Reserve(sessionID string, tier int, desc Desc) *Handle {
	return m.ReserveMeta(sessionID, tier, desc, Meta{})
}

// ReserveMeta is Reserve with the metadata the admin API shows.
func (m *Manager) ReserveMeta(sessionID string, tier int, desc Desc, meta Meta) *Handle {
	desc.Facts = cloneFacts(desc.Facts)
	if meta.ID == "" {
		meta.ID = NewID()
	}
	p := &pending{
		id: meta.ID, secret: newUUID(), sessionID: sessionID, desc: desc, hash: desc.Hash(), tier: tier,
		rule: meta.Rule, label: meta.SessionLabel, remember: meta.Remember, done: make(chan struct{}),
	}
	m.mu.Lock()
	now := m.now()
	p.expires = now.Add(m.timeout)
	p.requested = now
	if m.revoked[sessionID] {
		m.finishLocked(p, Canceled, revokedChannel, "")
		m.mu.Unlock()
		return &Handle{ID: p.id, m: m, p: p}
	}
	m.sweepLocked(now)
	m.byID[p.id] = p
	m.bySecret[p.secret] = p
	p.registered = true
	m.emitLocked(Event{Kind: "pending", View: m.view(p)})
	m.mu.Unlock()
	return &Handle{ID: p.id, m: m, p: p}
}

// Announce notifies asynchronously (never blocking on the notifier), at most
// once per approval and only while it is still pending and unexpired. The URL
// secret goes only to the notifier. With maxNotifyInFlight notifiers running the
// notification is dropped and logged; the approval stays pending and listed.
func (h *Handle) Announce() {
	m, p := h.m, h.p
	m.mu.Lock()
	if p.announced || p.decided || !m.now().Before(p.expires) {
		m.mu.Unlock()
		return
	}
	p.announced = true
	route, wake := m.toDevice, m.wake
	m.mu.Unlock()
	if route != nil && route() {
		if wake != nil {
			go wake()
		}
		m.afterFunc(deviceFallback, func() { m.sendNotification(p, true) })
		return
	}
	m.sendNotification(p, false)
}

func (m *Manager) sendNotification(p *pending, fallback bool) {
	m.mu.Lock()
	if fallback && p.seen {
		m.mu.Unlock()
		return
	}
	if m.notifier == nil || p.decided || !m.now().Before(p.expires) {
		m.mu.Unlock()
		return
	}
	if m.closed {
		m.mu.Unlock()
		slog.Warn("approval notification dropped: manager closed", "approval_id", p.id)
		return
	}
	select {
	case m.sem <- struct{}{}:
	default:
		m.mu.Unlock()
		slog.Warn("approval notification dropped: too many in flight; the approval stays pending", "approval_id", p.id)
		return
	}
	m.wg.Add(1)
	tpl := m.notifyURLTpl
	m.mu.Unlock()
	if fallback {
		slog.Warn("approval notification sent by notify_command: no device fetched it in time", "approval_id", p.id)
	}
	n := Notification{Kind: "approval", ID: p.id, Summary: Summarize(p.desc), URL: ExpandNotifyURL(tpl, m.baseURL, p.id, p.secret), Tier: p.tier}
	go m.notify(n, p.secret)
}

func (m *Manager) MarkSeen(ids []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, id := range ids {
		if p := m.byID[id]; p != nil {
			p.seen = true
		}
	}
}

func (m *Manager) RouteToDevices(route func() bool, wake func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.toDevice, m.wake = route, wake
}

// Close cancels running notifiers, drops later notifications and waits up to
// closeWait for the notifiers to return. Approvals stay decidable.
func (m *Manager) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.cancel()
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-time.After(closeWait):
		return fmt.Errorf("approval notifiers still running after %s", closeWait)
	}
}

func (m *Manager) notify(n Notification, secret string) {
	defer m.wg.Done()
	defer func() { <-m.sem }()
	defer func() {
		if r := recover(); r != nil {
			// The panic value could embed the URL, so log only its type.
			slog.Error("approval notifier panicked", "approval_id", n.ID, "panic_type", fmt.Sprintf("%T", r))
		}
	}()
	ctx, cancel := context.WithTimeout(m.ctx, notifyTimeout)
	defer cancel()
	if err := m.notifier.Notify(ctx, n); err != nil {
		msg := strings.ReplaceAll(err.Error(), n.URL, "[redacted]")
		msg = strings.ReplaceAll(msg, secret, "[redacted]")
		// A template can embed the secret path-escaped (never differs for uuid secrets, but cheap to cover).
		msg = strings.ReplaceAll(msg, url.PathEscape(secret), "[redacted]")
		slog.Warn("approval notification failed", "approval_id", n.ID, "error", msg)
	}
}

// sweepLocked expires and removes undecided entries past their deadline so a
// caller that never calls Wait or Cancel cannot grow the maps forever.
func (m *Manager) sweepLocked(now time.Time) {
	for _, p := range m.byID {
		if !p.decided && !now.Before(p.expires) {
			m.finishLocked(p, TimedOut, "", "")
			m.forgetLocked(p)
		}
	}
}

func (m *Manager) forgetLocked(p *pending) {
	delete(m.byID, p.id)
	delete(m.bySecret, p.secret)
}

func (m *Manager) finishLocked(p *pending, o Outcome, channel, reason string) {
	p.decided = true
	p.outcome = o
	p.channel = channel
	p.reason = reason
	close(p.done)
	if p.registered {
		m.emitLocked(Event{Kind: "decided", Decided: Decided{
			ID: p.id, SessionID: p.sessionID, Outcome: outcomeName(o), Channel: channel, Reason: reason,
		}})
	}
}

func cleanText(s string) string {
	// Ranging over invalid UTF-8 yields U+FFFD, so the output is always valid.
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, s)
}

// MaxReasonRunes bounds the reason of a denial.
const MaxReasonRunes = 200

// SanitizeReason returns reason with every non-printable rune (control, bidi and other format runes, line
// breaks) replaced by a space and the ends trimmed. Invalid UTF-8 and more than MaxReasonRunes runes are errors.
func SanitizeReason(reason string) (string, error) {
	if !utf8.ValidString(reason) {
		return "", errors.New("reason is not valid UTF-8")
	}
	if utf8.RuneCountInString(reason) > MaxReasonRunes {
		return "", errors.New("reason is too long")
	}
	return strings.TrimSpace(cleanText(reason)), nil
}

func truncRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "..."
}

func cleanKey(k string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '.', r == '-':
			return r
		}
		return '_'
	}, k)
}

// Summarize renders a one-line, notification-safe summary. Fact values may be
// attacker controlled, so control characters are replaced, values are quoted
// (a value cannot fake another key=value pair) and lengths are capped on rune
// boundaries.
// The Tool token is sanitized but not quoted, so it must be host-defined.
func Summarize(d Desc) string {
	keys := make([]string, 0, len(d.Facts))
	for k := range d.Facts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(truncRunes(cleanText(d.Tool), maxKeyRunes))
	for _, k := range keys {
		v := truncRunes(cleanText(d.Facts[k]), maxFactRunes)
		b.WriteByte(' ')
		b.WriteString(truncRunes(cleanKey(k), maxKeyRunes))
		b.WriteByte('=')
		b.WriteString(strconv.Quote(v))
	}
	s := b.String()
	if utf8.RuneCountInString(s) > maxSummaryRune {
		return string([]rune(s)[:maxSummaryRune-3]) + "..."
	}
	return s
}

// Wait blocks until the approval is decided, expires or ctx ends, and always
// returns the single outcome recorded for the approval. Safe to call repeatedly.
func (h *Handle) Wait(ctx context.Context) Result {
	t := time.NewTimer(h.p.expires.Sub(h.m.now()))
	defer t.Stop()
	fallback := Canceled
	select {
	case <-h.p.done:
	case <-t.C:
		fallback = TimedOut
	case <-ctx.Done():
	}
	return h.m.settle(h.p, fallback)
}

func (h *Handle) Cancel() { h.m.settle(h.p, Canceled) }

func (m *Manager) settle(p *pending, fallback Outcome) Result {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !p.decided {
		m.finishLocked(p, fallback, "", "")
	}
	m.forgetLocked(p)
	return Result{Outcome: p.outcome, Channel: p.channel, Hash: p.hash, Reason: p.reason}
}

func (m *Manager) decideLocked(p *pending, approve bool, channel, reason string) error {
	if p == nil || p.decided {
		return ErrNotPending
	}
	if !m.now().Before(p.expires) {
		m.finishLocked(p, TimedOut, "", "")
		m.forgetLocked(p)
		return ErrNotPending
	}
	o := Denied
	if approve {
		o = Approved
	}
	m.finishLocked(p, o, channel, reason)
	m.forgetLocked(p)
	return nil
}

func (m *Manager) DecideSecret(secret string, approve bool, channel string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.decideLocked(m.bySecret[secret], approve, channel, "")
}

func (m *Manager) DecideID(id string, approve bool, channel string) error {
	return m.DecideIDWith(id, approve, channel, "")
}

// DecideIDWith is DecideID with a reason that is passed on to the waiting caller of a denial. The caller
// sanitizes it.
func (m *Manager) DecideIDWith(id string, approve bool, channel, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.decideLocked(m.byID[id], approve, channel, reason)
}

const revokedChannel = "session-revoked"

// CancelSession cancels every undecided approval of sessionID (channel
// "session-revoked") and makes later Reserve calls for it return canceled
// handles, so nothing a revoked session asks for can still be approved. It
// returns how many existing approvals were canceled.
func (m *Manager) CancelSession(sessionID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revoked[sessionID] = true
	n := 0
	for _, p := range m.byID {
		if p.sessionID == sessionID && !p.decided {
			m.finishLocked(p, Canceled, revokedChannel, "")
			m.forgetLocked(p)
			n++
		}
	}
	return n
}

func (m *Manager) view(p *pending) View {
	d := p.desc
	d.Facts = cloneFacts(d.Facts)
	return View{
		ID: p.id, SessionID: p.sessionID, Desc: d, ExpiresAt: p.expires,
		Tier: p.tier, Rule: p.rule, SessionLabel: p.label, RequestedAt: p.requested, Remember: p.remember,
	}
}

func (m *Manager) LookupSecret(secret string) (View, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.bySecret[secret]
	if p == nil || p.decided || !m.now().Before(p.expires) {
		return View{}, false
	}
	return m.view(p), true
}

func (m *Manager) LookupID(id string) (View, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.byID[id]
	if p == nil || p.decided || !m.now().Before(p.expires) {
		return View{}, false
	}
	return m.view(p), true
}

func (m *Manager) PendingViews() []View {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pendingLocked()
}

func (m *Manager) pendingLocked() []View {
	var out []View
	for _, p := range m.byID {
		if !p.decided && m.now().Before(p.expires) {
			out = append(out, m.view(p))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
