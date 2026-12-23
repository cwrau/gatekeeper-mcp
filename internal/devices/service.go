package devices

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/aoe"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/browserrelay"
	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/phonesign"
	"github.com/cwrau/gatekeeper-mcp/internal/rules"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const (
	EnrollTTL        = 10 * time.Minute
	maxEnrollments   = 4
	maxEnrollTries   = 5
	maxDevices       = 8
	maxPushInFlight  = 4
	pushPayload      = `{"v":1,"wake":"queue"}`
	ChannelPrefix    = "device:"
	enrollTokenBytes = 32
)

var (
	ErrNotConfigured = errors.New("devices need the web listener's public origin (web.origin)")
	ErrNameTaken     = errors.New("a device or a pending enrollment already uses this name")
	ErrInvalidName   = errors.New("name must match [a-z0-9][a-z0-9-]{0,31}")
	ErrTooMany       = errors.New("too many devices or pending enrollments")
	ErrEnrollment    = errors.New("enrollment refused")
	ErrRevoked       = errors.New("device revoked")
)

type Store interface {
	AddDevice(session.Device) error
	Device(name string) (session.Device, bool)
	Devices() ([]session.Device, error)
	DeviceNameTaken(name string) (bool, error)
	TouchDevice(name string, at time.Time)
	SetDevicePush(name string, p session.DevicePush) error
	DropDevicePush(name, endpoint string) (bool, error)
	RevokeDevice(name string) (bool, error)
	ServerKey() (ed25519.PrivateKey, error)
}

type Relay interface {
	Queue() []browserrelay.Item
	Deliver(ctx context.Context, id, callback string) (int, error)
	Opened(id string) error
}

type Pusher interface {
	Send(ctx context.Context, p PushTarget, payload []byte) error
}

type Auditor interface {
	Write(audit.Record) error
}

type Options struct {
	Store          Store
	Relay          func() Relay
	Origin         string
	Audit          Auditor
	Push           Pusher
	ClientIPHeader string
	RateLimit      int
	Now            func() time.Time
	Phone          PhoneRequests
	Approvals      Approvals
	PIN            PINRequests
	AoE            *aoe.Sessions
	CardNames      func() map[string]string
	Logins         Logins
	Rules          *rules.Service
}

type Enrollment struct {
	Name            string    `json:"name"`
	Origin          string    `json:"origin"`
	Token           string    `json:"token"`
	ServerKeySHA256 string    `json:"server_key_sha256"`
	ExpiresAt       time.Time `json:"expires_at"`
}

type View struct {
	Name          string    `json:"name"`
	KeySHA256     string    `json:"key_sha256"`
	ConfirmKey    bool      `json:"confirm_key"`
	PushHost      string    `json:"push_host,omitempty"`
	EnrolledAt    time.Time `json:"enrolled_at"`
	LastSeen      time.Time `json:"last_seen,omitzero"`
	RevokedAt     time.Time `json:"revoked_at,omitzero"`
	Revoked       bool      `json:"revoked"`
	PendingExpiry time.Time `json:"pending_expires_at,omitzero"`
}

type pending struct {
	tokenHash []byte
	expires   time.Time
	tries     int
}

type devState struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	dead   bool
	polls  int
}

type Service struct {
	o      Options
	v      verifier
	ctx    context.Context
	cancel context.CancelFunc
	bg     sync.WaitGroup
	sem    chan struct{}
	lim    limiters

	mu      sync.Mutex
	pending map[string]*pending
	states  map[string]*devState
	changed chan struct{}
	pushing map[string]bool
	stopped bool
}

func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{
		o: o, ctx: ctx, cancel: cancel, sem: make(chan struct{}, maxPushInFlight),
		pending: map[string]*pending{}, states: map[string]*devState{}, changed: make(chan struct{}), pushing: map[string]bool{},
	}
	s.v = verifier{now: o.Now, started: o.Now()}
	s.lim = newLimiters(o.RateLimit)
	return s
}

func (s *Service) relay() Relay {
	if s.o.Relay == nil {
		return nil
	}
	return s.o.Relay()
}

func (s *Service) record(r audit.Record) {
	if s.o.Audit == nil {
		return
	}
	r.Time = s.o.Now()
	r.Phase = "device"
	if err := s.o.Audit.Write(r); err != nil {
		slog.Warn("device audit write failed", "error", err)
	}
}

func (s *Service) serverKey() (ed25519.PrivateKey, error) { return s.o.Store.ServerKey() }

func (s *Service) CreateEnrollment(name string) (Enrollment, error) {
	if s.o.Origin == "" {
		return Enrollment{}, ErrNotConfigured
	}
	if !ValidName(name) {
		return Enrollment{}, ErrInvalidName
	}
	key, err := s.serverKey()
	if err != nil {
		return Enrollment{}, err
	}
	taken, err := s.o.Store.DeviceNameTaken(name)
	if err != nil {
		return Enrollment{}, err
	}
	if taken {
		return Enrollment{}, ErrNameTaken
	}
	all, err := s.o.Store.Devices()
	if err != nil {
		return Enrollment{}, err
	}
	active := 0
	for _, d := range all {
		if !d.Revoked() {
			active++
		}
	}
	tok := make([]byte, enrollTokenBytes)
	if _, err := rand.Read(tok); err != nil {
		return Enrollment{}, err
	}
	token := hex.EncodeToString(tok)
	now := s.o.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)
	if _, ok := s.pending[name]; ok {
		return Enrollment{}, ErrNameTaken
	}
	if len(s.pending) >= maxEnrollments || active+len(s.pending) >= maxDevices {
		return Enrollment{}, ErrTooMany
	}
	exp := now.Add(EnrollTTL)
	s.pending[name] = &pending{tokenHash: hashToken(token), expires: exp}
	s.record(audit.Record{Tool: "device_enroll", Decision: "token_created", Facts: map[string]string{"device": name}})
	return Enrollment{Name: name, Origin: s.o.Origin, Token: token, ServerKeySHA256: hostauth.Fingerprint(key.Public().(ed25519.PublicKey)), ExpiresAt: exp}, nil
}

func hashToken(t string) []byte {
	h := hostauth.BodyHash([]byte(t))
	return []byte(h)
}

func (s *Service) sweepLocked(now time.Time) {
	for k, p := range s.pending {
		if !now.Before(p.expires) {
			delete(s.pending, k)
		}
	}
}

func (s *Service) checkToken(name, token string) bool {
	now := s.o.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)
	p := s.pending[name]
	if p == nil {
		return false
	}
	if subtle.ConstantTimeCompare(p.tokenHash, hashToken(token)) == 1 {
		return true
	}
	p.tries++
	if p.tries >= maxEnrollTries {
		delete(s.pending, name)
	}
	return false
}

func (s *Service) consumeToken(name, token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pending[name]
	if p == nil || !s.o.Now().Before(p.expires) || subtle.ConstantTimeCompare(p.tokenHash, hashToken(token)) != 1 {
		return false
	}
	delete(s.pending, name)
	if st := s.states[name]; st != nil && st.dead {
		delete(s.states, name)
	}
	return true
}

func (s *Service) PushReachable() bool {
	if s.o.Push == nil {
		return false
	}
	all, err := s.o.Store.Devices()
	if err != nil {
		slog.Warn("device push check failed: devices could not be read", "error", err)
		return false
	}
	return slices.ContainsFunc(all, func(d session.Device) bool { return !d.Revoked() && d.Push.Endpoint != "" })
}

func (s *Service) Devices() ([]View, error) {
	all, err := s.o.Store.Devices()
	if err != nil {
		return nil, err
	}
	out := []View{}
	for _, d := range all {
		v := View{Name: d.Name, KeySHA256: KeyFingerprint(d.PubKey), ConfirmKey: len(d.ConfirmKey) > 0, EnrolledAt: d.EnrolledAt, LastSeen: d.LastSeen, RevokedAt: d.RevokedAt, Revoked: d.Revoked()}
		if u, err := url.Parse(d.Push.Endpoint); err == nil && d.Push.Endpoint != "" {
			v.PushHost = u.Hostname()
		}
		out = append(out, v)
	}
	now := s.o.Now()
	s.mu.Lock()
	s.sweepLocked(now)
	for name, p := range s.pending {
		out = append(out, View{Name: name, PendingExpiry: p.expires})
	}
	s.mu.Unlock()
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Service) Revoke(name string) (bool, error) {
	if !ValidName(name) {
		return false, nil
	}
	s.mu.Lock()
	_, wasPending := s.pending[name]
	delete(s.pending, name)
	st := s.states[name]
	if st == nil {
		ctx, cancel := context.WithCancel(s.ctx)
		st = &devState{ctx: ctx, cancel: cancel}
		s.states[name] = st
	}
	st.dead = true
	s.mu.Unlock()
	ok, err := s.o.Store.RevokeDevice(name)
	st.cancel()
	st.wg.Wait()
	s.v.nonces.forget(name)
	if s.o.Phone != nil {
		s.o.Phone.DeviceRevoked(name)
	}
	if err != nil {
		return false, err
	}
	if ok || wasPending {
		s.record(audit.Record{Tool: "device_revoke", Decision: "revoked", Channel: "cli", Facts: map[string]string{"device": name}})
	}
	return ok || wasPending, nil
}

func (s *Service) acquire(name string) (*devState, func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return nil, nil, false
	}
	st := s.states[name]
	if st == nil {
		ctx, cancel := context.WithCancel(s.ctx)
		st = &devState{ctx: ctx, cancel: cancel}
		s.states[name] = st
	}
	if st.dead {
		return nil, nil, false
	}
	st.wg.Add(1)
	return st, st.wg.Done, true
}

func (s *Service) Wake(push bool) {
	s.mu.Lock()
	close(s.changed)
	s.changed = make(chan struct{})
	stopped := s.stopped
	s.mu.Unlock()
	if !push || stopped || s.o.Push == nil {
		return
	}
	all, err := s.o.Store.Devices()
	if err != nil {
		slog.Warn("device push skipped: devices could not be read", "error", err)
		return
	}
	for _, d := range all {
		if d.Revoked() || d.Push.Endpoint == "" {
			continue
		}
		s.pushTo(d.Name)
	}
}

func (s *Service) Push(ctx context.Context) bool {
	s.mu.Lock()
	if s.stopped || s.o.Push == nil {
		s.mu.Unlock()
		return false
	}
	s.bg.Add(1)
	s.mu.Unlock()
	defer s.bg.Done()
	all, err := s.o.Store.Devices()
	if err != nil {
		slog.Warn("device push skipped: devices could not be read", "error", err)
		return false
	}
	var wg sync.WaitGroup
	var reached atomic.Bool
	for _, d := range all {
		if d.Revoked() || d.Push.Endpoint == "" {
			continue
		}
		wg.Go(func() {
			if s.sendPush(ctx, d.Name) {
				reached.Store(true)
			}
		})
	}
	wg.Wait()
	return reached.Load()
}

func (s *Service) pushTo(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return
	}
	if _, busy := s.pushing[name]; busy {
		s.pushing[name] = true
		return
	}
	s.pushing[name] = false
	s.bg.Add(1)
	go s.pushLoop(name)
}

func (s *Service) pushLoop(name string) {
	defer s.bg.Done()
	for {
		s.sendPush(s.ctx, name)
		s.mu.Lock()
		again := s.pushing[name]
		if !again || s.stopped {
			delete(s.pushing, name)
			s.mu.Unlock()
			return
		}
		s.pushing[name] = false
		s.mu.Unlock()
	}
}

func (s *Service) sendPush(ctx context.Context, name string) bool {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	defer context.AfterFunc(s.ctx, stop)()
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	defer func() { <-s.sem }()
	d, ok := s.o.Store.Device(name)
	if !ok || d.Revoked() || d.Push.Endpoint == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, pushTimeout)
	defer cancel()
	t := PushTarget{Endpoint: d.Push.Endpoint, P256DH: d.Push.P256DH, Auth: d.Push.Auth}
	err := s.o.Push.Send(ctx, t, []byte(pushPayload))
	switch {
	case errors.Is(err, ErrPushGone):
		dropped, derr := s.o.Store.DropDevicePush(d.Name, t.Endpoint)
		if derr != nil {
			slog.Warn("device push endpoint is gone but could not be dropped", "device", d.Name, "error", derr)
			return false
		}
		slog.Warn("device push endpoint is gone, dropped it", "device", d.Name, "dropped", dropped)
		if dropped {
			s.record(audit.Record{Tool: "device_push", Decision: "endpoint_gone", Facts: map[string]string{"device": d.Name}})
		}
	case err != nil:
		reason := err
		if ue, ok := errors.AsType[*url.Error](err); ok {
			reason = ue.Err
		}
		slog.Warn("device push failed", "device", d.Name, "error", reason)
	default:
		slog.Info("device push sent", "device", d.Name)
	}
	return err == nil
}

func (s *Service) waitChan() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changed
}

func (s *Service) Stop() {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
	s.cancel()
	s.bg.Wait()
}

func Version(q QueueResponse) string {
	var b bytes.Buffer
	for _, it := range q.BrowserLogins {
		b.WriteString(it.ID)
		b.WriteByte('\n')
	}
	for _, it := range q.Signing {
		fmt.Fprintf(&b, "sign %s %t %d\n", it.ID, it.Waiting, it.ExpiresAt.Unix())
	}
	for _, it := range q.Approvals {
		fmt.Fprintf(&b, "approval %s %s %d\n", it.ID, it.Hash, it.ExpiresAt.Unix())
	}
	for _, it := range q.Actions {
		fmt.Fprintf(&b, "action %s %d\n", it.ID, it.ExpiresAt.Unix())
	}
	for _, it := range q.PINUnlocks {
		fmt.Fprintf(&b, "pin %s %s %d\n", it.ID, it.State, it.ExpiresAt.Unix())
	}
	fmt.Fprintf(&b, "pin_key %s\n", q.PINKey)
	return hostauth.BodyHash(b.Bytes())[:32]
}

func sortSigning(items []phonesign.Item) {
	sort.Slice(items, func(i, j int) bool {
		if !items[i].CreatedAt.Equal(items[j].CreatedAt) {
			return items[i].CreatedAt.Before(items[j].CreatedAt)
		}
		return items[i].ID < items[j].ID
	})
}

func sortItems(items []browserrelay.Item) {
	sort.Slice(items, func(i, j int) bool {
		if !items[i].ExpiresAt.Equal(items[j].ExpiresAt) {
			return items[i].ExpiresAt.Before(items[j].ExpiresAt)
		}
		return items[i].ID < items[j].ID
	})
}
