package sshagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/pinremote"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

const (
	QuietFor      = time.Hour
	dialTimeout   = 2 * time.Second
	taggedTimeout = 60 * time.Second
	dialogTimeout = 3 * time.Minute
	triesTimeout  = 15 * time.Second
	maxQuiet      = 256
	auditTool     = "ssh_agent"
	quietPIN      = "pin:"
)

var (
	errNoTag     = errors.New("the ssh agent does not take the environment extension (gpg-agent 2.4 or newer)")
	errQuiet     = errors.New("the card PIN was asked for within the last hour and not entered")
	errForwarded = errors.New("a forwarded agent connection may not ask for the card PIN")
)

type Unlocker interface {
	UnlockSSH(ctx context.Context, c pinremote.SSHCall) ([]byte, string, error)
	Report(id, state string, used bool, triesAfter int)
}

type Options struct {
	Upstream   string
	Enabled    func() bool
	Handles    *pinunlock.Handles
	PIN        Unlocker
	Tries      func(ctx context.Context, serial string) (int, error)
	Need       func(actions.Kind) error
	Audit      func(audit.Record)
	KnownHosts []string
	Caller     func(pid int) Caller
	Now        func() time.Time
}

type flight struct {
	done     chan struct{}
	resp     []byte
	err      error
	services map[string]bool
}

type Service struct {
	o      Options
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu      sync.Mutex
	stopped bool
	flights map[string]*flight
	quiet   map[string]time.Time
}

func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Caller == nil {
		o.Caller = CallerOf
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Service{o: o, ctx: ctx, cancel: cancel, flights: map[string]*flight{}, quiet: map[string]time.Time{}}
}

func (s *Service) Stop() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	s.cancel()
	s.wg.Wait()
}

func (s *Service) record(decision string, c Caller, l pinremote.SSHLogin, err error) {
	if s.o.Audit == nil {
		return
	}
	r := audit.Record{Tool: auditTool, Decision: decision, Facts: map[string]string{"caller": c.Name, "target": l.Target(), "key": l.Key, "host_key": l.HostKey}}
	if err != nil {
		r.Error = err.Error()
	}
	s.o.Audit(r)
}

func (s *Service) dial(limit time.Duration) (net.Conn, error) {
	c, err := net.DialTimeout("unix", s.o.Upstream, dialTimeout)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(limit))
	return c, nil
}

func (s *Service) exchange(c net.Conn, msg []byte) ([]byte, error) {
	stop := context.AfterFunc(s.ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if err := writeMessage(c, msg); err != nil {
		return nil, err
	}
	return readMessage(c)
}

func (s *Service) forward(msg []byte, limit time.Duration) ([]byte, error) {
	c, err := s.dial(limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	return s.exchange(c, msg)
}

func (s *Service) tagged(handle string, msg []byte) ([]byte, error) {
	c, err := s.dial(taggedTimeout)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	resp, err := s.exchange(c, envMessage(handle))
	if err != nil {
		return nil, err
	}
	if resp[0] != msgSuccess {
		return nil, errNoTag
	}
	return s.exchange(c, msg)
}

func (s *Service) attempt(msg, pin []byte, serial string) ([]byte, pinunlock.Seen, error) {
	run, err := s.o.Handles.Begin()
	if err != nil {
		return nil, pinunlock.Seen{}, err
	}
	defer run.End()
	if pin != nil {
		if err := run.Offer(pin, serial, pinunlock.MaxPINTTL); err != nil {
			return nil, pinunlock.Seen{}, err
		}
	}
	resp, err := s.tagged(run.Handle(), msg)
	return resp, run.Seen(), err
}

func signed(resp []byte) bool { return len(resp) > 0 && resp[0] == msgSignResponse }

func (s *Service) sign(ctx context.Context, c Caller, l pinremote.SSHLogin, login, forwarded bool, msg []byte) []byte {
	resp, seen, err := s.attempt(msg, nil, "")
	switch {
	case errors.Is(err, errNoTag) && (forwarded || c.Service):
		slog.Warn("ssh agent request refused: it could open a PIN prompt on the laptop", "caller", c.Name, "error", err)
		s.record("refused", c, l, err)
		return failure
	case errors.Is(err, errNoTag):
		slog.Warn("ssh agent request passed on without a tag: PIN prompts open on the laptop", "error", err)
		return s.dialog(c, l, msg)
	case err != nil:
		slog.Warn("ssh agent request failed", "caller", c.Name, "error", err)
		return failure
	case signed(resp):
		s.wake(c)
		s.record("signed", c, l, nil)
		return resp
	case forwarded && (seen.GetPIN || seen.Confirm):
		s.record("refused", c, l, errForwarded)
		return failure
	case seen.GetPIN && !login && !c.Service:
		return s.dialog(c, l, msg)
	case seen.GetPIN && !login:
		s.need(c, l, actions.PINNeeded)
		return failure
	case seen.GetPIN:
		return s.locked(ctx, c, l, seen.Serial, msg)
	case seen.Confirm:
		s.need(c, l, actions.CardMissing)
		return failure
	}
	return resp
}

func (s *Service) need(c Caller, l pinremote.SSHLogin, k actions.Kind) {
	if c.Service {
		key := string(k) + ":" + c.group()
		if s.isQuiet(key) {
			return
		}
		s.hush(key)
	}
	s.record("failed", c, l, errors.New(string(k)))
	if s.o.Need != nil {
		if err := s.o.Need(k); err != nil {
			slog.Info("ssh login needs the card", "caller", c.Name, "reason", err)
		}
	}
}

func (s *Service) dialog(c Caller, l pinremote.SSHLogin, msg []byte) []byte {
	resp, err := s.forward(msg, dialogTimeout)
	if err != nil {
		slog.Warn("ssh agent request failed", "caller", c.Name, "error", err)
		return failure
	}
	decision := "failed"
	if signed(resp) {
		decision = "signed"
	}
	s.record(decision, c, l, nil)
	return resp
}

func (s *Service) locked(ctx context.Context, c Caller, l pinremote.SSHLogin, serial string, msg []byte) []byte {
	if c.Service && s.isQuiet(quietPIN+c.group()) {
		slog.Debug("ssh login refused", "caller", c.Name, "reason", errQuiet)
		return failure
	}
	f, mine := s.join(c, pinremote.SSHCall{Serial: serial, Login: l}, msg)
	if f == nil {
		return failure
	}
	select {
	case <-f.done:
	case <-ctx.Done():
		return failure
	}
	switch {
	case errors.Is(f.err, pinremote.ErrBusy):
		s.record("failed", c, l, f.err)
		return failure
	case errors.Is(f.err, pinremote.ErrNotApplicable) && c.Service:
		s.need(c, l, actions.PINNeeded)
		return failure
	case errors.Is(f.err, pinremote.ErrNotApplicable):
		slog.Info("the PIN cannot be asked on the phone, using the laptop's dialog", "caller", c.Name, "reason", f.err)
		return s.dialog(c, l, msg)
	case f.err != nil:
		s.record("failed", c, l, f.err)
		return failure
	}
	resp := f.resp
	if !mine {
		var err error
		if resp, _, err = s.attempt(msg, nil, ""); err != nil || !signed(resp) {
			s.record("failed", c, l, errors.New("the card is locked again"))
			return failure
		}
	}
	s.wake(c)
	s.record("signed", c, l, nil)
	return resp
}

func (s *Service) join(c Caller, call pinremote.SSHCall, msg []byte) (*flight, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return nil, false
	}
	if f := s.flights[call.Serial]; f != nil {
		if c.Service {
			f.services[c.group()] = true
		}
		return f, false
	}
	f := &flight{done: make(chan struct{}), services: map[string]bool{}}
	if c.Service {
		f.services[c.group()] = true
	}
	s.flights[call.Serial] = f
	s.wg.Go(func() {
		f.resp, f.err = s.unlock(call, msg)
		s.mu.Lock()
		delete(s.flights, call.Serial)
		if f.err != nil && !errors.Is(f.err, pinremote.ErrNotApplicable) {
			for g := range f.services {
				s.hushLocked(quietPIN + g)
			}
		}
		s.mu.Unlock()
		close(f.done)
	})
	return f, true
}

func (s *Service) triesLeft(serial string) int {
	if s.o.Tries == nil {
		return -1
	}
	ctx, cancel := context.WithTimeout(s.ctx, triesTimeout)
	defer cancel()
	t, err := s.o.Tries(ctx, serial)
	if err != nil {
		return -1
	}
	return t
}

func (s *Service) unlock(call pinremote.SSHCall, msg []byte) ([]byte, error) {
	if s.o.PIN == nil || (s.o.Enabled != nil && !s.o.Enabled()) {
		return nil, pinremote.ErrNotApplicable
	}
	pin, id, err := s.o.PIN.UnlockSSH(s.ctx, call)
	defer clear(pin)
	if err != nil {
		return nil, err
	}
	before := s.triesLeft(call.Serial)
	if before < pinremote.MinTries {
		s.o.PIN.Report(id, pinremote.StateFailed, false, before)
		return nil, fmt.Errorf("the card PIN was not used: the card has %d PIN tries left or they could not be read", before)
	}
	resp, seen, err := s.attempt(msg, pin, call.Serial)
	after := s.triesLeft(call.Serial)
	switch {
	case err == nil && signed(resp):
		s.o.PIN.Report(id, pinremote.StateUnlocked, seen.Handed, after)
		return resp, nil
	case after >= 0 && after < before:
		s.o.PIN.Report(id, pinremote.StateWrongPIN, seen.Handed, after)
		return nil, errors.New("the card refused the PIN entered on the phone")
	}
	s.o.PIN.Report(id, pinremote.StateFailed, seen.Handed, after)
	if err != nil {
		return nil, fmt.Errorf("using the PIN entered on the phone: %w", err)
	}
	return nil, errors.New("the ssh agent failed to sign with the PIN entered on the phone")
}

func (s *Service) isQuiet(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.quiet[key]
	if ok && !s.o.Now().Before(until) {
		delete(s.quiet, key)
		return false
	}
	return ok
}

func (s *Service) hush(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hushLocked(key)
}

func (s *Service) hushLocked(key string) {
	now := s.o.Now()
	if len(s.quiet) >= maxQuiet {
		for k, until := range s.quiet {
			if !now.Before(until) {
				delete(s.quiet, k)
			}
		}
	}
	s.quiet[key] = now.Add(QuietFor)
}

func (s *Service) wake(c Caller) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range []string{quietPIN, string(actions.PINNeeded) + ":", string(actions.CardMissing) + ":"} {
		delete(s.quiet, k+c.group())
	}
}

func (s *Service) describe(c Caller, q signRequest, binds bindings) (l pinremote.SSHLogin, login, forwarded bool) {
	l = pinremote.SSHLogin{Caller: c.Name}
	if pk, err := ssh.ParsePublicKey(q.key); err == nil {
		l.Key = ssh.FingerprintSHA256(pk)
	}
	a, login := parseUserauth(q)
	l.User = printable(a.user, maxUser)
	forwarded = binds.rejected
	for _, b := range binds.list {
		if b.forwarded {
			forwarded = true
		}
		if login && b.session == a.session && (a.hostKey == nil || bytes.Equal(a.hostKey, b.hostKey.Marshal())) {
			l.HostKey = ssh.FingerprintSHA256(b.hostKey)
			l.Host = knownNames(s.o.KnownHosts, b.hostKey)
		}
	}
	return l, login, forwarded
}
