// Package gate decides, audits and (for tier 2) waits for human approval before
// any tool action runs. Every action gets a policy decision and an audit record
// before it executes; an audit write failure refuses the action.
package gate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

// Default caps on tier 2 approvals waiting for a human, so a hostile agent
// cannot bury a real approval in notification spam.
const (
	DefaultMaxPendingPerSession = 3
	DefaultMaxPendingGlobal     = 20
)

const (
	notifyTimeout = 30 * time.Second
	// DefaultRunTimeout bounds one action once it is cleared to run.
	DefaultRunTimeout = 10 * time.Minute
	// maxInfoInFlight bounds concurrent tier 1 notifications (and, separately, alerts); more are
	// dropped (and logged).
	maxInfoInFlight = 8
	// maxReasonRunes bounds a reject or alert reason in returned errors and audit records.
	maxReasonRunes = 500
)

var (
	ErrDenied          = errors.New("denied by policy")
	ErrRejected        = errors.New("rejected")
	ErrTooManyPending  = errors.New("too many approvals pending")
	ErrApprovalDenied  = errors.New("approval denied")
	ErrApprovalTimeout = errors.New("approval timed out")
	ErrApprovalCancel  = errors.New("approval canceled")
	ErrStateChanged    = errors.New("state changed since approval was granted")
	ErrAudit           = errors.New("audit log unavailable, refusing")
	ErrExitCode        = errors.New("command failed")
	ErrBadConfig       = errors.New("invalid gate configuration")
	ErrInactive        = errors.New("session is no longer active")
)

type Output struct {
	ExitCode int    `json:"exit_code" jsonschema:"process exit code of the action"`
	Stdout   string `json:"stdout" jsonschema:"standard output of the action"`
	Stderr   string `json:"stderr" jsonschema:"standard error of the action"`
}

// Request is one tool action. Desc is what a human approves; for tier 2,
// Verify (if set) recomputes it after approval and the action only runs when
// its hash equals the approved one. Policy, if set, is the snapshot the caller
// already used to build the request; otherwise Gate.Policy is asked.
type Request struct {
	Policy  *policy.Config
	Session session.Session
	Tool    string
	Action  policy.Action
	Desc    approval.Desc
	Verify  func(ctx context.Context) (approval.Desc, error)
	Run     func(ctx context.Context) (Output, error)

	// AuditFacts, if non-nil, replaces Desc.Facts in every audit record of
	// this request. Approvals and notifications still use Desc.
	AuditFacts map[string]string

	// InfoSummary, if non-empty, replaces the Summarize(Desc) text of the tier 1
	// info notification, which goes to the user's phone. Tier 2 approval
	// notifications are unaffected: the human must see what they approve.
	InfoSummary string
}

// Gate needs Policy, Approval and Audit; Notifier is optional (tier 1 info
// notifications). Zero caps mean the defaults; negative caps refuse every tier 2
// request. The approval wait and Verify follow the caller's context; once an
// action is cleared to run it no longer does: it runs on a context detached
// from the caller's cancellation, bounded by RunTimeout (zero: DefaultRunTimeout)
// and cancelled by Close, so a client disconnect cannot abort a started action
// and the audit result reflects what happened. Close also stops pending tier 1
// notifications.
//
// Active, if set, reports whether a session is still registered and unexpired.
// A request of an inactive session is refused before anything is reserved, and
// a tier 2 action is refused after its approval when its session was revoked
// meanwhile. Nil means every session is active (tests).
//
// Per session, every tool call is charged against a tool call limit (Admit)
// and every tier 2 request against a tier 2 limit before anything is reserved;
// the per-session pending cap also counts the session's approvals denied,
// timed out or canceled within the last minute, so a cancel-and-retry loop
// cannot flood the human. Zero limits mean the defaults (the burst then is
// min(default burst, per-minute rate)); negative ones refuse every request.
// Now, if set, is the limiters' clock (tests).
type Gate struct {
	Policy               func() *policy.Config
	Approval             *approval.Manager
	Notifier             approval.Notifier
	Audit                *audit.Log
	MaxPendingPerSession int
	MaxPendingGlobal     int
	RunTimeout           time.Duration
	Active               func(sessionID string) bool
	ToolCallsPerMinute   int
	ToolCallBurst        int
	Tier2PerMinute       int
	Tier2Burst           int
	Now                  func() time.Time

	HostTier2PerMinute func(host string) int
	HostMaxPending     func(host string) int

	// Offer, if set, builds what a human may remember about a tier 2 request.
	// It may look up facts and runs before anything is reserved. Used is told
	// which remembered rule decided a request.
	Offer func(cfg *policy.Config, r Request, dec policy.Decision) any
	Used  func(ruleID string)

	mu            sync.Mutex // held across the limit and pending-cap checks and approval.Reserve
	sessions      map[string]*sessionLimits
	lastSweep     time.Time
	hosts         map[string]*hostState
	lastHostSweep time.Time

	initOnce sync.Once
	ctx      context.Context
	cancel   context.CancelFunc
	infoSem  chan struct{}
	alertSem chan struct{}
}

func (g *Gate) init() {
	g.initOnce.Do(func() {
		g.ctx, g.cancel = context.WithCancel(context.Background())
		g.infoSem = make(chan struct{}, maxInfoInFlight)
		g.alertSem = make(chan struct{}, maxInfoInFlight)
	})
}

// Close cancels in-flight tier 1 notifications and drops later ones.
func (g *Gate) Close() {
	g.init()
	g.cancel()
}

func newRequestID() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("request id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func (r Request) auditFacts() map[string]string {
	if r.AuditFacts != nil {
		return r.AuditFacts
	}
	return r.Desc.Facts
}

func sandboxed(s session.Session) *bool { return new(s.Sandboxed()) }

func record(r Request, id, tier, phase string) audit.Record {
	return audit.Record{
		RequestID: id, Phase: phase, SessionID: r.Session.ID, SessionLabel: r.Session.Label, Sandboxed: sandboxed(r.Session),
		Tool: r.Tool, Facts: r.auditFacts(), Tier: tier,
	}
}

// Fact values longer than maxAuditFact bytes are audited as their first
// auditFactKeep bytes plus their length and SHA-256 (approvals keep them whole).
const (
	maxAuditFact  = 512
	auditFactKeep = 256
)

// auditValue shortens v for the audit log only: a value over maxAuditFact
// bytes becomes its first auditFactKeep bytes (cut back to a rune boundary)
// followed by "…[N bytes, sha256:<hex of the whole value>]".
func auditValue(v string) string {
	if len(v) <= maxAuditFact {
		return v
	}
	cut := auditFactKeep
	for cut > 0 && !utf8.RuneStart(v[cut]) {
		cut--
	}
	sum := sha256.Sum256([]byte(v))
	return v[:cut] + fmt.Sprintf("…[%d bytes, sha256:%s]", len(v), hex.EncodeToString(sum[:]))
}

func auditFacts(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = auditValue(v)
	}
	return out
}

func (g *Gate) write(rec audit.Record) error {
	if g.Audit == nil {
		return fmt.Errorf("%w: no audit log configured", ErrAudit)
	}
	rec.Facts = auditFacts(rec.Facts)
	rec.PolicyFacts = auditFacts(rec.PolicyFacts)
	if err := g.Audit.Write(rec); err != nil {
		slog.Error("audit write failed", "tool", rec.Tool, "session", rec.SessionID, "error", err)
		return ErrAudit
	}
	return nil
}

type DetailedError interface {
	error
	AuditDetail() string
}

func auditError(err error) string {
	if d, ok := errors.AsType[DetailedError](err); ok {
		return d.AuditDetail()
	}
	return err.Error()
}

// BoundReason cuts s to at most 500 runes, the bound Reject and Tamper apply to reasons.
func BoundReason(s string) string {
	if utf8.RuneCountInString(s) <= maxReasonRunes {
		return s
	}
	const tail = "...[truncated]"
	return string([]rune(s)[:maxReasonRunes-len(tail)]) + tail
}

// Reject audits a request refused before it reached the policy (bad input,
// unsafe repo, failed four-eyes check) and returns the error for the agent.
// The reason is cut to maxReasonRunes runes in both.
func (g *Gate) Reject(sess session.Session, tool string, facts map[string]string, reason string) error {
	reason = BoundReason(reason)
	err := fmt.Errorf("%w: %s", ErrRejected, reason)
	id, idErr := newRequestID()
	if idErr != nil {
		return errors.Join(err, idErr)
	}
	werr := g.write(audit.Record{
		RequestID: id, Phase: "decision", SessionID: sess.ID, SessionLabel: sess.Label, Sandboxed: sandboxed(sess),
		Tool: tool, Facts: facts, Tier: policy.Deny.String(), Decision: "denied", Error: reason,
	})
	return errors.Join(err, werr)
}

// Tamper audits a detected change of a repository while it was in use (decision
// "tamper-detected", reason cut to maxReasonRunes runes) and sends an "alert"
// notification in the background.
func (g *Gate) Tamper(sess session.Session, tool string, facts map[string]string, reason string) error {
	return g.tamper(sess, tool, facts, reason, true)
}

// RecordTamper is Tamper without the alert, for callers that alert themselves.
func (g *Gate) RecordTamper(sess session.Session, tool string, facts map[string]string, reason string) error {
	return g.tamper(sess, tool, facts, reason, false)
}

func (g *Gate) tamper(sess session.Session, tool string, facts map[string]string, reason string, alert bool) error {
	reason = BoundReason(reason)
	id, err := newRequestID()
	if err != nil {
		return err
	}
	werr := g.write(audit.Record{
		RequestID: id, Phase: "alert", SessionID: sess.ID, SessionLabel: sess.Label, Sandboxed: sandboxed(sess),
		Tool: tool, Facts: facts, Decision: "tamper-detected", Error: reason,
	})
	if alert && g.Notifier != nil {
		g.init()
		g.startNotify(g.alertSem, approval.Notification{
			Kind: "alert", ID: id, Summary: fmt.Sprintf("possible tampering in session %q (%s): %s", sess.Label, tool, reason),
		})
	}
	return werr
}

// PendingRoom reports, without reserving or charging anything, whether a tier
// 2 request of sess would currently be refused by the tier 2 rate limit
// (ErrRateLimited) or a pending cap. Do re-checks under its lock and charges
// the tier 2 limit there, once per request.
func (g *Gate) PendingRoom(sess session.Session) error {
	if g.Approval == nil {
		return errors.New("no approval manager configured")
	}
	perSession, global, err := g.caps()
	if err != nil {
		return err
	}
	l, err := g.limits()
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	s := g.sessionLocked(sess.ID, now, l)
	if !s.tier2.has(now, l.tier2) {
		return ErrRateLimited
	}
	if sess.Host != "" {
		if _, err := g.hostRoomLocked(sess.Host, now, global); err != nil {
			return err
		}
	}
	return capErr(g.Approval.PendingViews(), sess.ID, s.recentClosed(now), perSession, global)
}

// capErr counts the session's pending approvals plus recentlyClosed (its
// approvals denied, timed out or canceled within closedWindow) against perSession.
func capErr(views []approval.View, sessionID string, recentlyClosed, perSession, global int) error {
	mine := recentlyClosed
	for _, v := range views {
		if v.SessionID == sessionID {
			mine++
		}
	}
	if mine >= perSession {
		return fmt.Errorf("%w for this session; wait for a decision", ErrTooManyPending)
	}
	if len(views) >= global {
		return fmt.Errorf("%w; wait for a decision", ErrTooManyPending)
	}
	return nil
}

func (g *Gate) config(r Request) *policy.Config {
	if r.Policy == nil && g.Policy != nil {
		return g.Policy()
	}
	return r.Policy
}

// decide never returns a permissive tier on an internal problem: a missing
// policy or a tier outside deny/0/1/2 is Deny.
func (g *Gate) decide(r Request) policy.Decision {
	cfg := g.config(r)
	if cfg == nil {
		return policy.Decision{Tier: policy.Deny, Reason: "no policy loaded"}
	}
	dec := cfg.Evaluate(r.Action)
	switch dec.Tier {
	case policy.Deny, policy.Tier0, policy.Tier1, policy.Tier2:
		return dec
	}
	return policy.Decision{Tier: policy.Deny, Reason: fmt.Sprintf("invalid tier %d", int(dec.Tier))}
}

func (g *Gate) caps() (perSession, global int, err error) {
	perSession, global = g.MaxPendingPerSession, g.MaxPendingGlobal
	if perSession == 0 {
		perSession = DefaultMaxPendingPerSession
	}
	if global == 0 {
		global = DefaultMaxPendingGlobal
	}
	if perSession < 0 || global < 0 {
		return 0, 0, fmt.Errorf("%w: negative pending approval cap", ErrBadConfig)
	}
	return perSession, global, nil
}

func (g *Gate) active(sessionID string) bool { return g.Active == nil || g.Active(sessionID) }

// reserveApproval registers (without notifying) the approval unless the
// session is inactive, out of tier 2 requests (ErrRateLimited) or a pending cap
// is hit; only then is the tier 2 limit charged. The checks and Reserve happen
// under one lock, so concurrent requests cannot both see room for one more.
func (g *Gate) reserveApproval(r Request, l limits, rule string, offer any, audit func(approvalID string) error) (*approval.Handle, error) {
	if g.Approval == nil {
		return nil, errors.New("no approval manager configured")
	}
	perSession, global, err := g.caps()
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.active(r.Session.ID) {
		return nil, ErrInactive
	}
	now := g.now()
	s := g.sessionLocked(r.Session.ID, now, l)
	if !s.tier2.has(now, l.tier2) {
		return nil, ErrRateLimited
	}
	if err := capErr(g.Approval.PendingViews(), r.Session.ID, s.recentClosed(now), perSession, global); err != nil {
		return nil, err
	}
	var hs *hostState
	if host := r.Session.Host; host != "" {
		if hs, err = g.hostRoomLocked(host, now, global); err != nil {
			return nil, err
		}
	}
	id := approval.NewID()
	if err := audit(id); err != nil {
		return nil, err
	}
	if hs != nil {
		hl, _ := g.hostLimit(r.Session.Host)
		hs.tier2.take(now, hl)
		hs.pending++
	}
	s.tier2.take(now, l.tier2)
	return g.Approval.ReserveMeta(r.Session.ID, int(policy.Tier2), r.Desc, approval.Meta{Rule: rule, SessionLabel: r.Session.Label, ID: id, Remember: offer}), nil
}

func (g *Gate) Do(ctx context.Context, r Request) (Output, error) {
	id, err := newRequestID()
	if err != nil {
		return Output{}, err
	}
	dec := g.decide(r)
	if dec.Remembered != "" && g.Used != nil {
		g.Used(dec.Remembered)
	}
	tier := dec.Tier.String()
	rec := record(r, id, tier, "decision")
	rec.Rule, rec.PolicyFacts, rec.PolicyUnknown = dec.Rule, dec.Facts, dec.Unknown

	if dec.Tier == policy.Deny {
		rec.Decision, rec.Error = "denied", dec.Reason
		return Output{}, errors.Join(fmt.Errorf("%w: %s", ErrDenied, dec.Reason), g.write(rec))
	}
	if !g.active(r.Session.ID) {
		rec.Decision, rec.Error = "denied", ErrInactive.Error()
		return Output{}, errors.Join(ErrInactive, g.write(rec))
	}

	var h *approval.Handle
	var l limits
	rec.Decision = "allowed"
	if dec.Tier == policy.Tier2 {
		written := false
		pending := rec
		pending.Decision = "pending-approval"
		var offer any
		if cfg := g.config(r); g.Offer != nil && cfg != nil {
			offer = g.Offer(cfg, r, dec)
		}
		if l, err = g.limits(); err == nil {
			h, err = g.reserveApproval(r, l, dec.Rule, offer, func(approvalID string) error {
				pending.ApprovalID = approvalID
				written = true
				return g.write(pending)
			})
		}
		if written && err != nil {
			return Output{}, err
		}
		if errors.Is(err, ErrRateLimited) {
			return Output{}, g.refuseRate(r.Session, r.Tool, r.auditFacts(), tier, limitTier2)
		}
		if err != nil {
			rec.Decision, rec.Error = "denied", err.Error()
			return Output{}, errors.Join(err, g.write(rec))
		}
	} else if err := g.write(rec); err != nil {
		return Output{}, err
	}

	if h != nil {
		h.Announce()
		if err := g.awaitApproval(ctx, r, id, tier, h, l); err != nil {
			return Output{}, err
		}
	}
	return g.run(ctx, r, id, dec)
}

// awaitApproval returns nil only if a human approved exactly r.Desc and, when
// Verify is set, the freshly computed description still hashes the same.
func (g *Gate) awaitApproval(ctx context.Context, r Request, id, tier string, h *approval.Handle, l limits) error {
	res := h.Wait(ctx)
	g.hostDone(r.Session.Host, res.Outcome != approval.Approved)
	if res.Outcome != approval.Approved {
		g.noteClosed(r.Session.ID, l)
	}
	done := record(r, id, tier, "decision")
	done.ApprovalID, done.Channel = h.ID, res.Channel
	var refuse error
	switch res.Outcome {
	case approval.Approved:
		done.Decision = "approved"
	case approval.Denied:
		done.Decision, refuse = "approval-denied", ErrApprovalDenied
		if res.Reason != "" {
			done.Error = res.Reason
			refuse = fmt.Errorf("%w: %s", ErrApprovalDenied, res.Reason)
		}
	case approval.TimedOut:
		done.Decision, refuse = "approval-timeout", ErrApprovalTimeout
	default:
		done.Decision, refuse = "approval-canceled", ErrApprovalCancel
		if cerr := ctx.Err(); cerr != nil {
			refuse = fmt.Errorf("%w: %w", ErrApprovalCancel, cerr)
		}
	}
	if refuse != nil {
		return errors.Join(refuse, g.write(done))
	}

	stateErr := func() error {
		if res.Hash != r.Desc.Hash() {
			return fmt.Errorf("%w: request description differs from the approved one", ErrStateChanged)
		}
		if r.Verify == nil {
			return nil
		}
		fresh, err := r.Verify(ctx)
		if err != nil {
			return fmt.Errorf("%w: re-check failed: %w", ErrStateChanged, err)
		}
		if fresh.Hash() != res.Hash {
			return ErrStateChanged
		}
		return nil
	}()
	if stateErr != nil {
		done.Decision, done.Error = "state-changed", stateErr.Error()
		return errors.Join(stateErr, g.write(done))
	}
	// The session may have been revoked while the human decided.
	if !g.active(r.Session.ID) {
		done.Decision, done.Error = "session-revoked", ErrInactive.Error()
		return errors.Join(ErrInactive, g.write(done))
	}
	return g.write(done)
}

func (g *Gate) run(ctx context.Context, r Request, id string, dec policy.Decision) (Output, error) {
	if r.Run == nil {
		return Output{}, errors.New("request has no action")
	}
	g.init()
	timeout := g.RunTimeout
	if timeout <= 0 {
		timeout = DefaultRunTimeout
	}
	runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	defer context.AfterFunc(g.ctx, cancel)()
	start := time.Now()
	out, err := r.Run(runCtx)
	ms := time.Since(start).Milliseconds()
	if err == nil && out.ExitCode != 0 {
		err = fmt.Errorf("%w: exit %d: %s", ErrExitCode, out.ExitCode, strings.TrimSpace(out.Stderr))
	}
	res := record(r, id, dec.Tier.String(), "result")
	res.DurationMS = &ms
	code := out.ExitCode
	res.ExitCode = &code
	if err != nil {
		res.Decision, res.Error = "failed", auditError(err)
	} else {
		res.Decision = "executed"
	}
	if werr := g.write(res); werr != nil {
		// The action already ran: report it, but never hide the outcome.
		slog.Error("audit result write failed", "request_id", id, "error", werr)
		err = errors.Join(err, fmt.Errorf("action ran but its result could not be audited: %w", werr))
	}
	if dec.Tier == policy.Tier1 && g.Notifier != nil {
		g.init()
		summary := approval.Summarize(r.Desc)
		if r.InfoSummary != "" {
			summary = r.InfoSummary
		}
		g.startNotify(g.infoSem, approval.Notification{
			Kind: "info", ID: id, Summary: summary + " -> " + res.Decision, Tier: int(policy.Tier1),
		})
	}
	return out, err
}

// startNotify sends a tier 1 info or an alert notification in the background
// unless the gate is closed or sem is full (then it is dropped and logged). The
// caller must have called g.init.
func (g *Gate) startNotify(sem chan struct{}, n approval.Notification) {
	if g.ctx.Err() != nil {
		slog.Warn(n.Kind+" notification dropped: gate closed", "request_id", n.ID)
		return
	}
	select {
	case sem <- struct{}{}:
	default:
		slog.Warn(n.Kind+" notification dropped: too many in flight", "request_id", n.ID)
		return
	}
	go func() {
		defer func() { <-sem }()
		g.notify(n)
	}()
}

func (g *Gate) notify(n approval.Notification) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error(n.Kind+" notifier panicked", "request_id", n.ID, "panic_type", fmt.Sprintf("%T", p))
		}
	}()
	ctx, cancel := context.WithTimeout(g.ctx, notifyTimeout)
	defer cancel()
	if err := g.Notifier.Notify(ctx, n); err != nil {
		slog.Warn(n.Kind+" notification failed", "request_id", n.ID, "error", err)
	}
}
