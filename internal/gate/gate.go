// Package gate decides, audits and (for tier 2) waits for human approval before
// any tool action runs. Every action gets a policy decision and an audit record
// before it executes; an audit write failure refuses the action.
package gate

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

const notifyTimeout = 30 * time.Second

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
)

type Output struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

// Request is one tool action. Desc is what a human approves; for tier 2,
// Verify (if set) recomputes it after approval and the action only runs when
// its hash equals the approved one.
type Request struct {
	Session session.Session
	Tool    string
	Action  policy.Action
	Desc    approval.Desc
	Verify  func(ctx context.Context) (approval.Desc, error)
	Run     func(ctx context.Context) (Output, error)
}

// Gate needs Policy, Approval and Audit; Notifier is optional (tier 1 info
// notifications). Zero caps mean the defaults; negative caps refuse every tier 2 request.
type Gate struct {
	Policy               func() *policy.Config
	Approval             *approval.Manager
	Notifier             approval.Notifier
	Audit                *audit.Log
	MaxPendingPerSession int
	MaxPendingGlobal     int

	mu sync.Mutex // held across the pending-cap check and approval.Create
}

func newRequestID() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("request id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func record(r Request, id, tier, phase string) audit.Record {
	return audit.Record{
		RequestID: id, Phase: phase, SessionID: r.Session.ID, SessionLabel: r.Session.Label,
		Tool: r.Tool, Facts: r.Desc.Facts, Tier: tier,
	}
}

func (g *Gate) write(rec audit.Record) error {
	if g.Audit == nil {
		return fmt.Errorf("%w: no audit log configured", ErrAudit)
	}
	if err := g.Audit.Write(rec); err != nil {
		return fmt.Errorf("%w: %w", ErrAudit, err)
	}
	return nil
}

// Reject audits a request refused before it reached the policy (bad input,
// unsafe repo, failed four-eyes check) and returns the error for the agent.
func (g *Gate) Reject(sess session.Session, tool string, facts map[string]string, reason string) error {
	err := fmt.Errorf("%w: %s", ErrRejected, reason)
	id, idErr := newRequestID()
	if idErr != nil {
		return errors.Join(err, idErr)
	}
	werr := g.write(audit.Record{
		RequestID: id, Phase: "decision", SessionID: sess.ID, SessionLabel: sess.Label,
		Tool: tool, Facts: facts, Tier: policy.Deny.String(), Decision: "denied", Error: reason,
	})
	return errors.Join(err, werr)
}

// decide never returns a permissive tier on an internal problem: a missing
// policy or a tier outside deny/0/1/2 is Deny.
func (g *Gate) decide(a policy.Action) policy.Decision {
	if g.Policy == nil {
		return policy.Decision{Tier: policy.Deny, Reason: "no policy configured"}
	}
	cfg := g.Policy()
	if cfg == nil {
		return policy.Decision{Tier: policy.Deny, Reason: "no policy loaded"}
	}
	dec := cfg.Evaluate(a)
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
		return 0, 0, errors.New("invalid pending approval cap")
	}
	return perSession, global, nil
}

// createApproval registers the approval unless a pending cap is hit. The cap
// check and Create happen under one lock, so concurrent requests cannot both
// see room for one more.
func (g *Gate) createApproval(r Request) (*approval.Handle, error) {
	if g.Approval == nil {
		return nil, errors.New("no approval manager configured")
	}
	perSession, global, err := g.caps()
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	views := g.Approval.PendingViews()
	mine := 0
	for _, v := range views {
		if v.SessionID == r.Session.ID {
			mine++
		}
	}
	if mine >= perSession {
		return nil, fmt.Errorf("%w: %d approvals of this session are waiting (max %d); wait for a decision", ErrTooManyPending, mine, perSession)
	}
	if len(views) >= global {
		return nil, fmt.Errorf("%w: %d approvals are waiting (max %d); wait for a decision", ErrTooManyPending, len(views), global)
	}
	return g.Approval.Create(r.Session.ID, int(policy.Tier2), r.Desc), nil
}

func (g *Gate) Do(ctx context.Context, r Request) (Output, error) {
	id, err := newRequestID()
	if err != nil {
		return Output{}, err
	}
	dec := g.decide(r.Action)
	tier := dec.Tier.String()
	rec := record(r, id, tier, "decision")

	if dec.Tier == policy.Deny {
		rec.Decision, rec.Error = "denied", dec.Reason
		return Output{}, errors.Join(fmt.Errorf("%w: %s", ErrDenied, dec.Reason), g.write(rec))
	}

	var h *approval.Handle
	rec.Decision = "allowed"
	if dec.Tier == policy.Tier2 {
		h, err = g.createApproval(r)
		if err != nil {
			rec.Decision, rec.Error = "denied", err.Error()
			return Output{}, errors.Join(err, g.write(rec))
		}
		rec.Decision, rec.ApprovalID = "pending-approval", h.ID
	}
	if err := g.write(rec); err != nil {
		if h != nil {
			h.Cancel()
		}
		return Output{}, err
	}

	if h != nil {
		if err := g.awaitApproval(ctx, r, id, tier, h); err != nil {
			return Output{}, err
		}
	}
	return g.run(ctx, r, id, dec)
}

// awaitApproval returns nil only if a human approved exactly r.Desc and, when
// Verify is set, the freshly computed description still hashes the same.
func (g *Gate) awaitApproval(ctx context.Context, r Request, id, tier string, h *approval.Handle) error {
	res := h.Wait(ctx)
	done := record(r, id, tier, "decision")
	done.ApprovalID, done.Channel = h.ID, res.Channel
	var refuse error
	switch res.Outcome {
	case approval.Approved:
		done.Decision = "approved"
	case approval.Denied:
		done.Decision, refuse = "approval-denied", ErrApprovalDenied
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
	return g.write(done)
}

func (g *Gate) run(ctx context.Context, r Request, id string, dec policy.Decision) (Output, error) {
	if r.Run == nil {
		return Output{}, errors.New("request has no action")
	}
	start := time.Now()
	out, err := r.Run(ctx)
	ms := time.Since(start).Milliseconds()
	if err == nil && out.ExitCode != 0 {
		err = fmt.Errorf("%w: exit %d: %s", ErrExitCode, out.ExitCode, strings.TrimSpace(out.Stderr))
	}
	res := record(r, id, dec.Tier.String(), "result")
	res.DurationMS = &ms
	code := out.ExitCode
	res.ExitCode = &code
	if err != nil {
		res.Decision, res.Error = "failed", err.Error()
	} else {
		res.Decision = "executed"
	}
	if werr := g.write(res); werr != nil {
		// The action already ran: report it, but never hide the outcome.
		slog.Error("audit result write failed", "request_id", id, "error", werr)
		err = errors.Join(err, fmt.Errorf("action ran but its result could not be audited: %w", werr))
	}
	if dec.Tier == policy.Tier1 && g.Notifier != nil {
		go g.notifyInfo(approval.Notification{
			Kind: "info", ID: id, Summary: approval.Summarize(r.Desc) + " -> " + res.Decision, Tier: int(policy.Tier1),
		})
	}
	return out, err
}

func (g *Gate) notifyInfo(n approval.Notification) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("tier 1 notifier panicked", "request_id", n.ID, "panic_type", fmt.Sprintf("%T", p))
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
	defer cancel()
	if err := g.Notifier.Notify(ctx, n); err != nil {
		slog.Warn("tier 1 notification failed", "request_id", n.ID, "error", err)
	}
}
