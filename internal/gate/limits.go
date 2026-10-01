package gate

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

// Default per-session rate limits: every tool call (rejected ones included)
// and every tier 2 request that would ask a human.
const (
	DefaultToolCallsPerMinute = 120
	DefaultToolCallBurst      = 30
	DefaultTier2PerMinute     = 6
	DefaultTier2Burst         = 3
)

const (
	// closedWindow is how long a denied, timed-out or canceled approval still
	// counts against its session's pending cap.
	closedWindow = time.Minute
	// limiterIdle is how long an unused session's limiter state is kept at least.
	limiterIdle = 10 * time.Minute
	// rateAuditWindow: one rate-limited record per session and limit in this
	// window; later refusals are counted into the next record.
	rateAuditWindow = time.Minute
)

// ErrRateLimited is returned when a session exceeds a rate limit. Its message
// carries no numbers.
var ErrRateLimited = errors.New("rate limit exceeded; slow down")

type limitKind int

const (
	limitCalls limitKind = iota
	limitTier2
)

// bucket is a token bucket refilled at perMin tokens per minute up to burst.
type bucket struct {
	tokens float64
	last   time.Time
	init   bool
}

func (b *bucket) refill(now time.Time, l limit) {
	if !b.init {
		b.tokens, b.last, b.init = float64(l.burst), now, true
		return
	}
	if now.After(b.last) {
		b.tokens = min(float64(l.burst), b.tokens+now.Sub(b.last).Minutes()*float64(l.perMin))
		b.last = now
	}
}

func (b *bucket) has(now time.Time, l limit) bool {
	b.refill(now, l)
	return b.tokens >= 1
}

func (b *bucket) take(now time.Time, l limit) bool {
	if !b.has(now, l) {
		return false
	}
	b.tokens--
	return true
}

func (b *bucket) full(now time.Time, l limit) bool {
	b.refill(now, l)
	return b.tokens >= float64(l.burst)
}

type limit struct{ perMin, burst int }

type limits struct{ calls, tier2 limit }

// sessionLimits is the per-session state, guarded by Gate.mu.
type sessionLimits struct {
	calls, tier2 bucket
	closed       []time.Time // approvals denied, timed out or canceled
	lastSeen     time.Time
	audited      [2]time.Time
	suppressed   [2]int
}

func (s *sessionLimits) bucket(k limitKind) *bucket {
	if k == limitCalls {
		return &s.calls
	}
	return &s.tier2
}

// recentClosed prunes and counts the approvals closed within closedWindow.
func (s *sessionLimits) recentClosed(now time.Time) int {
	keep := s.closed[:0]
	for _, t := range s.closed {
		if now.Sub(t) < closedWindow {
			keep = append(keep, t)
		}
	}
	s.closed = keep
	return len(keep)
}

func (g *Gate) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func limitOf(perMin, burst, defPerMin, defBurst int, name string) (limit, error) {
	if perMin < 0 || burst < 0 {
		return limit{}, fmt.Errorf("%w: negative %s limit", ErrBadConfig, name)
	}
	if perMin == 0 {
		perMin = defPerMin
	}
	if burst == 0 {
		burst = min(defBurst, perMin)
	}
	return limit{perMin: perMin, burst: burst}, nil
}

func (g *Gate) limits() (limits, error) {
	calls, err := limitOf(g.ToolCallsPerMinute, g.ToolCallBurst, DefaultToolCallsPerMinute, DefaultToolCallBurst, "tool call")
	if err != nil {
		return limits{}, err
	}
	tier2, err := limitOf(g.Tier2PerMinute, g.Tier2Burst, DefaultTier2PerMinute, DefaultTier2Burst, "tier 2")
	if err != nil {
		return limits{}, err
	}
	return limits{calls: calls, tier2: tier2}, nil
}

// sessionLocked returns the limiter state of id, creating it, after removing
// (at most once per minute) the state of sessions that are inactive, or idle
// for limiterIdle with full buckets and no recently closed approvals (so
// removal never grants anything). g.mu must be held.
func (g *Gate) sessionLocked(id string, now time.Time, l limits) *sessionLimits {
	if g.sessions == nil {
		g.sessions = map[string]*sessionLimits{}
	}
	if now.Sub(g.lastSweep) >= time.Minute || now.Before(g.lastSweep) {
		g.lastSweep = now
		for sid, s := range g.sessions {
			idle := now.Sub(s.lastSeen) >= limiterIdle && s.recentClosed(now) == 0 && s.calls.full(now, l.calls) && s.tier2.full(now, l.tier2)
			if idle || !g.active(sid) {
				delete(g.sessions, sid)
			}
		}
	}
	s := g.sessions[id]
	if s == nil {
		s = &sessionLimits{}
		g.sessions[id] = s
	}
	s.lastSeen = now
	return s
}

// Admit charges one tool call of sess against its per-session tool call limit.
// Call it first thing for every tool call, before any input is checked, so
// rejected calls count too. A refused call returns ErrRateLimited (audited as
// "rate-limited", see refuseRate).
func (g *Gate) Admit(sess session.Session, tool string, facts map[string]string) error {
	l, err := g.limits()
	if err != nil {
		return err
	}
	g.mu.Lock()
	now := g.now()
	s := g.sessionLocked(sess.ID, now, l)
	if s.calls.take(now, l.calls) {
		g.mu.Unlock()
		return nil
	}
	g.mu.Unlock()
	return g.refuseRate(sess, tool, facts, "", limitCalls)
}

// RejectRateLimited audits and returns the refusal of a tier 2 request that
// PendingRoom reported as rate limited.
func (g *Gate) RejectRateLimited(sess session.Session, tool string, facts map[string]string) error {
	return g.refuseRate(sess, tool, facts, policy.Tier2.String(), limitTier2)
}

// refuseRate returns ErrRateLimited and audits a "rate-limited" decision. To
// keep a refused loop from growing the audit log, only the first refusal per
// session and limit within rateAuditWindow is written; it carries the number of
// refusals suppressed since the previous record as the fact "suppressed".
func (g *Gate) refuseRate(sess session.Session, tool string, facts map[string]string, tier string, k limitKind) error {
	g.mu.Lock()
	now := g.now()
	s := g.sessions[sess.ID]
	if s == nil {
		// Swept meanwhile: start a fresh record window.
		if g.sessions == nil {
			g.sessions = map[string]*sessionLimits{}
		}
		s = &sessionLimits{lastSeen: now}
		g.sessions[sess.ID] = s
	}
	if !s.audited[k].IsZero() && now.Sub(s.audited[k]) < rateAuditWindow && !now.Before(s.audited[k]) {
		s.suppressed[k]++
		g.mu.Unlock()
		return ErrRateLimited
	}
	s.audited[k] = now
	n := s.suppressed[k]
	s.suppressed[k] = 0
	g.mu.Unlock()

	id, err := newRequestID()
	if err != nil {
		return errors.Join(ErrRateLimited, err)
	}
	f := cloneFacts(facts)
	if n > 0 {
		f["suppressed"] = strconv.Itoa(n)
	}
	return errors.Join(ErrRateLimited, g.write(audit.Record{
		RequestID: id, Phase: "decision", SessionID: sess.ID, SessionLabel: sess.Label,
		Tool: tool, Facts: f, Tier: tier, Decision: "rate-limited", Error: ErrRateLimited.Error(),
	}))
}

// noteClosed counts an approval of sessionID that was denied, timed out or
// canceled against the session's pending cap for closedWindow.
func (g *Gate) noteClosed(sessionID string, l limits) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	s := g.sessionLocked(sessionID, now, l)
	s.closed = append(s.closed, now)
}

func cloneFacts(m map[string]string) map[string]string {
	out := make(map[string]string, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}
