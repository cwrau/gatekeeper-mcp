package approval

import (
	"errors"
	"time"
)

const (
	// maxEvents is the size of the replay buffer: a client can resume from any of the last maxEvents events.
	maxEvents = 256
	// subQueue bounds the live events queued for one stream. A stream that falls further behind is dropped,
	// never waited for: it reconnects and resumes (or gets a reset snapshot).
	subQueue = 64
	// MaxStreams bounds the concurrent event streams.
	MaxStreams = 16
)

var ErrTooManyStreams = errors.New("too many event streams")

// Meta is what a pending approval carries beyond the description.
type Meta struct {
	// Rule is the name of the policy rule that required the approval.
	Rule string
	// SessionLabel is the label of the session at request time, so an entry of a revoked session
	// still maps back to its owner.
	SessionLabel string
	ID           string
	// Remember is what can be remembered about this approval; only its issuer reads it.
	Remember any
}

// Decided is the payload of a "decided" event.
type Decided struct {
	ID        string
	SessionID string
	// Outcome is approved, denied, timeout or canceled.
	Outcome string
	Channel string
	// Reason is the (sanitized) reason given with a denial, or empty.
	Reason string
}

// Event is one entry of the approval event log. Kind is "pending" (View is set), "decided" (Decided is set),
// "action" (Action is set) or "action_done" (ActionDone is set).
type Event struct {
	ID         uint64
	Kind       string
	At         time.Time
	View       View
	Decided    Decided
	Action     ActionView
	ActionDone ActionDone
}

// Stream is a subscription to the event log. Pending and Replay are what the subscriber missed, C
// delivers the live events after them. C is closed when the subscriber was dropped for being too slow.
type Stream struct {
	// Reset is true when the resume point could not be honored: Pending is then the complete state and
	// the subscriber must replace what it knows. Without a resume point Reset is false and Pending is the state to start from.
	Reset bool
	// Pending is set unless the subscription resumed inside the buffer.
	Pending []View
	Actions []ActionView
	// Replay holds the events after the resume point, oldest first.
	Replay []Event
	// LastID is the id of the last event covered by Pending (or the last replayed event).
	LastID uint64
	C      <-chan Event

	m  *Manager
	ch chan Event
}

// Close ends the subscription. Safe to call more than once and after the stream was dropped.
func (s *Stream) Close() {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	s.m.dropLocked(s)
}

func (m *Manager) dropLocked(s *Stream) {
	if _, ok := m.subs[s]; ok {
		delete(m.subs, s)
		close(s.ch)
	}
}

func outcomeName(o Outcome) string {
	switch o {
	case Approved:
		return "approved"
	case Denied:
		return "denied"
	case TimedOut:
		return "timeout"
	}
	return "canceled"
}

// emitLocked appends to the event log and queues the event for every stream without ever blocking.
func (m *Manager) emitLocked(e Event) {
	m.lastID++
	e.ID = m.lastID
	e.At = m.now()
	if len(m.events) == maxEvents {
		m.events = append(m.events[:0], m.events[1:]...)
	}
	m.events = append(m.events, e)
	close(m.changed)
	m.changed = make(chan struct{})
	for s := range m.subs {
		select {
		case s.ch <- e:
		default:
			m.dropLocked(s)
		}
	}
}

func (m *Manager) Changed() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.changed
}

// Subscribe starts a stream. With hasSince it resumes after event id since when the log still has
// everything after it; otherwise (or when it does not) the stream starts from a snapshot of the pending
// approvals. Snapshot, replay and registration happen under one lock, so no event is missed or doubled.
//
// Event ids start at the process start time in milliseconds, so an id from an earlier process is below the
// buffer and gets a reset (unless the host clock went back across the restart by more than the old
// process's event count).
func (m *Manager) Subscribe(since uint64, hasSince bool) (*Stream, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.subs) >= MaxStreams {
		return nil, ErrTooManyStreams
	}
	ch := make(chan Event, subQueue)
	s := &Stream{m: m, ch: ch, C: ch, LastID: m.lastID}
	oldest := m.lastID + 1 // id of the first event a resume would replay
	if len(m.events) > 0 {
		oldest = m.events[0].ID
	}
	switch {
	case hasSince && since <= m.lastID && since+1 >= oldest:
		for _, e := range m.events {
			if e.ID > since {
				s.Replay = append(s.Replay, e)
			}
		}
	default:
		s.Reset = hasSince
		s.Pending = m.pendingLocked()
		s.Actions = m.actionsLocked()
	}
	m.subs[s] = struct{}{}
	return s, nil
}
