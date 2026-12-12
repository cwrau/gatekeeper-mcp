package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
)

// keepaliveEvery is how often an idle stream gets a comment line, so a dead peer is noticed by the write
// and a proxy-less client can tell a quiet stream from a dead one.
var keepaliveEvery = 15 * time.Second

// streamWriteTimeout bounds every single write to a stream: a client that stops reading is dropped
// instead of holding the handler. The server-wide write timeout does not apply to a stream.
const streamWriteTimeout = 10 * time.Second

type snapshotData struct {
	Reset   bool          `json:"reset"`
	Pending []PendingView `json:"pending"`
	Actions []ActionView  `json:"actions"`
}

type actionEvent struct {
	ActionView
	At time.Time `json:"at"`
}

type actionDoneEvent struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Outcome string    `json:"outcome"`
	At      time.Time `json:"at"`
}

type pendingEvent struct {
	PendingView
	At time.Time `json:"at"`
}

type decidedEvent struct {
	ID        string    `json:"id"`
	SessionID string    `json:"session_id"`
	Outcome   string    `json:"outcome"`
	Channel   string    `json:"channel"`
	Reason    string    `json:"reason,omitempty"`
	At        time.Time `json:"at"`
}

// resumePoint reads the Last-Event-ID header, or else the since query parameter.
func resumePoint(r *http.Request) (uint64, bool, error) {
	raw := r.Header.Get("Last-Event-ID")
	if raw == "" {
		raw = r.URL.Query().Get("since")
	}
	if raw == "" {
		return 0, false, nil
	}
	n, err := strconv.ParseUint(raw, 10, 64)
	return n, err == nil, err
}

// events streams approval events as Server-Sent Events: a snapshot of the pending approvals first, then a
// "pending" event per new approval and a "decided" event per outcome. A stream that cannot keep up is closed
// (the approvals and the gate never wait for it); the client reconnects with Last-Event-ID.
func (a *API) events(w http.ResponseWriter, r *http.Request) {
	since, hasSince, err := resumePoint(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "since / Last-Event-ID must be an event id")
		return
	}
	s, err := a.Approvals.Subscribe(since, hasSince)
	if errors.Is(err, approval.ErrTooManyStreams) {
		fail(w, http.StatusServiceUnavailable, "too many event streams")
		return
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer s.Close()

	rc := http.NewResponseController(w)
	// Both calls fail only on a ResponseWriter without deadline support (tests); then there is none to lift.
	_ = rc.SetReadDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)

	send := func(id uint64, kind string, v any) error {
		data, err := json.Marshal(v)
		if err != nil {
			return err
		}
		_ = rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
		if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", id, kind, data); err != nil { //nolint:gosec // text/event-stream, not HTML: kind is a fixed internal constant and data is single-line JSON
			return err
		}
		return rc.Flush()
	}
	sendEvent := func(e approval.Event) error {
		switch e.Kind {
		case "pending":
			return send(e.ID, e.Kind, pendingEvent{PendingView: a.pendingView(e.View), At: e.At})
		case "action":
			return send(e.ID, e.Kind, actionEvent{ActionView: a.actionView(e.Action), At: e.At})
		case "action_done":
			d := e.ActionDone
			return send(e.ID, e.Kind, actionDoneEvent{ID: d.ID, Kind: d.Kind, Outcome: d.Outcome, At: e.At})
		}
		d := e.Decided
		return send(e.ID, e.Kind, decidedEvent{ID: d.ID, SessionID: d.SessionID, Outcome: d.Outcome, Channel: d.Channel, Reason: d.Reason, At: e.At})
	}

	if !hasSince || s.Reset {
		snap := snapshotData{Reset: s.Reset, Pending: []PendingView{}, Actions: []ActionView{}}
		for _, v := range s.Pending {
			snap.Pending = append(snap.Pending, a.pendingView(v))
		}
		for _, v := range s.Actions {
			snap.Actions = append(snap.Actions, a.actionView(v))
		}
		if send(s.LastID, "snapshot", snap) != nil {
			return
		}
	}
	for _, e := range s.Replay {
		if sendEvent(e) != nil {
			return
		}
	}

	tick := time.NewTicker(keepaliveEvery)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case e, ok := <-s.C:
			if !ok || sendEvent(e) != nil {
				return
			}
		case <-tick.C:
			_ = rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil || rc.Flush() != nil {
				return
			}
		}
	}
}
