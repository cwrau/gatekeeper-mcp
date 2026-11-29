package hostlink

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

var errBusy = errors.New("too many calls")

type callEntry struct {
	id, host, session string
	cancel            context.CancelFunc
	done              chan struct{}
	revoked           atomic.Bool

	mu         sync.Mutex
	status     hostproto.CallStatus
	finishedAt time.Time
}

func (e *callEntry) snapshot() hostproto.CallStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.status
}

func (s *Server) sweepCallsLocked() {
	now := s.o.Now()
	for id, e := range s.calls {
		e.mu.Lock()
		expired := !e.finishedAt.IsZero() && now.Sub(e.finishedAt) > s.o.CallRetention
		e.mu.Unlock()
		if expired {
			delete(s.calls, id)
		}
	}
}

func (s *Server) newCall(host, sessionID string, run func(ctx context.Context) (*hostproto.CallOutput, error)) (string, error) {
	s.cmu.Lock()
	s.sweepCallsLocked()
	stored := 0
	for _, e := range s.calls {
		if e.host == host {
			stored++
		}
	}
	if s.running[host] >= s.o.MaxRunningCalls || stored >= maxStoredCalls {
		s.cmu.Unlock()
		return "", errBusy
	}
	ctx, cancel := context.WithCancel(s.ctx)
	e := &callEntry{id: randomID(), host: host, session: sessionID, cancel: cancel, done: make(chan struct{}),
		status: hostproto.CallStatus{State: hostproto.StateRunning}}
	s.calls[e.id] = e
	s.running[host]++
	s.wg.Add(1)
	s.cmu.Unlock()

	go func() {
		defer s.wg.Done()
		var out *hostproto.CallOutput
		var err error
		func() {
			defer func() {
				if p := recover(); p != nil {
					slog.Error("hostlink call panicked", "panic_type", fmt.Sprintf("%T", p))
					err = errors.New("internal error")
				}
			}()
			out, err = run(ctx)
		}()
		s.finish(e, out, err, ctx.Err() != nil)
	}()
	return e.id, nil
}

func boundError(err error) string {
	msg := err.Error()
	if len(msg) > maxErrorBytes {
		msg = msg[:maxErrorBytes]
	}
	return msg
}

func (s *Server) finish(e *callEntry, out *hostproto.CallOutput, err error, canceled bool) {
	e.mu.Lock()
	switch {
	case err != nil && canceled && e.revoked.Load():
		e.status = hostproto.CallStatus{State: hostproto.StateFailed, Error: "canceled: the session was revoked"}
	case err != nil && canceled && s.ctx.Err() != nil:
		e.status = hostproto.CallStatus{State: hostproto.StateFailed, Error: "canceled: the main gatekeeper is shutting down, retry later"}
	case err != nil && canceled:
		e.status = hostproto.CallStatus{State: hostproto.StateFailed, Error: "canceled"}
	case err != nil:
		e.status = hostproto.CallStatus{State: hostproto.StateFailed, Error: boundError(err)}
	default:
		e.status = hostproto.CallStatus{State: hostproto.StateDone, Output: out}
	}
	e.finishedAt = s.o.Now()
	e.mu.Unlock()
	close(e.done)
	e.cancel()
	s.cmu.Lock()
	s.running[e.host]--
	s.cmu.Unlock()
}

func (s *Server) CancelSession(id string) {
	s.cmu.Lock()
	var cancels []context.CancelFunc
	for _, e := range s.calls {
		if e.session == id {
			e.revoked.Store(true)
			cancels = append(cancels, e.cancel)
		}
	}
	s.cmu.Unlock()
	for _, c := range cancels {
		c()
	}
}

func (s *Server) lookupCall(host, id string) (*callEntry, bool) {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	s.sweepCallsLocked()
	e, ok := s.calls[id]
	if !ok || e.host != host {
		return nil, false
	}
	return e, true
}

func (s *Server) createCall(w http.ResponseWriter, _ *http.Request, host string, body []byte) {
	var req hostproto.CallRequest
	if err := decodeJSON(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid call request")
		return
	}
	sess, ok := s.ownSession(host, req.Session)
	if !ok || !s.o.Store.Active(sess.ID) {
		writeError(w, http.StatusNotFound, "unknown session")
		return
	}
	if req.Tool != "git_commit" {
		id, err := s.newCall(host, sess.ID, func(context.Context) (*hostproto.CallOutput, error) {
			return nil, errors.New(unsupportedMsg)
		})
		s.respondCall(w, id, err)
		return
	}
	var args hostproto.CommitArgs
	if err := decodeJSON(req.Args, &args); err != nil {
		writeError(w, http.StatusBadRequest, "invalid call arguments")
		return
	}
	if !validRepoURL(args.RepoURL) {
		writeError(w, http.StatusBadRequest, "invalid repo_url")
		return
	}
	if status, msg := s.checkUploadMatch(host, args); status != 0 {
		writeError(w, status, msg)
		return
	}
	id, err := s.newCall(host, sess.ID, func(ctx context.Context) (*hostproto.CallOutput, error) {
		res, err := s.o.Committer.RemoteCommit(ctx, sess, args)
		if err != nil {
			return nil, err
		}
		return &hostproto.CallOutput{CommitObject: res.Object, CommitSHA: res.SHA}, nil
	})
	s.respondCall(w, id, err)
}

func (s *Server) respondCall(w http.ResponseWriter, id string, err error) {
	if err != nil {
		writeError(w, http.StatusTooManyRequests, "too many calls in flight")
		return
	}
	resp := hostproto.CallResponse{CallID: id}
	if s.o.ApprovalTimeout != nil {
		if d := s.o.ApprovalTimeout(); d > 0 {
			resp.DeadlineSeconds = int((d + deadlineMargin) / time.Second)
		}
	}
	writeJSON(w, http.StatusAccepted, resp)
}

func (s *Server) acquirePoll(host string) bool {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	if s.polls[host] >= s.o.MaxPollsPerHost {
		return false
	}
	s.polls[host]++
	return true
}

func (s *Server) releasePoll(host string) {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	if s.polls[host]--; s.polls[host] <= 0 {
		delete(s.polls, host)
	}
}

func (s *Server) parseWait(raw string) (time.Duration, bool) {
	if raw == "" {
		return 0, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, false
	}
	d := time.Duration(n) * time.Second
	if n > int(DefaultMaxWait/time.Second) || d > s.o.MaxWait {
		d = s.o.MaxWait
	}
	return d, true
}

func (s *Server) getCall(w http.ResponseWriter, r *http.Request, host string, _ []byte) {
	e, ok := s.lookupCall(host, r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "unknown call")
		return
	}
	wait, ok := s.parseWait(r.URL.Query().Get("wait"))
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid wait")
		return
	}
	if wait > 0 {
		if !s.acquirePoll(host) {
			writeError(w, http.StatusTooManyRequests, "too many concurrent long polls for this host")
			return
		}
		defer s.releasePoll(host)
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-e.done:
		case <-t.C:
		case <-r.Context().Done():
			return
		case <-s.ctx.Done():
		}
	}
	writeJSON(w, http.StatusOK, e.snapshot())
}
