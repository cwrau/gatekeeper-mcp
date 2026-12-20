package sshagent

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

const (
	maxConns     = 128
	maxPerCaller = 32
	maxBindings  = 16
	listTimeout  = 30 * time.Second
	idleTimeout  = 15 * time.Minute

	minAcceptPause = 5 * time.Millisecond
	maxAcceptPause = time.Second
)

type Server struct {
	s       *Service
	sem     chan struct{}
	wg      sync.WaitGroup
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	callers map[string]int
	done    bool
}

func NewServer(s *Service) *Server {
	return &Server{s: s, sem: make(chan struct{}, maxConns), conns: map[net.Conn]struct{}{}, callers: map[string]int{}}
}

func (v *Server) Serve(ln net.Listener) error {
	var pause time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			v.mu.Lock()
			done := v.done
			v.mu.Unlock()
			if done || errors.Is(err, net.ErrClosed) {
				return nil
			}
			pause = min(max(2*pause, minAcceptPause), maxAcceptPause)
			slog.Error("ssh agent socket accept failed, retrying", "error", err, "pause", pause)
			time.Sleep(pause)
			continue
		}
		pause = 0
		select {
		case v.sem <- struct{}{}:
		default:
			slog.Warn("ssh agent socket refused: too many connections")
			_ = conn.Close()
			continue
		}
		v.mu.Lock()
		if v.done {
			v.mu.Unlock()
			<-v.sem
			_ = conn.Close()
			continue
		}
		v.conns[conn] = struct{}{}
		v.wg.Add(1)
		v.mu.Unlock()
		go v.handle(conn)
	}
}

func (v *Server) handle(conn net.Conn) {
	defer v.wg.Done()
	defer func() { <-v.sem }()
	defer func() {
		v.mu.Lock()
		delete(v.conns, conn)
		v.mu.Unlock()
		_ = conn.Close()
	}()
	defer func() {
		if p := recover(); p != nil {
			slog.Error("ssh agent socket handler panicked")
		}
	}()
	pid, uid, err := pinunlock.PeerCred(conn)
	if err != nil || uid != os.Getuid() || pid <= 0 {
		return
	}
	caller := v.s.o.Caller(pid)
	if !v.admit(caller.Name) {
		slog.Warn("ssh agent socket refused: too many connections of one program", "caller", caller.Name)
		return
	}
	defer v.release(caller.Name)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	msgs := make(chan []byte)
	v.wg.Go(func() {
		defer cancel()
		for {
			_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))
			msg, err := readMessage(conn)
			if err != nil {
				return
			}
			select {
			case msgs <- msg:
			case <-ctx.Done():
				return
			}
		}
	})
	var binds bindings
	for {
		select {
		case msg := <-msgs:
			if err := writeMessage(conn, v.answer(ctx, caller, &binds, msg)); err != nil {
				return
			}
		case <-ctx.Done():
			return
		}
	}
}

func (v *Server) admit(caller string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.callers[caller] >= maxPerCaller {
		return false
	}
	v.callers[caller]++
	return true
}

func (v *Server) release(caller string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.callers[caller]--; v.callers[caller] <= 0 {
		delete(v.callers, caller)
	}
}

func (v *Server) answer(ctx context.Context, c Caller, binds *bindings, msg []byte) []byte {
	switch msg[0] {
	case msgRequestIdentities:
		resp, err := v.s.forward(msg, listTimeout)
		if err != nil {
			slog.Warn("listing the ssh keys failed", "caller", c.Name, "error", err)
			return failure
		}
		return resp
	case msgSignRequest:
		q, err := parseSign(msg)
		if err != nil {
			return failure
		}
		l, login, forwarded := v.s.describe(c, q, *binds)
		if c.own() {
			return v.s.dialog(c, l, msg)
		}
		return v.s.sign(ctx, c, l, login, forwarded, msg)
	case msgExtension:
		r := reader{b: msg[1:]}
		if string(r.str()) != extSessionBind || r.bad {
			return failure
		}
		return binds.add(r.b)
	}
	return failure
}

func (v *Server) Close() {
	v.mu.Lock()
	v.done = true
	for c := range v.conns {
		_ = c.Close()
	}
	v.mu.Unlock()
	v.s.Stop()
	v.wg.Wait()
}
