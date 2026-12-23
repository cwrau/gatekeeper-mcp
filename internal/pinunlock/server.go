package pinunlock

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	SocketEnv    = "GATEKEEPER_PINENTRY_SOCKET"
	protoVersion = 1
	connTimeout  = 10 * time.Second
	maxRequest   = 4*MaxSignPayload/3 + 4<<10
	maxConns     = 8
	maxSerial    = 64

	minAcceptPause = 5 * time.Millisecond
	maxAcceptPause = time.Second
)

type request struct {
	V       int     `json:"v"`
	Handle  string  `json:"handle"`
	Event   Event   `json:"event"`
	Serial  string  `json:"serial,omitempty"`
	Key     string  `json:"key,omitempty"`
	Payload []byte  `json:"payload,omitempty"`
	Result  *Result `json:"result,omitempty"`
	PID     int     `json:"pid,omitempty"`
	Tries   int     `json:"tries,omitempty"`
	Signs   int     `json:"signs,omitempty"`
}

type response struct {
	PIN    []byte `json:"pin,omitempty"`
	Handle string `json:"handle,omitempty"`
}

type Answerer interface {
	Answer(handle string, ev Event, serial string) []byte
}

type Server struct {
	a     Answerer
	peer  func(net.Conn) (pid, uid int, err error)
	sem   chan struct{}
	wg    sync.WaitGroup
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	done  bool

	ctx           context.Context
	cancel        context.CancelFunc
	signer        Signer
	prompter      Prompter
	promptTimeout time.Duration
	prompts       atomic.Int32
	opens         atomic.Int32
	signTimeout   time.Duration
}

func NewServer(a Answerer) *Server {
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{a: a, peer: peerCred, sem: make(chan struct{}, maxConns), conns: map[net.Conn]struct{}{}, ctx: ctx, cancel: cancel}
}

func (s *Server) Serve(ln net.Listener) error {
	var pause time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			done := s.done
			s.mu.Unlock()
			if done || errors.Is(err, net.ErrClosed) {
				return nil
			}
			pause = min(max(2*pause, minAcceptPause), maxAcceptPause)
			slog.Error("pinentry socket accept failed, retrying", "error", err, "pause", pause)
			time.Sleep(pause)
			continue
		}
		pause = 0
		select {
		case s.sem <- struct{}{}:
		default:
			slog.Warn("pinentry socket refused: too many connections")
			_ = conn.Close()
			continue
		}
		s.mu.Lock()
		if s.done {
			s.mu.Unlock()
			<-s.sem
			_ = conn.Close()
			continue
		}
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.handle(conn)
	}
}

func validRequest(req request) bool {
	if req.Event == EventPrompt {
		return req.V == protoVersion && req.Handle == "" && req.Key == "" && req.Payload == nil && req.Result == nil &&
			req.Serial != "" && len(req.Serial) <= maxSerial && req.PID > 0 && req.Tries > 0 && req.Signs >= NoSignCounter
	}
	if req.PID != 0 || req.Tries != 0 || req.Signs != 0 {
		return false
	}
	if req.Event == EventOpen {
		return req.V == protoVersion && req.Handle == "" && req.Serial == "" && req.Key == "" && req.Payload == nil && req.Result == nil
	}
	if req.V != protoVersion || !ValidHandle(req.Handle) || len(req.Serial) > maxSerial {
		return false
	}
	switch req.Event {
	case EventGetPIN, EventConfirm, EventTimeout:
		return req.Key == "" && req.Payload == nil && req.Result == nil
	case EventSign:
		return req.Serial == "" && req.Result == nil && validSignKey(req.Key) && len(req.Payload) > 0 && len(req.Payload) <= MaxSignPayload
	case EventResult:
		return req.Serial == "" && req.Key == "" && req.Payload == nil && req.Result != nil && (!req.Result.OK || !req.Result.BadPIN)
	}
	return false
}

func (s *Server) handle(conn net.Conn) {
	defer s.wg.Done()
	defer func() { <-s.sem }()
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()
	defer func() {
		if p := recover(); p != nil {
			slog.Error("pinentry socket handler panicked")
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(connTimeout))
	pid, uid, err := s.peer(conn)
	if err != nil || uid != os.Getuid() {
		return
	}
	line, err := bufio.NewReaderSize(conn, maxRequest).ReadSlice('\n')
	if err != nil {
		return
	}
	var req request
	if err := json.Unmarshal(line, &req); err != nil || !validRequest(req) {
		_, _ = conn.Write([]byte("{}\n"))
		return
	}
	switch req.Event {
	case EventPrompt:
		s.servePrompt(conn, pid, req)
		return
	case EventOpen:
		s.serveOpen(conn, pid)
		return
	case EventSign:
		s.serveSign(conn, req)
		return
	case EventResult:
		s.serveResult(conn, req)
		return
	}
	pin := s.a.Answer(req.Handle, req.Event, req.Serial)
	slog.Info("pinentry wrapper asked", "event", req.Event, "serial", req.Serial, "answered", pin != nil)
	_ = writeAnswer(conn, pin)
}

func writeAnswer(conn net.Conn, pin []byte) error {
	defer clear(pin)
	if pin == nil {
		_, err := conn.Write([]byte("{}\n"))
		return err
	}
	const head, tail = `{"pin":"`, "\"}\n"
	buf := make([]byte, len(head)+base64.StdEncoding.EncodedLen(len(pin))+len(tail))
	defer clear(buf)
	copy(buf, head)
	base64.StdEncoding.Encode(buf[len(head):], pin)
	copy(buf[len(buf)-len(tail):], tail)
	_, err := conn.Write(buf)
	return err
}

func (s *Server) Close() {
	s.mu.Lock()
	s.done = true
	s.cancel()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}
