package browserrelay

import (
	"bufio"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"
)

const (
	connTimeout  = 10 * time.Second
	maxRequest   = 8 << 10
	maxConns     = 8
	protoVersion = 1

	minAcceptPause = 5 * time.Millisecond
	maxAcceptPause = time.Second
)

type request struct {
	V   int    `json:"v"`
	URL string `json:"url"`
}

type response struct {
	Handled bool `json:"handled"`
}

type Capturer interface {
	Capture(helperPID int, raw string) bool
}

type Server struct {
	c     Capturer
	peer  func(net.Conn) (pid, uid int, err error)
	sem   chan struct{}
	wg    sync.WaitGroup
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	done  bool
}

func NewServer(c Capturer) *Server {
	return &Server{c: c, peer: peerCred, sem: make(chan struct{}, maxConns), conns: map[net.Conn]struct{}{}}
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
			slog.Error("browser capture accept failed, retrying", "error", err, "pause", pause)
			time.Sleep(pause)
			continue
		}
		pause = 0
		select {
		case s.sem <- struct{}{}:
		default:
			slog.Warn("browser capture refused: too many connections")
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
			slog.Error("browser capture handler panicked")
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(connTimeout))
	pid, uid, err := s.peer(conn)
	if err != nil || uid != os.Getuid() || pid <= 0 {
		return
	}
	handled := false
	defer func() {
		b, _ := json.Marshal(response{Handled: handled})
		_, _ = conn.Write(append(b, '\n'))
	}()
	line, err := bufio.NewReaderSize(conn, maxRequest).ReadSlice('\n')
	if err != nil {
		return
	}
	var req request
	if err := json.Unmarshal(line, &req); err != nil || req.V != protoVersion {
		return
	}
	handled = s.c.Capture(pid, req.URL)
}

func (s *Server) Close() {
	s.mu.Lock()
	s.done = true
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}
