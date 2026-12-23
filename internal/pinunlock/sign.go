package pinunlock

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"time"
)

const (
	EventSign      Event = "sign"
	EventResult    Event = "result"
	EventOpen      Event = "open"
	MaxSignPayload       = 64 << 10
	maxSignKey           = 256
	maxSignAnswer        = 16 << 10
	signMargin           = 30 * time.Second
	maxOpens             = 4
	openMax              = 20 * time.Minute
)

type SignAnswer struct {
	Armor    string `json:"armor,omitempty"`
	Status   string `json:"status,omitempty"`
	Error    string `json:"error,omitempty"`
	Fallback bool   `json:"fallback,omitempty"`
	Note     string `json:"note,omitempty"`
	Retry    string `json:"retry,omitempty"`
}

type Result struct {
	OK     bool `json:"ok,omitempty"`
	BadPIN bool `json:"bad_pin,omitempty"`
}

type Signer interface {
	Sign(ctx context.Context, handle, key string, payload []byte) SignAnswer
	Result(handle string, r Result)
	Open(pid int) (handle string, end func(), err error)
}

func (s *Server) serveOpen(conn net.Conn, pid int) {
	s.mu.Lock()
	sg := s.signer
	s.mu.Unlock()
	if sg == nil || s.opens.Add(1) > maxOpens {
		if sg != nil {
			s.opens.Add(-1)
		}
		_, _ = conn.Write([]byte("{}\n"))
		return
	}
	defer s.opens.Add(-1)
	handle, end, err := sg.Open(pid)
	if err != nil {
		_, _ = conn.Write([]byte("{}\n"))
		return
	}
	defer end()
	b, err := json.Marshal(response{Handle: handle})
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Now().Add(openMax))
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, conn)
}

func Open(dial func(string) (net.Conn, error), environ []string) (handle string, closeRun func(), ok bool) {
	sock := DefaultSocket(environ)
	if sock == "" {
		return "", nil, false
	}
	if dial == nil {
		dial = DialSocket
	}
	conn, err := dial(sock)
	if err != nil {
		return "", nil, false
	}
	_ = conn.SetDeadline(time.Now().Add(answerTimeout))
	b, err := json.Marshal(request{V: protoVersion, Event: EventOpen})
	if err == nil {
		_, err = conn.Write(append(b, '\n'))
	}
	var line []byte
	if err == nil {
		line, err = bufio.NewReaderSize(conn, maxAnswer+1).ReadSlice('\n')
	}
	var resp response
	if err != nil || json.Unmarshal(line, &resp) != nil || !ValidHandle(resp.Handle) {
		_ = conn.Close()
		return "", nil, false
	}
	_ = conn.SetDeadline(time.Time{})
	return resp.Handle, func() { _ = conn.Close() }, true
}

func (s *Server) SetSigner(sg Signer, timeout time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signer, s.signTimeout = sg, timeout
}

func validSignKey(k string) bool {
	if k == "" || len(k) > maxSignKey {
		return false
	}
	for i := range len(k) {
		if c := k[i]; c < ' ' || c > '~' {
			return false
		}
	}
	return true
}

func (s *Server) serveSign(conn net.Conn, req request) {
	s.mu.Lock()
	sg, timeout := s.signer, s.signTimeout
	s.mu.Unlock()
	ans := SignAnswer{Fallback: true}
	if sg != nil {
		_ = conn.SetDeadline(time.Now().Add(timeout + signMargin))
		ctx, cancel := context.WithTimeout(s.ctx, timeout)
		ans = sg.Sign(ctx, req.Handle, req.Key, req.Payload)
		cancel()
	}
	b, err := json.Marshal(ans)
	if err != nil {
		return
	}
	_, _ = conn.Write(append(b, '\n'))
}

func (s *Server) serveResult(conn net.Conn, req request) {
	s.mu.Lock()
	sg := s.signer
	s.mu.Unlock()
	if sg != nil && req.Result != nil {
		sg.Result(req.Handle, *req.Result)
	}
	_, _ = conn.Write([]byte("{}\n"))
}

func ReportResult(dial func(string) (net.Conn, error), environ []string, r Result) bool {
	handle, ours := OurHandle(environ)
	sock := DefaultSocket(environ)
	if !ours || !ValidHandle(handle) || sock == "" {
		return false
	}
	Ask(dial, sock, request{V: protoVersion, Handle: handle, Event: EventResult, Result: &r})
	return true
}

func RequestSign(dial func(string) (net.Conn, error), environ []string, key string, payload []byte, timeout time.Duration) (SignAnswer, bool) {
	handle, ours := OurHandle(environ)
	sock := DefaultSocket(environ)
	if !ours || !ValidHandle(handle) || sock == "" || !validSignKey(key) || len(payload) == 0 || len(payload) > MaxSignPayload {
		return SignAnswer{}, false
	}
	if dial == nil {
		dial = DialSocket
	}
	conn, err := dial(sock)
	if err != nil {
		return SignAnswer{}, false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout + 2*signMargin))
	b, err := json.Marshal(request{V: protoVersion, Handle: handle, Event: EventSign, Key: key, Payload: payload})
	if err != nil {
		return SignAnswer{}, false
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return SignAnswer{}, false
	}
	buf, err := io.ReadAll(io.LimitReader(conn, maxSignAnswer))
	if err != nil {
		return SignAnswer{}, false
	}
	line, _, ok := bytes.Cut(buf, []byte{'\n'})
	if !ok {
		return SignAnswer{}, false
	}
	var ans SignAnswer
	if err := json.Unmarshal(line, &ans); err != nil {
		return SignAnswer{}, false
	}
	return ans, true
}
