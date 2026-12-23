package pinunlock

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"time"
)

const (
	EventPrompt   Event = "prompt"
	maxPrompts          = 2
	promptMaxWait       = 10 * time.Minute
)

type Prompt struct {
	Peer   int
	Owner  int
	Serial string
	Tries  int
}

type Prompter interface {
	Prompt(ctx context.Context, p Prompt) (pin []byte, delivered func(), err error)
}

func (s *Server) SetPrompter(p Prompter, timeout time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prompter, s.promptTimeout = p, timeout
}

func (s *Server) servePrompt(conn net.Conn, peer int, req request) {
	s.mu.Lock()
	p, timeout := s.prompter, s.promptTimeout
	s.mu.Unlock()
	if p == nil || s.prompts.Add(1) > maxPrompts {
		if p != nil {
			s.prompts.Add(-1)
		}
		_, _ = conn.Write([]byte("{}\n"))
		return
	}
	defer s.prompts.Add(-1)
	_ = conn.SetDeadline(time.Now().Add(timeout + signMargin))
	ctx, cancel := context.WithTimeout(s.ctx, timeout)
	defer cancel()
	go func() {
		_, _ = io.Copy(io.Discard, conn)
		cancel()
	}()
	pin, delivered, err := p.Prompt(ctx, Prompt{Peer: peer, Owner: req.PID, Serial: req.Serial, Tries: req.Tries})
	defer clear(pin)
	if err != nil || pin == nil {
		if err != nil {
			slog.Info("the PIN was not asked for on the phone", "reason", err)
		}
		_, _ = conn.Write([]byte("{}\n"))
		return
	}
	err = writeAnswer(conn, pin)
	if delivered != nil && err == nil {
		delivered()
	}
}

func askPrompt(ctx context.Context, dial func(string) (net.Conn, error), socket string, req request) []byte {
	if dial == nil {
		dial = DialSocket
	}
	conn, err := dial(socket)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(promptMaxWait))
	b, err := json.Marshal(req)
	if err != nil {
		return nil
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return nil
	}
	buf, err := bufio.NewReaderSize(conn, maxAnswer).ReadSlice('\n')
	defer clear(buf)
	if err != nil {
		return nil
	}
	var resp response
	if err := json.Unmarshal(bytes.TrimSuffix(buf, []byte{'\n'}), &resp); err != nil || len(resp.PIN) == 0 || len(resp.PIN) > maxPIN {
		clear(resp.PIN)
		return nil
	}
	if ctx.Err() != nil {
		clear(resp.PIN)
		return nil
	}
	return resp.PIN
}
