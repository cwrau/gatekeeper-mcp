package pinunlock

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	Signs  int
}

type Handover int

const (
	HandoverUnknown Handover = iota
	HandoverUsed
	HandoverDropped
)

const (
	ackUsed    = '+'
	ackDropped = '-'
	ackTimeout = 5 * time.Second
)

type Prompter interface {
	Prompt(ctx context.Context, p Prompt) (pin []byte, handed func(Handover), err error)
	Skipped(p Prompt)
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
	prompt := Prompt{Peer: peer, Owner: req.PID, Serial: req.Serial, Tries: req.Tries, Signs: req.Signs}
	if p == nil || s.prompts.Add(1) > maxPrompts {
		if p != nil {
			s.prompts.Add(-1)
			p.Skipped(prompt)
		}
		reason := "no prompter is set up"
		if p != nil {
			reason = fmt.Sprintf("%d PIN requests are already waiting", maxPrompts)
		}
		slog.Info("the PIN was not asked for on the phone", "reason", reason)
		_, _ = conn.Write([]byte("{}\n"))
		return
	}
	defer s.prompts.Add(-1)
	_ = conn.SetDeadline(time.Now().Add(timeout + signMargin))
	ctx, cancel := context.WithTimeout(s.ctx, timeout)
	defer cancel()
	acks := make(chan byte, 1)
	go func() {
		defer cancel()
		defer close(acks)
		b := make([]byte, 1)
		if n, _ := conn.Read(b); n == 1 {
			acks <- b[0]
		}
	}()
	pin, handed, err := p.Prompt(ctx, prompt)
	defer clear(pin)
	if err != nil || pin == nil {
		if err != nil {
			slog.Info("the PIN was not asked for on the phone", "reason", err)
		}
		_, _ = conn.Write([]byte("{}\n"))
		return
	}
	err = writeAnswer(conn, pin)
	if handed == nil {
		return
	}
	if err != nil {
		handed(HandoverDropped)
		return
	}
	handed(handover(acks))
}

func handover(acks <-chan byte) Handover {
	t := time.NewTimer(ackTimeout)
	defer t.Stop()
	select {
	case b := <-acks:
		switch b {
		case ackUsed:
			return HandoverUsed
		case ackDropped:
			return HandoverDropped
		}
	case <-t.C:
	}
	return HandoverUnknown
}

type phoneAnswer struct {
	pin  []byte
	conn net.Conn
}

func (a *phoneAnswer) end(ack byte) {
	if a == nil {
		return
	}
	clear(a.pin)
	_, _ = a.conn.Write([]byte{ack})
	_ = a.conn.Close()
}

func askPrompt(ctx context.Context, dial func(string) (net.Conn, error), socket string, req request) (answer *phoneAnswer) {
	if dial == nil {
		dial = DialSocket
	}
	conn, err := dial(socket)
	if err != nil {
		return nil
	}
	drop := func() { (&phoneAnswer{conn: conn}).end(ackDropped) }
	stop := context.AfterFunc(ctx, drop)
	defer func() {
		if stop() && answer == nil {
			drop()
		}
	}()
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
	return &phoneAnswer{pin: resp.PIN, conn: conn}
}
