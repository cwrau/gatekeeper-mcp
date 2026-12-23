package pinunlock

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	childGrace    = 2 * time.Second
	defaultTries  = 3
	minPhoneTries = 2
	userPINPrompt = "PIN"
	triesLine     = "Remaining attempts:"
	openPGPPrompt = "Please unlock the card"
	counterLine   = "Counter:"
	NoSignCounter = -1

	TriesShownBelow = 3
)

type pinentryChild struct {
	cmd   *exec.Cmd
	in    io.WriteCloser
	lines chan []byte
}

func startChild(path string, args, environ []string, stderr io.Writer) (*pinentryChild, []byte, bool) {
	cmd := exec.Command(path, args...)
	cmd.Env, cmd.Stderr = environ, stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, false
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, false
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, false
	}
	c := &pinentryChild{cmd: cmd, in: in, lines: make(chan []byte, 16)}
	go func() {
		readLines(out, c.lines)
		_ = cmd.Wait()
		close(c.lines)
	}()
	greeting, ok := <-c.lines
	if !ok || !bytes.HasPrefix(greeting, []byte("OK")) {
		c.kill()
		return nil, nil, false
	}
	return c, greeting, true
}

func readLines(r io.Reader, out chan<- []byte) {
	br := bufio.NewReader(r)
	for {
		l, err := br.ReadBytes('\n')
		if len(l) > 0 && err == nil {
			out <- l
		}
		if err != nil {
			return
		}
	}
}

func (c *pinentryChild) send(line []byte) bool {
	_, err := c.in.Write(line)
	return err == nil
}

func (c *pinentryChild) kill() {
	_ = c.cmd.Process.Signal(syscall.SIGTERM)
	_ = c.in.Close()
	force := time.AfterFunc(childGrace, func() { _ = c.cmd.Process.Kill() })
	defer force.Stop()
	for l := range c.lines {
		clear(l)
	}
}

func final(line []byte) bool {
	return bytes.HasPrefix(line, []byte("OK")) || bytes.HasPrefix(line, []byte("ERR"))
}

type proxy struct {
	e      WrapperEnv
	path   string
	socket string
	child  *pinentryChild
	parent chan []byte
	setup  [][]byte
	desc   string
	prompt string
	repeat bool
	owner  int
}

func runProxy(e WrapperEnv, path, socket string) bool {
	child, greeting, ok := startChild(path, e.Args, e.Environ, e.Stderr)
	if !ok {
		return false
	}
	p := &proxy{e: e, path: path, socket: socket, child: child, parent: make(chan []byte)}
	defer func() {
		if p.child != nil {
			p.child.kill()
		}
	}()
	done := make(chan struct{})
	defer close(done)
	go func() {
		br := bufio.NewReader(e.Stdin)
		for {
			l, err := br.ReadBytes('\n')
			if err != nil {
				close(p.parent)
				return
			}
			select {
			case p.parent <- l:
			case <-done:
				return
			}
		}
	}()
	p.reply(greeting)
	for line := range p.parent {
		if p.command(line) {
			break
		}
	}
	return true
}

func (p *proxy) reply(line []byte) { _, _ = p.e.Stdout.Write(line) }

func (p *proxy) replyText(s string) { p.reply([]byte(s + "\n")) }

func (p *proxy) respawn() bool {
	if p.child != nil {
		return true
	}
	c, _, ok := startChild(p.path, p.e.Args, p.e.Environ, p.e.Stderr)
	if !ok {
		return false
	}
	p.child = c
	for _, l := range p.setup {
		if !c.send(l) {
			return false
		}
		for r := range c.lines {
			if final(r) {
				break
			}
		}
	}
	return true
}

func (p *proxy) command(line []byte) (done bool) {
	verb, arg, _ := strings.Cut(strings.TrimRight(string(line), "\r\n"), " ")
	verb = strings.ToUpper(verb)
	if verb == "BYE" && p.child == nil {
		p.replyText("OK closing connection")
		return true
	}
	if !p.respawn() {
		p.replyText(errCanceled)
		return false
	}
	p.note(verb, arg, line)
	if reply, refused := p.refuseAgent(verb, arg); refused {
		p.replyText(reply)
		return false
	}
	if verb == "GETPIN" {
		if tries, ok := p.phoneTries(); ok {
			req := request{V: protoVersion, Event: EventPrompt, PID: p.owner, Serial: PromptSerial(p.desc), Tries: tries, Signs: p.signatures()}
			if tries >= minPhoneTries {
				return p.race(line, req)
			}
			go func() { clear(Ask(p.e.Dial, p.socket, req)) }()
		}
	}
	return p.forward(line) || verb == "BYE"
}

func (p *proxy) refuseAgent(verb, arg string) (string, bool) {
	if verb != "GETPIN" && verb != "CONFIRM" && verb != "MESSAGE" {
		return "", false
	}
	agent := p.e.Agent
	if agent == nil {
		agent = agentProcess
	}
	if p.owner <= 0 || !agent(p.owner) {
		return "", false
	}
	if verb == "MESSAGE" || verb == "CONFIRM" && strings.Contains(arg, "--one-button") {
		return "OK", true
	}
	return errCanceled, true
}

func (p *proxy) note(verb, arg string, line []byte) {
	switch {
	case verb == "SETDESC":
		if d, err := unescape(arg); err == nil {
			p.desc = string(d)
		}
	case verb == "SETPROMPT":
		if d, err := unescape(arg); err == nil {
			p.prompt = string(d)
		}
	case verb == "SETREPEAT":
		p.repeat = true
	case verb == "RESET":
		p.desc, p.prompt, p.repeat = "", "", false
	case verb == "OPTION" && strings.HasPrefix(arg, "owner="):
		pid, _, _ := strings.Cut(strings.TrimPrefix(arg, "owner="), "/")
		p.owner, _ = strconv.Atoi(pid)
	}
	if verb == "OPTION" || verb == "RESET" || strings.HasPrefix(verb, "SET") {
		p.setup = append(p.setup, bytes.Clone(line))
	}
}

func (p *proxy) phoneTries() (int, bool) {
	if p.prompt != userPINPrompt || p.repeat || p.owner <= 0 || PromptSerial(p.desc) == "" || !strings.Contains(p.desc, openPGPPrompt) {
		return 0, false
	}
	for _, never := range []string{"Admin", "New PIN", "Repeat this"} {
		if strings.Contains(p.desc, never) {
			return 0, false
		}
	}
	tries := defaultTries
	for l := range strings.SplitSeq(p.desc, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), triesLine); ok {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return 0, false
			}
			tries = n
		}
	}
	return tries, tries > 0
}

func fullTries(desc string) bool {
	return strings.Contains(desc, openPGPPrompt) && !strings.Contains(desc, triesLine)
}

func (p *proxy) signatures() int {
	for l := range strings.SplitSeq(p.desc, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), counterLine); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
				return n
			}
			return NoSignCounter
		}
	}
	return 0
}

func (p *proxy) forward(line []byte) (done bool) {
	if !p.child.send(line) {
		p.replyText(errCanceled)
		return true
	}
	for r := range p.child.lines {
		p.reply(r)
		isFinal, inquiry := final(r), bytes.HasPrefix(r, []byte("INQUIRE "))
		clear(r)
		switch {
		case isFinal:
			return false
		case inquiry && !p.answerInquiry():
			return true
		}
	}
	p.child = nil
	p.replyText(errCanceled)
	return false
}

func (p *proxy) answerInquiry() bool {
	for l := range p.parent {
		s := strings.TrimRight(string(l), "\r\n")
		if !p.child.send(l) {
			return false
		}
		if s == "END" || s == "CAN" {
			return true
		}
	}
	return false
}

func (p *proxy) race(line []byte, req request) (done bool) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	phone := make(chan *phoneAnswer, 1)
	go func() { phone <- askPrompt(ctx, p.e.Dial, p.socket, req) }()
	pending := phone
	defer func() {
		if pending != nil {
			cancel()
			(<-pending).end(ackDropped)
		}
	}()
	if !p.child.send(line) {
		p.replyText(errCanceled)
		return true
	}
	var held [][]byte
	defer func() {
		for _, h := range held {
			clear(h)
		}
	}()
	for {
		select {
		case r, ok := <-p.child.lines:
			if !ok {
				p.child = nil
				p.replyText(errCanceled)
				return false
			}
			held = append(held, r)
			if bytes.HasPrefix(r, []byte("INQUIRE ")) {
				for _, h := range held {
					p.reply(h)
				}
				held = held[:0]
				if !p.answerInquiry() {
					return true
				}
			}
			if final(r) {
				for _, h := range held {
					p.reply(h)
				}
				return false
			}
		case answer := <-pending:
			pending = nil
			if answer == nil {
				continue
			}
			p.child.kill()
			p.child = nil
			err := writeData(p.e.Stdout, answer.pin)
			if err == nil {
				_, err = io.WriteString(p.e.Stdout, "OK\n")
			}
			if err != nil {
				clear(answer.pin)
				_ = answer.conn.Close()
				return true
			}
			answer.end(ackUsed)
			return false
		case _, ok := <-p.parent:
			if !ok {
				return true
			}
		}
	}
}

func canDial(e WrapperEnv, socket string) bool {
	if socket == "" {
		return false
	}
	dial := e.Dial
	if dial == nil {
		dial = DialSocket
	}
	c, err := dial(socket)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}
