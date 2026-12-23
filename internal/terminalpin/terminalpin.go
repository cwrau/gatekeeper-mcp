// Package terminalpin raises the phone request for a card PIN that gpg-agent asks a person for at the laptop.
package terminalpin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/cwrau/gatekeeper-mcp/internal/pinremote"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
	"github.com/cwrau/gatekeeper-mcp/internal/sshagent"
)

const (
	maxCommand   = 500
	maxDirectory = 300
	maxProgram   = 64
	triesTimeout = 30 * time.Second
	agentTimeout = 5 * time.Second
	shownBelow   = pinunlock.TriesShownBelow
)

var cardPrograms = []string{"gpg", "gpg2", "gpgsm", "ssh"}

type Process struct {
	Name      string
	Parent    int
	Command   []string
	Directory string
	Caller    sshagent.Caller
	Wrapper   bool
}

type Prompter struct {
	Enabled  func() bool
	Self     int
	Look     func(pid int) (Process, bool)
	AgentPID func(context.Context) (int, error)
	Unlock   func(context.Context, pinremote.TerminalCall) ([]byte, string, error)
	Tries    func(ctx context.Context, serial string) (int, error)
	Report   func(id, state string, used bool, triesAfter int)
	Proof    func(ctx context.Context, serial string, signs int) (bool, error)

	VerifyWanted func(id string) bool
	Verify       func(ctx context.Context, serial string, pin []byte) (bool, error)
	Verified     func(id string)

	mu    sync.Mutex
	cards map[string]card
}

type card struct {
	prompts int
	most    int
}

func (p *Prompter) card(serial string, change func(*card)) card {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cards == nil {
		p.cards = map[string]card{}
	}
	c := p.cards[serial]
	was := c
	change(&c)
	p.cards[serial] = c
	return was
}

func (p *Prompter) Skipped(req pinunlock.Prompt) {
	p.card(req.Serial, func(c *card) { c.prompts++ })
}

func (p *Prompter) Prompt(ctx context.Context, req pinunlock.Prompt) ([]byte, func(pinunlock.Handover), error) {
	turn := p.card(req.Serial, func(c *card) { c.prompts++ }).prompts + 1
	prompt, err := p.describe(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	pin, id, err := p.Unlock(ctx, pinremote.TerminalCall{Serial: req.Serial, Tries: req.Tries, Prompt: prompt})
	if err != nil {
		return nil, nil, err
	}
	var again []byte
	if p.VerifyWanted(id) {
		again = bytes.Clone(pin)
	}
	return pin, func(h pinunlock.Handover) {
		switch h {
		case pinunlock.HandoverUsed:
			go func() {
				defer clear(again)
				p.report(id, req, turn, again)
			}()
			return
		case pinunlock.HandoverDropped:
			p.Report(id, pinremote.StateFailed, false, -1)
		default:
			p.Report(id, pinremote.StateFailed, true, -1)
		}
		clear(again)
	}, nil
}

func (p *Prompter) describe(ctx context.Context, req pinunlock.Prompt) (pinremote.TerminalPrompt, error) {
	var none pinremote.TerminalPrompt
	if p.Enabled == nil || !p.Enabled() {
		return none, errors.New("phone signing is off")
	}
	wrapper, ok := p.Look(req.Peer)
	if !ok || !wrapper.Wrapper {
		return none, fmt.Errorf("process %d (%s) is not this gatekeeper's pinentry wrapper", req.Peer, p.name(req.Peer))
	}
	pid, err := p.AgentPID(ctx)
	if err != nil {
		return none, fmt.Errorf("asking gpg-agent for its process: %w", err)
	}
	if pid != wrapper.Parent {
		return none, fmt.Errorf("the pinentry wrapper was not started by the running gpg-agent: its parent is process %d (%s), gpg-agent says it is %d", wrapper.Parent, p.name(wrapper.Parent), pid)
	}
	owner, ok := p.Look(req.Owner)
	switch {
	case ok && !slices.Contains(cardPrograms, owner.Name):
		return none, fmt.Errorf("%s is asked for on the phone only for gpg and ssh", owner.Name)
	case !ok:
		return none, errors.New("the program that needs the card is unknown")
	case req.Owner == p.Self:
		return none, errors.New("gatekeeper needs the card itself")
	case owner.Caller.Agent:
		return none, errors.New("an agent needs the card")
	}
	program, command := owner.Name, owner.Command
	if parent, ok := p.Look(owner.Parent); ok && parent.Name == "git" {
		program, command = parent.Name, parent.Command
	}
	return pinremote.TerminalPrompt{
		Program:   clean(program, maxProgram),
		Command:   clean(strings.Join(command, " "), maxCommand),
		Directory: clean(owner.Directory, maxDirectory),
		Caller:    owner.Caller.Name,
	}, nil
}

func (p *Prompter) verified(id, serial string, pin []byte) bool {
	ctx, cancel := context.WithTimeout(context.Background(), triesTimeout)
	defer cancel()
	ok, err := p.Verify(ctx, serial, pin)
	if err != nil {
		slog.Info("the card could not check the PIN from the phone again", "reason", err)
	}
	if ok {
		p.Verified(id)
	}
	return ok
}

func (p *Prompter) name(pid int) string {
	if v, ok := p.Look(pid); ok {
		return clean(v.Name, maxProgram)
	}
	return "unknown"
}

func (p *Prompter) report(id string, req pinunlock.Prompt, turn int, again []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), triesTimeout)
	defer cancel()
	after, err := p.Tries(ctx, req.Serial)
	if err != nil {
		p.Report(id, pinremote.StateFailed, true, -1)
		return
	}
	if after < req.Tries {
		p.Report(id, pinremote.StateWrongPIN, true, after)
		return
	}
	proven, err := p.Proof(ctx, req.Serial, req.Signs)
	if err != nil {
		slog.Info("the card could not confirm the PIN from the phone", "reason", err)
	}
	seen := p.card(req.Serial, func(c *card) {
		if proven && c.prompts == turn {
			c.most = max(c.most, after)
		}
	})
	atLeast := req.Tries >= shownBelow
	switch {
	case seen.prompts != turn, proven && after >= shownBelow && again != nil && !p.verified(id, req.Serial, again):
		p.Report(id, pinremote.StateFailed, true, -1)
	case proven:
		p.Report(id, pinremote.StateUnlocked, true, after)
	case atLeast && seen.most == 0:
		p.Report(id, pinremote.StateFailed, true, -1)
	case atLeast && after < seen.most:
		p.Report(id, pinremote.StateWrongPIN, true, after)
	default:
		p.Report(id, pinremote.StateFailed, true, after)
	}
}

func clean(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if len(s) > limit {
		s = strings.ToValidUTF8(s[:limit], "")
	}
	return s
}

func AgentPID(ctx context.Context) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, agentTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "gpg-connect-agent", "--no-autostart", "GETINFO pid", "/bye").Output()
	if err != nil {
		if exit, ok := errors.AsType[*exec.ExitError](err); ok {
			return 0, fmt.Errorf("gpg-connect-agent: %w: %s", err, clean(strings.TrimSpace(string(exit.Stderr)), maxCommand))
		}
		return 0, fmt.Errorf("gpg-connect-agent: %w", err)
	}
	for l := range strings.SplitSeq(string(out), "\n") {
		if v, ok := strings.CutPrefix(l, "D "); ok {
			return strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return 0, fmt.Errorf("gpg-connect-agent: gpg-agent did not name its process: %s", clean(strings.TrimSpace(string(out)), maxCommand))
}

func Look(pid int) (Process, bool) {
	dir := "/proc/" + strconv.Itoa(pid)
	comm, err := os.ReadFile(dir + "/comm")
	if pid <= 1 || err != nil {
		return Process{}, false
	}
	out := Process{Name: strings.TrimSuffix(string(comm), "\n"), Caller: sshagent.CallerOf(pid)}
	if b, err := os.ReadFile(dir + "/status"); err == nil {
		for l := range strings.SplitSeq(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "PPid:"); ok {
				out.Parent, _ = strconv.Atoi(strings.TrimSpace(v))
			}
		}
	}
	if b, err := os.ReadFile(dir + "/cmdline"); err == nil && len(b) > 0 {
		out.Command = strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
	}
	out.Directory, _ = os.Readlink(dir + "/cwd")
	exe, err1 := os.Stat(dir + "/exe")
	self, err2 := os.Stat("/proc/self/exe")
	out.Wrapper = err1 == nil && err2 == nil && os.SameFile(exe, self)
	return out, true
}
