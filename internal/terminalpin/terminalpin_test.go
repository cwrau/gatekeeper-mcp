package terminalpin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/pinremote"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
	"github.com/cwrau/gatekeeper-mcp/internal/sshagent"
)

type rig struct {
	p        *Prompter
	procs    map[int]Process
	calls    []pinremote.TerminalCall
	reports  chan string
	after    int
	triesErr error
}

func newRig() *rig {
	r := &rig{reports: make(chan string, 1), after: 3}
	r.procs = map[int]Process{
		100: {Name: "gatekeeper", Parent: 10, Wrapper: true},
		200: {Name: "gpg", Parent: 201, Command: []string{"gpg", "-bsau", "KEY"}, Directory: "/home/u/example", Caller: sshagent.Caller{Name: "app-terminal.scope"}},
		201: {Name: "git", Command: []string{"git", "commit", "-m", "a\nb"}},
		300: {Name: "ssh", Parent: 301, Command: []string{"ssh", "git@git.example.com"}, Directory: "/home/u", Caller: sshagent.Caller{Name: "app-terminal.scope"}},
		301: {Name: "zsh", Command: []string{"zsh"}},
	}
	r.p = &Prompter{
		Enabled:  func() bool { return true },
		Self:     999,
		AgentPID: func(context.Context) (int, error) { return 10, nil },
		Look: func(pid int) (Process, bool) {
			v, ok := r.procs[pid]
			return v, ok
		},
		Unlock: func(_ context.Context, c pinremote.TerminalCall) ([]byte, string, error) {
			r.calls = append(r.calls, c)
			return []byte("123456"), "id1", nil
		},
		Tries:  func(context.Context, string) (int, error) { return r.after, r.triesErr },
		Report: func(id, state string, used bool, _ int) { r.reports <- fmt.Sprintf("%s %s %t", id, state, used) },
		Settle: time.Millisecond,
	}
	return r
}

func (r *rig) prompt(owner int) ([]byte, func(bool), error) {
	return r.p.Prompt(context.Background(), pinunlock.Prompt{Peer: 100, Owner: owner, Serial: "1", Tries: 3})
}

func TestTheDaemonDescribesTheCommandItself(t *testing.T) {
	r := newRig()
	for owner, want := range map[int]pinremote.TerminalPrompt{
		200: {Program: "git", Command: "git commit -m a b", Directory: "/home/u/example", Caller: "app-terminal.scope"},
		300: {Program: "ssh", Command: "ssh git@git.example.com", Directory: "/home/u", Caller: "app-terminal.scope"},
	} {
		r.calls = nil
		pin, _, err := r.prompt(owner)
		if err != nil || string(pin) != "123456" {
			t.Fatalf("%q %v", pin, err)
		}
		if c := r.calls[0]; c.Prompt != want || c.Serial != "1" || c.Tries != 3 {
			t.Fatalf("call %+v", c)
		}
	}
}

func TestOnlyThePinentryOfGPGAgentForAPersonAsksThePhone(t *testing.T) {
	for name, change := range map[string]func(*rig) int{
		"disabled":           func(r *rig) int { r.p.Enabled = func() bool { return false }; return 200 },
		"not the wrapper":    func(r *rig) int { r.procs[100] = Process{Name: "evil", Parent: 10}; return 200 },
		"not from gpg-agent": func(r *rig) int { r.p.AgentPID = func(context.Context) (int, error) { return 11, nil }; return 200 },
		"no gpg-agent": func(r *rig) int {
			r.p.AgentPID = func(context.Context) (int, error) { return 0, errors.New("none") }
			return 200
		},
		"another program":   func(r *rig) int { v := r.procs[200]; v.Name = "gpg-connect-age"; r.procs[200] = v; return 200 },
		"agent":             func(r *rig) int { v := r.procs[200]; v.Caller.Agent = true; r.procs[200] = v; return 200 },
		"gatekeeper itself": func(r *rig) int { r.p.Self = 200; return 200 },
		"gone":              func(*rig) int { return 4242 },
	} {
		r := newRig()
		pin, _, err := r.prompt(change(r))
		if pin != nil || err == nil || len(r.calls) != 0 {
			t.Errorf("%s: pin %q err %v calls %d", name, pin, err, len(r.calls))
		}
	}
}

func TestTheResultIsReportedFromTheCardCounter(t *testing.T) {
	for want, set := range map[string]func(*rig){
		"id1 unlocked true":  func(*rig) {},
		"id1 wrong_pin true": func(r *rig) { r.after = 2 },
		"id1 failed true":    func(r *rig) { r.triesErr = errors.New("no card") },
	} {
		r := newRig()
		set(r)
		_, handed, err := r.prompt(200)
		if err != nil {
			t.Fatal(err)
		}
		handed(true)
		select {
		case got := <-r.reports:
			if got != want {
				t.Errorf("%q, want %q", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no report")
		}
	}
}

func (r *rig) result(t *testing.T, before, after int, between func()) string {
	t.Helper()
	_, handed, err := r.p.Prompt(context.Background(), pinunlock.Prompt{Peer: 100, Owner: 200, Serial: "1", Tries: before})
	if err != nil {
		t.Fatal(err)
	}
	if between != nil {
		between()
	}
	r.after = after
	handed(true)
	select {
	case got := <-r.reports:
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("no report")
		return ""
	}
}

func TestARefusedPINIsNeverReportedAsAccepted(t *testing.T) {
	const unlocked, wrong, failed = "id1 unlocked true", "id1 wrong_pin true", "id1 failed true"
	type step struct {
		before, after int
		want          string
	}
	for name, steps := range map[string][]step{
		"standard card":                  {{3, 3, unlocked}, {3, 2, wrong}, {2, 3, unlocked}, {2, 1, wrong}},
		"five tries, first use refused":  {{3, 4, failed}, {3, 3, wrong}, {3, 2, wrong}, {2, 5, unlocked}, {3, 4, wrong}},
		"five tries, first use accepted": {{3, 5, failed}, {3, 5, unlocked}, {3, 4, wrong}},
		"the card did not check it":      {{2, 2, failed}},
	} {
		r := newRig()
		for i, s := range steps {
			if got := r.result(t, s.before, s.after, nil); got != s.want {
				t.Errorf("%s, step %d: %q, want %q", name, i, got, s.want)
			}
		}
	}
}

func TestAnotherPromptForTheCardMakesTheResultUnknown(t *testing.T) {
	r := newRig()
	again := func(serial string) func() {
		return func() {
			_, _, _ = r.p.Prompt(context.Background(), pinunlock.Prompt{Peer: 100, Owner: 200, Serial: serial, Tries: 2})
		}
	}
	if got := r.result(t, 3, 3, again("1")); got != "id1 failed true" {
		t.Errorf("same card: %q", got)
	}
	if got := r.result(t, 3, 3, again("2")); got != "id1 unlocked true" {
		t.Errorf("another card: %q", got)
	}
}

func TestAPINThatCameTooLateIsReportedAsUnused(t *testing.T) {
	r := newRig()
	_, handed, err := r.prompt(200)
	if err != nil {
		t.Fatal(err)
	}
	handed(false)
	select {
	case got := <-r.reports:
		if got != "id1 failed false" {
			t.Fatalf("%q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no report")
	}
}

func TestLookReadsTheProcess(t *testing.T) {
	v, ok := Look(os.Getpid())
	if !ok || !v.Wrapper || v.Parent != os.Getppid() || len(v.Command) == 0 || v.Directory == "" || v.Name == "" {
		t.Fatalf("%+v %v", v, ok)
	}
	if _, ok := Look(0); ok {
		t.Fatal("pid 0")
	}
}

func TestAgentPIDNamesTheRunningGPGAgent(t *testing.T) {
	for _, p := range []string{"gpg-agent", "gpg-connect-agent", "gpgconf"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skipf("%s is not installed", p)
		}
	}
	home, err := os.MkdirTemp("", "gk-gpg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	t.Setenv("GNUPGHOME", home)
	if _, err := AgentPID(context.Background()); err == nil {
		t.Fatal("an agent was named before one was started")
	}
	if err := os.WriteFile(home+"/gpg-agent.conf", []byte("disable-scdaemon\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exec.Command("gpgconf", "--homedir", home, "--kill", "gpg-agent").Run() })
	if out, err := exec.Command("gpgconf", "--launch", "gpg-agent").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	pid, err := AgentPID(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := Look(pid); !ok || v.Name != "gpg-agent" {
		t.Fatalf("%d %+v", pid, v)
	}
}
