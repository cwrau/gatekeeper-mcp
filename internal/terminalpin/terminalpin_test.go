package terminalpin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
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
	proof    func(signs int) (bool, error)
	wanted   bool
	accept   string
	checked  []string
	verified int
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
		Proof:  func(_ context.Context, _ string, signs int) (bool, error) { return r.proof(signs) },

		VerifyWanted: func(string) bool { return r.wanted },
		Verified:     func(string) { r.verified++ },
		Verify: func(_ context.Context, serial string, pin []byte) (bool, error) {
			r.checked = append(r.checked, serial+" "+string(pin))
			return string(pin) == r.accept, nil
		},
	}
	r.proof = func(int) (bool, error) { return true, nil }
	return r
}

func (r *rig) prompt(owner int) ([]byte, func(pinunlock.Handover), error) {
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
		handed(pinunlock.HandoverUsed)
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
	handed(pinunlock.HandoverUsed)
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
		proven        bool
		want          string
	}
	for name, steps := range map[string][]step{
		"standard card":                    {{3, 3, true, unlocked}, {3, 2, false, wrong}, {2, 3, true, unlocked}, {2, 1, false, wrong}},
		"five tries, first use refused":    {{3, 4, false, failed}, {3, 3, false, failed}, {3, 2, false, wrong}, {2, 5, true, unlocked}, {3, 4, false, wrong}},
		"five tries, first use accepted":   {{3, 5, true, unlocked}, {3, 5, true, unlocked}, {3, 4, false, wrong}},
		"five tries, reset after a refuse": {{3, 4, false, failed}, {3, 4, false, failed}},
		"a full counter proves nothing":    {{3, 3, false, failed}, {2, 3, false, failed}},
		"the card did not check it":        {{2, 2, false, failed}},
		"a refusal beats the proof":        {{3, 2, true, wrong}},
	} {
		r := newRig()
		for i, s := range steps {
			r.proof = func(int) (bool, error) { return s.proven, nil }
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
	if got := r.result(t, 3, 3, func() { r.p.Skipped(pinunlock.Prompt{Serial: "1"}) }); got != "id1 failed true" {
		t.Errorf("a prompt nobody was asked for: %q", got)
	}
	r.proof = func(int) (bool, error) { again("1")(); return true, nil }
	if got := r.result(t, 3, 3, nil); got != "id1 failed true" {
		t.Errorf("a prompt while the card is asked: %q", got)
	}
}

func TestAPINToSaveIsCheckedAgainByTheCard(t *testing.T) {
	const unlocked, wrong, failed = "id1 unlocked true", "id1 wrong_pin true", "id1 failed true"
	for name, c := range map[string]struct {
		wanted, proven bool
		accept         string
		before, after  int
		want           string
		checks         int
		verified       int
	}{
		"accepted":                       {true, true, "123456", 3, 3, unlocked, 1, 1},
		"accepted after one failure":     {true, true, "123456", 2, 3, unlocked, 1, 1},
		"another PIN unlocked the card":  {true, true, "654321", 3, 3, failed, 1, 0},
		"not to be saved":                {false, true, "123456", 3, 3, unlocked, 0, 0},
		"refused at first":               {true, false, "123456", 3, 2, wrong, 0, 0},
		"no evidence, no second try":     {true, false, "123456", 3, 3, failed, 0, 0},
		"too few tries for a second try": {true, true, "123456", 2, 2, unlocked, 0, 0},
	} {
		r := newRig()
		r.wanted, r.accept = c.wanted, c.accept
		r.proof = func(int) (bool, error) { return c.proven, nil }
		got := r.result(t, c.before, c.after, nil)
		if got != c.want || len(r.checked) != c.checks || r.verified != c.verified {
			t.Errorf("%s: %q, checks %q, verified %d", name, got, r.checked, r.verified)
		}
		if c.checks == 1 && r.checked[0] != "1 123456" {
			t.Errorf("%s: checked %q", name, r.checked[0])
		}
	}
	r := newRig()
	r.wanted, r.accept = true, "123456"
	r.proof = func(int) (bool, error) { r.p.Skipped(pinunlock.Prompt{Serial: "1"}); return true, nil }
	if got := r.result(t, 3, 3, nil); got != failed || len(r.checked) != 0 {
		t.Errorf("another prompt: %q, checks %q", got, r.checked)
	}
}

func TestTheProofGetsTheCounterOfThePromptAndMayFail(t *testing.T) {
	r := newRig()
	signs := 0
	r.proof = func(n int) (bool, error) { signs = n; return false, errors.New("card removed") }
	_, handed, err := r.p.Prompt(context.Background(), pinunlock.Prompt{Peer: 100, Owner: 200, Serial: "1", Tries: 3, Signs: 280})
	if err != nil {
		t.Fatal(err)
	}
	handed(pinunlock.HandoverUsed)
	if got := <-r.reports; got != "id1 failed true" || signs != 280 {
		t.Errorf("%q, counter %d", got, signs)
	}
}

func TestOnlyAPINThatReachedGPGAgentIsChecked(t *testing.T) {
	for h, want := range map[pinunlock.Handover]string{
		pinunlock.HandoverDropped: "id1 failed false",
		pinunlock.HandoverUnknown: "id1 failed true",
	} {
		r := newRig()
		_, handed, err := r.prompt(200)
		if err != nil {
			t.Fatal(err)
		}
		handed(h)
		select {
		case got := <-r.reports:
			if got != want {
				t.Errorf("%d: %q", h, got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no report")
		}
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

func TestASkippedPhoneNamesTheRealReason(t *testing.T) {
	for want, change := range map[string]func(*rig){
		"asking gpg-agent for its process: exit status 2: no agent": func(r *rig) {
			r.p.AgentPID = func(context.Context) (int, error) { return 0, errors.New("exit status 2: no agent") }
		},
		"parent is process 10 (gpg-agent), gpg-agent says it is 11": func(r *rig) {
			r.p.AgentPID = func(context.Context) (int, error) { return 11, nil }
		},
		"parent is process 10 (unknown), gpg-agent says it is 11": func(r *rig) {
			delete(r.procs, 10)
			r.p.AgentPID = func(context.Context) (int, error) { return 11, nil }
		},
		"process 100 (evil) is not this gatekeeper's pinentry wrapper": func(r *rig) {
			r.procs[100] = Process{Name: "evil", Parent: 10}
		},
		"gpg-connect-agent is asked for on the phone only for gpg and ssh": func(r *rig) {
			r.procs[200] = Process{Name: "gpg-connect-agent"}
		},
	} {
		r := newRig()
		r.procs[10] = Process{Name: "gpg-agent"}
		change(r)
		if _, _, err := r.prompt(200); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
}

func TestAgentPIDKeepsWhatGPGSaid(t *testing.T) {
	if _, err := exec.LookPath("gpg-connect-agent"); err != nil {
		t.Skip("gpg-connect-agent is not installed")
	}
	home := t.TempDir()
	t.Setenv("GNUPGHOME", home)
	_, err := AgentPID(context.Background())
	if err == nil || !strings.Contains(err.Error(), "gpg-connect-agent") {
		t.Fatalf("%v", err)
	}
}
