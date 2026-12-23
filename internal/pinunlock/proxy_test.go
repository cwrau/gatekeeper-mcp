package pinunlock

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type fakePrompter struct {
	mu       sync.Mutex
	calls    []Prompt
	pin      []byte
	block    bool
	canceled chan struct{}
	reported chan struct{}
	late     bool
	handed   Handover
	skipped  int
}

func newPrompter(pin string, block bool) *fakePrompter {
	f := &fakePrompter{block: block, canceled: make(chan struct{}), reported: make(chan struct{})}
	if pin != "" {
		f.pin = []byte(pin)
	}
	return f
}

func (f *fakePrompter) Skipped(Prompt) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.skipped++
}

func (f *fakePrompter) Prompt(ctx context.Context, p Prompt) ([]byte, func(Handover), error) {
	f.mu.Lock()
	f.calls = append(f.calls, p)
	f.mu.Unlock()
	if f.block {
		<-ctx.Done()
		close(f.canceled)
		if !f.late {
			return nil, nil, ctx.Err()
		}
	}
	if f.pin == nil {
		return nil, nil, context.DeadlineExceeded
	}
	return slices.Clone(f.pin), func(h Handover) { f.handed = h; close(f.reported) }, nil
}

func (f *fakePrompter) asked() []Prompt {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

const fakePinentry = `#!/bin/sh
echo "$$" >>"$FAKE_DIR/pids"
echo "OK fake"
while IFS= read -r line; do
  echo "$line" >>"$FAKE_DIR/cmds"
  case "$line" in
    GETPIN)
      case "$(cat "$FAKE_DIR/mode")" in
        answer) echo "D 111111"; echo OK ;;
        cancel) echo "ERR 83886179 Operation cancelled <Pinentry>" ;;
        wait) IFS= read -r answer <"$FAKE_DIR/fifo"; echo "D $answer"; echo OK ;;
        hang) echo "D 9999"; IFS= read -r never ;;
      esac ;;
    BYE) echo "OK closing"; exit 0 ;;
    *) echo OK ;;
  esac
done
`

type proxyRig struct {
	dir   string
	env   []string
	p     *fakePrompter
	in    *io.PipeWriter
	out   *bufio.Reader
	done  chan int
	exec  chan string
	agent func(int) bool
}

func newProxyRig(t *testing.T, mode string, p *fakePrompter, serve bool) *proxyRig {
	t.Helper()
	dir := t.TempDir()
	r := &proxyRig{dir: dir, p: p, done: make(chan int, 1), exec: make(chan string, 1)}
	bin := filepath.Join(dir, "pinentry")
	if err := os.WriteFile(bin, []byte(fakePinentry), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mode"), []byte(mode), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "p.sock")
	r.env = []string{"PATH=" + os.Getenv("PATH"), "FAKE_DIR=" + dir, RealPinentry + "=" + bin, SocketEnv + "=" + sock}
	if serve {
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		s := NewServer(NewHandles())
		s.SetPrompter(p, time.Minute)
		served := make(chan error, 1)
		go func() { served <- s.Serve(ln) }()
		t.Cleanup(func() {
			_ = ln.Close()
			s.Close()
			if err := <-served; err != nil {
				t.Errorf("serve: %v", err)
			}
		})
	}
	return r
}

func (r *proxyRig) start(t *testing.T) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	r.in, r.out = inW, bufio.NewReader(outR)
	go func() {
		code := RunWrapper(WrapperEnv{
			Environ: r.env, Stdin: inR, Stdout: outW, Stderr: io.Discard, Self: "/nonexistent/self", PID: 42, Agent: r.agent,
			Exec: func(path string, _, _ []string) error { r.exec <- path; return nil },
		})
		_ = outW.Close()
		r.done <- code
	}()
	t.Cleanup(func() { _ = inW.Close() })
}

func (r *proxyRig) read(t *testing.T) string {
	t.Helper()
	l := make(chan string, 1)
	go func() {
		s, _ := r.out.ReadString('\n')
		l <- strings.TrimSuffix(s, "\n")
	}()
	select {
	case s := <-l:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("no answer from the wrapper")
		return ""
	}
}

func (r *proxyRig) send(t *testing.T, line string) string {
	t.Helper()
	if _, err := io.WriteString(r.in, line+"\n"); err != nil {
		t.Fatal(err)
	}
	return r.read(t)
}

func (r *proxyRig) setup(t *testing.T, desc, prompt string) {
	t.Helper()
	r.start(t)
	if g := r.read(t); !strings.HasPrefix(g, "OK") {
		t.Fatalf("greeting %q", g)
	}
	for _, c := range []string{"OPTION owner=4321/1000 laptop", "SETKEYINFO --clear", desc, "SETPROMPT " + prompt} {
		if a := r.send(t, c); !strings.HasPrefix(a, "OK") {
			t.Fatalf("%s: %q", c, a)
		}
	}
}

const userPINDesc = "SETDESC Please unlock the card%0A%0ANumber: 33 261 821%0AHolder: Some One%0ACounter: 280"

func waitFor(t *testing.T, c <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(5 * time.Second):
		t.Fatal(what)
	}
}

func TestLaptopAnswerWinsAndWithdrawsThePhoneRequest(t *testing.T) {
	p := newPrompter("", true)
	r := newProxyRig(t, "wait", p, true)
	r.setup(t, userPINDesc, "PIN")
	if _, err := io.WriteString(r.in, "GETPIN\n"); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(5 * time.Second)
	for len(p.asked()) == 0 {
		select {
		case <-deadline:
			t.Fatal("phone not asked")
		case <-time.After(5 * time.Millisecond):
		}
	}
	fifo, err := os.OpenFile(filepath.Join(r.dir, "fifo"), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fifo.WriteString("222222\n")
	_ = fifo.Close()
	if d, ok := r.read(t), r.read(t); d != "D 222222" || !strings.HasPrefix(ok, "OK") {
		t.Fatalf("answer %q %q", d, ok)
	}
	waitFor(t, p.canceled, "the phone request was not withdrawn")
	if c := p.asked()[0]; c.Owner != 4321 || c.Serial != "33261821" || c.Tries != 3 {
		t.Fatalf("prompt %+v", c)
	}
}

func TestPhoneAnswerWinsAndClosesTheLaptopDialog(t *testing.T) {
	p := newPrompter("123456", false)
	r := newProxyRig(t, "hang", p, true)
	r.setup(t, userPINDesc+"%0A%0ARemaining attempts: 2", "PIN")
	if d := r.send(t, "GETPIN"); d != "D 123456" {
		t.Fatalf("answer %q", d)
	}
	if ok := r.read(t); !strings.HasPrefix(ok, "OK") {
		t.Fatalf("answer %q", ok)
	}
	waitFor(t, p.reported, "the delivery was not followed up")
	if p.handed != HandoverUsed {
		t.Fatalf("hand-over %d", p.handed)
	}
	if c := p.asked()[0]; c.Tries != 2 || c.Signs != 280 {
		t.Fatalf("prompt %+v", c)
	}
	if a := r.send(t, "BYE"); !strings.HasPrefix(a, "OK") {
		t.Fatalf("bye %q", a)
	}
	select {
	case code := <-r.done:
		if code != 0 {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the wrapper did not end")
	}
}

func TestAPhonePINAfterTheLaptopDialogEndedCountsAsNotHandedOver(t *testing.T) {
	p := newPrompter("123456", true)
	p.late = true
	r := newProxyRig(t, "hang", p, true)
	r.setup(t, userPINDesc, "PIN")
	if _, err := io.WriteString(r.in, "GETPIN\n"); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(5 * time.Second)
	for len(p.asked()) == 0 {
		select {
		case <-deadline:
			t.Fatal("phone not asked")
		case <-time.After(5 * time.Millisecond):
		}
	}
	_ = r.in.Close()
	waitFor(t, p.reported, "the late PIN was not followed up")
	if p.handed != HandoverDropped {
		t.Fatalf("hand-over %d", p.handed)
	}
}

func TestOnlyTheWrappersWordCountsAsAHandover(t *testing.T) {
	for word, want := range map[string]Handover{"+": HandoverUsed, "-": HandoverDropped, "x": HandoverUnknown, "": HandoverUnknown} {
		p := newPrompter("123456", false)
		r := newProxyRig(t, "answer", p, true)
		conn, err := net.Dial("unix", filepath.Join(r.dir, "p.sock"))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(conn, `{"v":1,"event":"prompt","serial":"33261821","pid":4321,"tries":3}`+"\n")
		if l, err := bufio.NewReader(conn).ReadString('\n'); err != nil || !strings.Contains(l, "pin") {
			t.Fatalf("%q %v", l, err)
		}
		_, _ = io.WriteString(conn, word)
		_ = conn.Close()
		waitFor(t, p.reported, "the hand-over was not followed up")
		if p.handed != want {
			t.Errorf("%q: hand-over %d", word, p.handed)
		}
	}
}

func TestAPINTheWrapperNoLongerNeedsIsDropped(t *testing.T) {
	client, server := net.Pipe()
	got := make(chan byte, 1)
	go func() {
		b := make([]byte, 1)
		_, _ = server.Read(b)
		got <- b[0]
	}()
	pin := []byte("123456")
	(&phoneAnswer{pin: pin, conn: client}).end(ackDropped)
	if b := <-got; b != ackDropped || !slices.Equal(pin, make([]byte, 6)) {
		t.Fatalf("%q %q", b, pin)
	}
}

func TestAPromptWithOneTryLeftIsOnlyAnnounced(t *testing.T) {
	p := newPrompter("", false)
	r := newProxyRig(t, "answer", p, true)
	r.setup(t, userPINDesc+"%0A%0ARemaining attempts: 1", "PIN")
	if d := r.send(t, "GETPIN"); d != "D 111111" {
		t.Fatalf("answer %q", d)
	}
	deadline := time.After(5 * time.Second)
	for len(p.asked()) == 0 {
		select {
		case <-deadline:
			t.Fatal("the prompt was not announced")
		case <-time.After(5 * time.Millisecond):
		}
	}
	if c := p.asked()[0]; c.Tries != 1 || c.Serial != "33261821" {
		t.Fatalf("prompt %+v", c)
	}
}

func TestPromptsOverTheLimitAreCounted(t *testing.T) {
	p := newPrompter("", true)
	s := NewServer(NewHandles())
	s.SetPrompter(p, time.Minute)
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(old)
	s.prompts.Store(maxPrompts)
	client, server := net.Pipe()
	go s.servePrompt(server, 1, request{Serial: "33261821", PID: 1, Tries: 3})
	if l, err := bufio.NewReader(client).ReadString('\n'); err != nil || l != "{}\n" || p.skipped != 1 || len(p.asked()) != 0 {
		t.Fatalf("%q %v, skipped %d", l, err, p.skipped)
	}
	if !strings.Contains(logs.String(), "2 PIN requests are already waiting") {
		t.Fatalf("log %q", logs.String())
	}
}

func TestTheSignatureCounterOfThePromptIsRead(t *testing.T) {
	for desc, want := range map[string]int{"Number: 1\nCounter: 280": 280, "Number: 1": 0, "Counter: 0": NoSignCounter, "Counter: x": NoSignCounter} {
		if got := (&proxy{desc: desc}).signatures(); got != want {
			t.Errorf("%q: %d", desc, got)
		}
	}
}

func TestLaptopCancelCancelsThePhoneRequest(t *testing.T) {
	p := newPrompter("", true)
	r := newProxyRig(t, "cancel", p, true)
	r.setup(t, userPINDesc, "PIN")
	if a := r.send(t, "GETPIN"); !strings.HasPrefix(a, "ERR 83886179") {
		t.Fatalf("answer %q", a)
	}
	if len(p.asked()) > 0 {
		waitFor(t, p.canceled, "the phone request survived the cancel")
	}
}

func TestPhoneUnavailableLeavesTheLaptopDialog(t *testing.T) {
	p := newPrompter("", false)
	r := newProxyRig(t, "answer", p, true)
	r.setup(t, userPINDesc, "PIN")
	if d := r.send(t, "GETPIN"); d != "D 111111" {
		t.Fatalf("answer %q", d)
	}
}

func TestOnlyTheCardUserPINAsksThePhone(t *testing.T) {
	for name, tc := range map[string][2]string{
		"admin":         {userPINDesc, "Admin PIN"},
		"puk":           {userPINDesc, "PUK"},
		"reset code":    {userPINDesc, "Reset Code"},
		"passphrase":    {"SETDESC Please enter the passphrase", "Passphrase:"},
		"piv":           {"SETDESC Please enter the PIN of your PIV card%0A%0ANumber: 33 261 821%0AHolder: Some One", "PIN"},
		"no card":       {"SETDESC Please enter the PIN", "PIN"},
		"new pin":       {userPINDesc + "%0ANew PIN", "PIN"},
		"repeat":        {userPINDesc + "%0ARepeat this PIN", "PIN"},
		"admin in desc": {userPINDesc + "%0APlease enter the Admin PIN", "PIN"},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPrompter("123456", false)
			r := newProxyRig(t, "answer", p, true)
			r.setup(t, tc[0], tc[1])
			if d := r.send(t, "GETPIN"); d != "D 111111" {
				t.Fatalf("answer %q", d)
			}
			if n := len(p.asked()); n != 0 {
				t.Fatalf("phone asked %d times", n)
			}
		})
	}
}

func TestARepeatedPassphraseEntryNeverAsksThePhone(t *testing.T) {
	p := newPrompter("123456", false)
	r := newProxyRig(t, "answer", p, true)
	r.setup(t, userPINDesc, "PIN")
	if a := r.send(t, "SETREPEAT Repeat:"); !strings.HasPrefix(a, "OK") {
		t.Fatalf("repeat %q", a)
	}
	if d := r.send(t, "GETPIN"); d != "D 111111" || len(p.asked()) != 0 {
		t.Fatalf("answer %q, asked %d", d, len(p.asked()))
	}
}

func TestWithoutGatekeeperTheRealPinentryReplacesTheWrapper(t *testing.T) {
	r := newProxyRig(t, "answer", newPrompter("", false), false)
	r.start(t)
	select {
	case path := <-r.exec:
		if path != filepath.Join(r.dir, "pinentry") {
			t.Fatalf("exec %q", path)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not executed")
	}
}

func TestTheWrapperEndsWhenGPGAgentGoesAway(t *testing.T) {
	p := newPrompter("", true)
	r := newProxyRig(t, "hang", p, true)
	r.setup(t, userPINDesc, "PIN")
	if _, err := io.WriteString(r.in, "GETPIN\n"); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(5 * time.Second)
	for len(p.asked()) == 0 {
		select {
		case <-deadline:
			t.Fatal("phone not asked")
		case <-time.After(5 * time.Millisecond):
		}
	}
	_ = r.in.Close()
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the wrapper stayed")
	}
	waitFor(t, p.canceled, "the phone request was not withdrawn")
}

func TestAnAgentNeverGetsALaptopDialog(t *testing.T) {
	p := newPrompter("123456", false)
	r := newProxyRig(t, "answer", p, true)
	r.agent = func(pid int) bool { return pid == 4321 }
	r.setup(t, userPINDesc, "PIN")
	for cmd, want := range map[string]string{
		"GETPIN": errCanceled, "CONFIRM": errCanceled, "CONFIRM --one-button": "OK", "MESSAGE": "OK",
	} {
		if a := r.send(t, cmd); a != want {
			t.Errorf("%s: %q, want %q", cmd, a, want)
		}
	}
	if a := r.send(t, "BYE"); !strings.HasPrefix(a, "OK") {
		t.Fatalf("BYE: %q", a)
	}
	cmds, err := os.ReadFile(filepath.Join(r.dir, "cmds"))
	if err != nil {
		t.Fatal(err)
	}
	for _, shown := range []string{"GETPIN", "CONFIRM", "MESSAGE"} {
		if strings.Contains(string(cmds), shown) {
			t.Errorf("the real pinentry got %s", shown)
		}
	}
	if len(p.asked()) != 0 {
		t.Errorf("phone asked %+v", p.asked())
	}
}
