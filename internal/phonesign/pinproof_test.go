package phonesign

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

const (
	testAID          = "D2760001240103040006123456780000"
	wrapperHelperEnv = "GATEKEEPER_TEST_WRAPPER"
)

func TestHelperPinentryWrapper(t *testing.T) {
	if os.Getenv(wrapperHelperEnv) == "" {
		t.Skip("runs only as the pinentry of the gpg-agent test")
	}
	os.Exit(pinunlock.RunWrapper(pinunlock.WrapperEnv{
		Environ: os.Environ(), Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Self: os.Args[0], PID: os.Getpid(),
		Exec: func(string, []string, []string) error { return os.ErrPermission },
	}))
}

const fakeSCDaemon = `#!/bin/sh
echo "OK fake card"
while IFS= read -r line; do
  echo "$line" >>"$FAKE_DIR/cmds"
  case "$line" in
    SERIALNO*) current=D2760001240103040006999999990000; echo "S SERIALNO $current"; echo OK ;;
    "GETINFO card_list") echo "S SERIALNO D2760001240103040006999999990000"; echo "S SERIALNO $(cat "$FAKE_DIR/aid")"; echo OK ;;
    SWITCHCARD*) current=${line#SWITCHCARD }; echo "S SERIALNO $current"; echo OK ;;
    "GETATTR SERIALNO") echo "S SERIALNO $current"; echo OK ;;
    "GETATTR SIG-COUNTER")
      if [ "$current" = "$(cat "$FAKE_DIR/aid")" ]; then echo "S SIG-COUNTER $(cat "$FAKE_DIR/signs")"; else echo "S SIG-COUNTER 9999"; fi
      echo OK ;;
    "GETATTR CHV-STATUS") echo "S CHV-STATUS +1+127+127+127+$(cat "$FAKE_DIR/tries")+0+3"; echo OK ;;
    CHECKPIN*)
      if [ "$line" != "CHECKPIN $current" ]; then echo "ERR 100663414 Wrong card <SCD>"
      elif [ -e "$FAKE_DIR/verified" ]; then echo OK; else
        echo "INQUIRE NEEDPIN ||Please unlock the card%0A%0ANumber: 1234 5678%0AHolder: Some One$(cat "$FAKE_DIR/remaining")"
        good=
        while IFS= read -r answer; do
          case "$answer" in
            "D 123456"*) good=1; echo "pin given" >>"$FAKE_DIR/cmds" ;;
            "D "*) echo "pin given" >>"$FAKE_DIR/cmds" ;;
            END|CAN*) break ;;
          esac
        done
        if [ -n "$good" ]; then touch "$FAKE_DIR/verified"; echo OK; else echo "ERR 100663395 Bad PIN <SCD>"; fi
      fi ;;
    "PASSWD --clear 2")
      if [ -e "$FAKE_DIR/noclear" ]; then echo "ERR 100663357 Not supported <SCD>"
      else [ -e "$FAKE_DIR/interloper" ] || rm -f "$FAKE_DIR/verified"; echo OK; fi ;;
    BYE) echo OK; exit 0 ;;
    RESTART|RESET|OPTION*) echo OK ;;
    *) echo "ERR 100663571 Unknown IPC command <SCD>" ;;
  esac
done
`

func TestARealGPGAgentTellsWhetherTheCardAcceptedThePINWithoutADialog(t *testing.T) {
	for _, p := range []string{"gpg-connect-agent", "gpg-agent", "gpgconf"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skipf("%s is not installed", p)
		}
	}
	home, err := os.MkdirTemp("", "gk-gpg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	put := func(name, body string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(home, name)
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	socket := filepath.Join(home, "d.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	handles := pinunlock.NewHandles()
	server := pinunlock.NewServer(handles)
	served := make(chan error, 1)
	go func() { served <- server.Serve(ln) }()
	t.Cleanup(func() {
		_ = ln.Close()
		server.Close()
		if err := <-served; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	dialog := filepath.Join(home, "dialog")
	stub := put("real-pinentry", "#!/bin/sh\ntouch "+dialog+"\nexit 1\n", 0o700)
	wrapper := put("wrapper", "#!/bin/sh\nexec '"+exe+"' -test.run='^TestHelperPinentryWrapper$' -- \"$@\"\n", 0o700)
	scd := put("scd", fakeSCDaemon, 0o700)
	put("gpg-agent.conf", "pinentry-program "+wrapper+"\nscdaemon-program "+scd+"\n", 0o600)
	put("aid", testAID, 0o600)
	put("signs", "281", 0o600)
	put("tries", "3", 0o600)
	put("remaining", "", 0o600)
	env := []string{
		"HOME=" + home, "GNUPGHOME=" + home, "PATH=" + os.Getenv("PATH"), "LC_ALL=C", "FAKE_DIR=" + home,
		wrapperHelperEnv + "=1", pinunlock.RealPinentry + "=" + stub, pinunlock.SocketEnv + "=" + socket,
	}
	conf := func(args ...string) *exec.Cmd {
		cmd := exec.Command("gpgconf", args...)
		cmd.Env = env
		return cmd
	}
	if out, err := conf("--launch", "gpg-agent").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	t.Cleanup(func() { _ = conf("--kill", "gpg-agent").Run() })
	g := &GPG{Env: env}
	run, err := handles.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer run.End()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	check := func(what, serial string, signs int, silent string, want, wantErr bool) {
		t.Helper()
		got, err := g.PINProof(ctx, serial, signs, silent)
		if got != want || (err != nil) != wantErr {
			t.Errorf("%s: %t %v", what, got, err)
		}
	}
	const serial = "12345678"
	check("no signature since the prompt", serial, 281, run.Env(), false, false)
	check("a signature since the prompt", serial, 280, run.Env(), true, false)
	check("no usable counter", serial, pinunlock.NoSignCounter, run.Env(), false, true)
	check("another card", "87654321", 280, run.Env(), false, true)
	check("not verified", serial, 0, run.Env(), false, false)
	if !run.Seen().GetPIN {
		t.Error("the card's question did not reach the silent wrapper")
	}
	put("verified", "", 0o600)
	check("verified", serial, 0, run.Env(), true, false)
	check("another card, verified", "87654321", 0, run.Env(), false, true)
	check("no silent marker", serial, 0, "", false, true)
	cmds, err := os.ReadFile(filepath.Join(home, "cmds"))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(cmds); strings.Contains(got, "pin given") || strings.Count(got, "CHECKPIN "+testAID) != 2 {
		t.Errorf("card commands:\n%s", got)
	}
	verify := func(what, serial, pin string, want, wantErr bool) {
		t.Helper()
		got, err := g.VerifyPIN(ctx, handles, serial, []byte(pin))
		if got != want || (err != nil) != wantErr {
			t.Errorf("verify, %s: %t %v", what, got, err)
		}
	}
	verify("wrong PIN on an unlocked card", serial, "654321", false, false)
	verify("right PIN on a locked card", serial, "123456", true, false)
	verify("right PIN on an unlocked card", serial, "123456", true, false)
	verify("another card", "87654321", "123456", false, true)
	given := func() int {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(home, "cmds"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(b), "pin given")
	}
	before := given()
	if before != 3 {
		t.Errorf("the card got a PIN %d times, want 3", before)
	}
	put("tries", "2", 0o600)
	verify("too few tries", serial, "123456", false, true)
	put("tries", "3", 0o600)
	put("remaining", "%0A%0ARemaining attempts: 1", 0o600)
	verify("tries lost just before the check", serial, "123456", false, false)
	put("remaining", "", 0o600)
	if n := given(); n != before {
		t.Errorf("the card got the PIN %d more times with too few tries", n-before)
	}
	put("interloper", "", 0o600)
	put("verified", "", 0o600)
	verify("someone else unlocked it in between", serial, "654321", false, false)
	verify("someone else unlocked it, right PIN", serial, "123456", false, false)
	put("noclear", "", 0o600)
	verify("the card cannot be locked again", serial, "123456", false, false)
	if _, err := os.Stat(dialog); err == nil {
		t.Error("a dialog opened on the laptop")
	}
}

func TestPINProofNeedsACompleteAnswer(t *testing.T) {
	dir := t.TempDir()
	agent := filepath.Join(dir, "agent")
	for answer, want := range map[string]bool{"OK": true, "ERR 100663395 Bad PIN <SCD>": false, "": false, "# comment": false} {
		body := "#!/bin/sh\nfor c; do case \"$c\" in *CHECKPIN*) echo '" + answer + "' ;; *SIG-COUNTER) echo 'S SIG-COUNTER x'; echo OK ;; SCD*) echo 'S SERIALNO " + testAID + "'; echo OK ;; esac; done\n"
		if err := os.WriteFile(agent, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		g := &GPG{AgentProgram: agent}
		if got, err := g.PINProof(context.Background(), "12345678", 0, "X=1"); got != want || err != nil {
			t.Errorf("%q: %t %v", answer, got, err)
		}
		if got, err := g.PINProof(context.Background(), "12345678", 5, "X=1"); got || err == nil {
			t.Errorf("unreadable counter: %t %v", got, err)
		}
	}
}
