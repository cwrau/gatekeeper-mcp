package pinunlock

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type fakeAnswerer struct {
	got  []request
	pins map[string][]byte
}

func (f *fakeAnswerer) Answer(handle string, ev Event, serial string) []byte {
	f.got = append(f.got, request{Handle: handle, Event: ev, Serial: serial})
	if p := f.pins[handle]; p != nil && ev == EventGetPIN {
		delete(f.pins, handle)
		return bytes.Clone(p)
	}
	return nil
}

func pipeDial(a Answerer) func(string) (net.Conn, error) {
	s := NewServer(a)
	s.peer = func(net.Conn) (int, int, error) { return 1, os.Getuid(), nil }
	return func(string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		s.wg.Add(1)
		s.sem <- struct{}{}
		go s.handle(c2)
		return c1, nil
	}
}

func runWrapper(t *testing.T, environ []string, input string, dial func(string) (net.Conn, error)) (string, *execCall) {
	t.Helper()
	var out bytes.Buffer
	call := &execCall{}
	code := RunWrapper(WrapperEnv{
		Environ: environ, Stdin: strings.NewReader(input), Stdout: &out, Stderr: &bytes.Buffer{},
		Self: "/nonexistent/self", PID: 42, Dial: dial,
		Exec: func(path string, argv, env []string) error {
			call.path, call.argv, call.env = path, argv, env
			return errors.New("exec refused in test")
		},
	})
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	return out.String(), call
}

type execCall struct {
	path      string
	argv, env []string
}

const cardDesc = "SETDESC Please unlock the card%0A%0ANumber: 33 261 821%0AHolder: Some One%0ACounter: 280\n"

func TestWrapperExecsTheRealPinentryForOtherCallers(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "pinentry")
	if err := os.WriteFile(realPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, env := range [][]string{
		{"PATH=" + dir},
		{"PATH=" + dir, "PINENTRY_USER_DATA=USE_CURSES=1"},
		{"PATH=" + dir, "PINENTRY_USER_DATA=gatekeeper"},
	} {
		_, call := runWrapper(t, env, "BYE\n", nil)
		if call.path != realPath || len(call.argv) != 1 || call.argv[0] != realPath || len(call.env) != len(env) {
			t.Fatalf("env %v: exec %+v", env, call)
		}
	}
}

func TestWrapperPrefersGatekeeperPinentryAndSkipsItself(t *testing.T) {
	dir := t.TempDir()
	self := filepath.Join(dir, "pinentry")
	if err := os.WriteFile(self, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if p, err := realPinentry([]string{"PATH=" + dir}, self); err == nil {
		t.Fatalf("found itself: %s", p)
	}
	if _, err := realPinentry([]string{RealPinentry + "=" + self}, self); err == nil {
		t.Fatal("GATEKEEPER_PINENTRY pointing at itself accepted")
	}
	if _, err := realPinentry([]string{RealPinentry + "=pinentry-gtk"}, self); err == nil {
		t.Fatal("relative GATEKEEPER_PINENTRY accepted")
	}
	if p, err := realPinentry([]string{RealPinentry + "=/usr/bin/pinentry-tty", "PATH=" + dir}, "/other"); err != nil || p != "/usr/bin/pinentry-tty" {
		t.Fatalf("got %q %v", p, err)
	}
}

func TestWrapperCancelsEverythingWhenNoRealPinentryExists(t *testing.T) {
	out, _ := runWrapper(t, []string{"PATH=" + t.TempDir()}, "GETPIN\nBYE\n", nil)
	if !strings.Contains(out, errCanceled) {
		t.Fatalf("out %q", out)
	}
}

func TestWrapperCancelsWhenMainHasNoPIN(t *testing.T) {
	f := &fakeAnswerer{}
	h := strings.Repeat("ab", handleBytes)
	out, call := runWrapper(t, []string{"PINENTRY_USER_DATA=gatekeeper:" + h, "XDG_RUNTIME_DIR=/run/x"}, "OPTION ttyname=/dev/pts/1\n"+cardDesc+"SETKEYINFO --clear\nGETPIN\nBYE\n", pipeDial(f))
	if call.path != "" {
		t.Fatal("exec'd the real pinentry for a gatekeeper run")
	}
	want := "OK Pleased to meet you, process 42\nOK\nOK\nOK\n" + errCanceled + "\nOK closing connection\n"
	if out != want {
		t.Fatalf("out %q", out)
	}
	if len(f.got) != 1 || !reflect.DeepEqual(f.got[0], request{Handle: h, Event: EventGetPIN, Serial: "33261821"}) {
		t.Fatalf("main got %+v", f.got)
	}
}

func TestWrapperAnswersAnOfferedPIN(t *testing.T) {
	h := strings.Repeat("cd", handleBytes)
	f := &fakeAnswerer{pins: map[string][]byte{h: []byte("12%34\n")}}
	out, _ := runWrapper(t, []string{"PINENTRY_USER_DATA=gatekeeper:" + h, "XDG_RUNTIME_DIR=/run/x"}, cardDesc+"GETPIN\nGETPIN\nBYE\n", pipeDial(f))
	want := "OK Pleased to meet you, process 42\nOK\nD 12%2534%0A\nOK\n" + errCanceled + "\nOK closing connection\n"
	if out != want {
		t.Fatalf("out %q", out)
	}
}

func TestWrapperCancelsConfirmAndReportsIt(t *testing.T) {
	f := &fakeAnswerer{}
	h := strings.Repeat("ef", handleBytes)
	out, _ := runWrapper(t, []string{"PINENTRY_USER_DATA=gatekeeper:" + h, "XDG_RUNTIME_DIR=/run/x"}, "CONFIRM\nCONFIRM --one-button\nBYE\n", pipeDial(f))
	want := "OK Pleased to meet you, process 42\n" + errCanceled + "\nOK\nOK closing connection\n"
	if out != want {
		t.Fatalf("out %q", out)
	}
	if len(f.got) != 1 || f.got[0].Event != EventConfirm {
		t.Fatalf("main got %+v", f.got)
	}
}

func TestWrapperCancelsWhenMainIsUnreachable(t *testing.T) {
	h := strings.Repeat("01", handleBytes)
	dial := func(string) (net.Conn, error) { return nil, errors.New("no main") }
	out, _ := runWrapper(t, []string{"PINENTRY_USER_DATA=gatekeeper:" + h, "XDG_RUNTIME_DIR=/run/x"}, "GETPIN\nBYE\n", dial)
	if !strings.Contains(out, errCanceled) {
		t.Fatalf("out %q", out)
	}
}

func TestWrapperNeverAsksMainForABadHandle(t *testing.T) {
	f := &fakeAnswerer{}
	for _, v := range []string{"gatekeeper:", "gatekeeper:xyz", "gatekeeper:" + strings.Repeat("AB", handleBytes)} {
		out, call := runWrapper(t, []string{"PINENTRY_USER_DATA=" + v, "XDG_RUNTIME_DIR=/run/x"}, "GETPIN\nBYE\n", pipeDial(f))
		if call.path != "" || !strings.Contains(out, errCanceled) {
			t.Fatalf("%q: out %q exec %+v", v, out, call)
		}
	}
	if len(f.got) != 0 {
		t.Fatalf("main asked: %+v", f.got)
	}
}

func TestWrapperProtocolEdges(t *testing.T) {
	h := strings.Repeat("23", handleBytes)
	env := []string{"PINENTRY_USER_DATA=gatekeeper:" + h}
	long := strings.Repeat("x", 2*maxLine) + "\n"
	out, _ := runWrapper(t, env, "# comment\n\n"+long+"SETDESC bad%zz\nFROB\nGETINFO flavor\nGETINFO pid\nGETINFO nope\nNOP\n", nil)
	want := "OK Pleased to meet you, process 42\n" + errTooLong + "\n" + errSyntax + "\n" + errUnknown + "\nD gatekeeper\nOK\nD 42\nOK\n" + errUnknown + "\nOK\n"
	if out != want {
		t.Fatalf("out %q", out)
	}
}

func TestPromptSerial(t *testing.T) {
	for _, tc := range []struct{ desc, want string }{
		{"Please unlock the card\n\nNumber: 33 261 821\nHolder: X", "33261821"},
		{"Please unlock the card\n\nNumber: 0006 33261821\n", "33261821"},
		{"Please insert the card with serial number:\n\n 33 261 821\n", ""},
		{"Number: 12 34", ""},
		{"Number: zz zzz zzz", ""},
	} {
		if got := PromptSerial(tc.desc); got != tc.want {
			t.Errorf("PromptSerial(%q) = %q, want %q", tc.desc, got, tc.want)
		}
	}
	if got := CardSerial("D2760001240100000006332618210000"); got != "33261821" {
		t.Fatalf("CardSerial %q", got)
	}
}

func TestDefaultSocket(t *testing.T) {
	if got := DefaultSocket([]string{"XDG_RUNTIME_DIR=/run/user/7"}); got != "/run/user/7/gatekeeper/pinentry.sock" {
		t.Fatal(got)
	}
	if got := DefaultSocket([]string{"XDG_RUNTIME_DIR=/run/user/7", SocketEnv + "=/x.sock"}); got != "/x.sock" {
		t.Fatal(got)
	}
	if got := DefaultSocket(nil); got != "" {
		t.Fatal(got)
	}
}
