package pinunlock

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeSigner struct {
	mu      sync.Mutex
	handle  string
	key     string
	payload []byte
	answer  SignAnswer
	block   chan struct{}
	ctxErr  error
	results []string
	openErr error
	opened  []int
	ended   chan struct{}
}

func (f *fakeSigner) Result(handle string, r Result) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.results = append(f.results, fmt.Sprintf("%s ok=%v bad=%v", handle, r.OK, r.BadPIN))
}

func TestReportResultReachesTheSigner(t *testing.T) {
	f := &fakeSigner{}
	_, sock := signServer(t, f)
	h := strings.Repeat("a", handleLen)
	if !ReportResult(nil, signEnv(sock), Result{BadPIN: true}) || !ReportResult(nil, signEnv(sock), Result{OK: true}) {
		t.Fatal("report not sent")
	}
	if ReportResult(nil, []string{SocketEnv + "=" + sock}, Result{OK: true}) {
		t.Fatal("report without our handle sent")
	}
	Ask(nil, sock, request{V: protoVersion, Handle: h, Event: EventResult, Result: &Result{OK: true, BadPIN: true}})
	Ask(nil, sock, request{V: protoVersion, Handle: h, Event: EventResult})
	Ask(nil, sock, request{V: protoVersion, Handle: h, Event: EventResult, Key: "k", Result: &Result{OK: true}})
	Ask(nil, sock, request{V: protoVersion, Handle: h, Event: EventGetPIN, Result: &Result{OK: true}})
	f.mu.Lock()
	defer f.mu.Unlock()
	if want := []string{h + " ok=false bad=true", h + " ok=true bad=false"}; !slices.Equal(f.results, want) {
		t.Fatalf("results %q", f.results)
	}
}

func (f *fakeSigner) Sign(ctx context.Context, handle, key string, payload []byte) SignAnswer {
	f.mu.Lock()
	f.handle, f.key, f.payload = handle, key, bytes.Clone(payload)
	block := f.block
	f.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			f.mu.Lock()
			f.ctxErr = ctx.Err()
			f.mu.Unlock()
			return SignAnswer{Error: "stopped"}
		}
	}
	return f.answer
}

func signServer(t *testing.T, sg Signer) (*Server, string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "p.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(NewHandles())
	s.SetSigner(sg, time.Minute)
	done := make(chan error, 1)
	go func() { done <- s.Serve(ln) }()
	t.Cleanup(func() {
		_ = ln.Close()
		s.Close()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return s, sock
}

func signEnv(sock string) []string {
	return []string{EnvUserData + "=" + UserDataPrefix + strings.Repeat("a", handleLen), SocketEnv + "=" + sock}
}

func TestRequestSignRoundTrip(t *testing.T) {
	f := &fakeSigner{answer: SignAnswer{Armor: "-----BEGIN PGP SIGNATURE-----\n", Status: "[GNUPG:] SIG_CREATED D\n"}}
	_, sock := signServer(t, f)
	got, ok := RequestSign(nil, signEnv(sock), "BD8E9E62", []byte("tree x\n\nmsg\n"), time.Minute)
	if !ok || got != f.answer {
		t.Fatalf("answer %+v ok %v", got, ok)
	}
	if f.handle != strings.Repeat("a", handleLen) || f.key != "BD8E9E62" || string(f.payload) != "tree x\n\nmsg\n" {
		t.Fatalf("signer saw %q %q %q", f.handle, f.key, f.payload)
	}
}

func TestRequestSignFallbackAndErrors(t *testing.T) {
	f := &fakeSigner{answer: SignAnswer{Fallback: true}}
	_, sock := signServer(t, f)
	if got, ok := RequestSign(nil, signEnv(sock), "k", []byte("p"), time.Minute); !ok || !got.Fallback {
		t.Fatalf("answer %+v ok %v", got, ok)
	}
	if _, ok := RequestSign(nil, []string{SocketEnv + "=" + sock}, "k", []byte("p"), time.Minute); ok {
		t.Fatal("request without our handle sent")
	}
	if _, ok := RequestSign(nil, signEnv(sock), "", []byte("p"), time.Minute); ok {
		t.Fatal("empty key sent")
	}
	if _, ok := RequestSign(nil, signEnv(sock), "k\n", []byte("p"), time.Minute); ok {
		t.Fatal("key with a control character sent")
	}
	if got, ok := RequestSign(nil, signEnv(sock), "C O Mitter <c@example.com>", []byte("p"), time.Minute); !ok || !got.Fallback {
		t.Fatalf("identity as key: %+v %v", got, ok)
	}
	if _, ok := RequestSign(nil, signEnv(sock), "k", bytes.Repeat([]byte("x"), MaxSignPayload+1), time.Minute); ok {
		t.Fatal("oversized payload sent")
	}
}

func TestServerWithoutSignerFallsBack(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "p.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(NewHandles())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ln) }()
	defer func() {
		_ = ln.Close()
		s.Close()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}()
	got, ok := RequestSign(nil, signEnv(sock), "k", []byte("p"), time.Minute)
	if !ok || !got.Fallback {
		t.Fatalf("answer %+v ok %v", got, ok)
	}
}

func TestCloseCancelsWaitingSign(t *testing.T) {
	f := &fakeSigner{block: make(chan struct{})}
	s, sock := signServer(t, f)
	res := make(chan bool, 1)
	go func() {
		_, ok := RequestSign(nil, signEnv(sock), "k", []byte("p"), time.Minute)
		res <- ok
	}()
	deadline := time.After(2 * time.Second)
	for {
		f.mu.Lock()
		seen := f.key != ""
		f.mu.Unlock()
		if seen {
			break
		}
		select {
		case <-deadline:
			t.Fatal("signer not reached")
		case <-time.After(5 * time.Millisecond):
		}
	}
	s.Close()
	<-res
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ctxErr == nil {
		t.Fatal("signer context not cancelled on close")
	}
}

func (f *fakeSigner) Open(pid int) (string, func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.openErr != nil {
		return "", nil, f.openErr
	}
	f.opened = append(f.opened, pid)
	f.ended = make(chan struct{})
	ended := f.ended
	return strings.Repeat("c", handleLen), func() { close(ended) }, nil
}

func openEnv(sock string) []string { return []string{SocketEnv + "=" + sock} }

func TestOpenGivesAHandleUntilTheConnectionCloses(t *testing.T) {
	f := &fakeSigner{}
	_, sock := signServer(t, f)
	handle, closeRun, ok := Open(nil, openEnv(sock))
	if !ok || handle != strings.Repeat("c", handleLen) {
		t.Fatalf("handle %q ok %v", handle, ok)
	}
	f.mu.Lock()
	ended := f.ended
	pids := slices.Clone(f.opened)
	f.mu.Unlock()
	if len(pids) != 1 || pids[0] != os.Getpid() {
		t.Fatalf("opened for %v", pids)
	}
	select {
	case <-ended:
		t.Fatal("the run ended while the helper still holds the connection")
	case <-time.After(50 * time.Millisecond):
	}
	closeRun()
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("the run did not end after the connection closed")
	}
}

func TestOpenWithoutSocketSignerOrRoom(t *testing.T) {
	if _, _, ok := Open(nil, nil); ok {
		t.Fatal("opened without a socket")
	}
	if _, _, ok := Open(nil, openEnv(filepath.Join(t.TempDir(), "none.sock"))); ok {
		t.Fatal("opened without a server")
	}
	f := &fakeSigner{openErr: errors.New("full")}
	_, sock := signServer(t, f)
	if _, _, ok := Open(nil, openEnv(sock)); ok {
		t.Fatal("opened although the signer refused")
	}
	sock2 := filepath.Join(t.TempDir(), "p.sock")
	ln, err := net.Listen("unix", sock2)
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(NewHandles())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ln) }()
	defer func() {
		_ = ln.Close()
		s.Close()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}()
	if _, _, ok := Open(nil, openEnv(sock2)); ok {
		t.Fatal("opened on a server without a signer")
	}
}

func TestOpenIsLimitedAndServerCloseEndsRuns(t *testing.T) {
	f := &fakeSigner{}
	s, sock := signServer(t, f)
	var closers []func()
	for range maxOpens {
		_, c, ok := Open(nil, openEnv(sock))
		if !ok {
			t.Fatal("open refused below the limit")
		}
		closers = append(closers, c)
	}
	if _, _, ok := Open(nil, openEnv(sock)); ok {
		t.Fatal("opened above the limit")
	}
	f.mu.Lock()
	ended := f.ended
	f.mu.Unlock()
	s.Close()
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("close did not end the open runs")
	}
	for _, c := range closers {
		c()
	}
}

func TestOpenRejectsOtherFieldsAndBadHandles(t *testing.T) {
	f := &fakeSigner{}
	_, sock := signServer(t, f)
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte(`{"v":1,"event":"open","handle":"` + strings.Repeat("a", handleLen) + `"}` + "\n"))
	line, _ := bufio.NewReader(conn).ReadString('\n')
	if strings.Contains(line, "handle") {
		t.Fatalf("answered %q", line)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.opened) != 0 {
		t.Fatal("opened with a handle in the request")
	}
}
