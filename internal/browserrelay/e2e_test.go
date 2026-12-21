package browserrelay

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
)

const (
	modeEnv   = "GK_BROWSERRELAY_TEST_MODE"
	issuerEnv = "GK_BROWSERRELAY_TEST_ISSUER"
	directEnv = "GK_BROWSERRELAY_TEST_DIRECT"
	wrapEnv   = "GK_BROWSERRELAY_TEST_WRAP"
	waitLimit = 20 * time.Second
)

func TestMain(m *testing.M) {
	switch os.Getenv(modeEnv) {
	case "helper":
		os.Exit(RunHelper(HelperEnv{Args: os.Args[1:], Environ: os.Environ(), Stderr: os.Stderr}))
	case "tool":
		os.Exit(fakeTool())
	}
	os.Exit(m.Run())
}

func randHex() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func fakeTool() int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 10
	}
	port := ln.Addr().(*net.TCPAddr).Port
	state := randHex()
	auth := os.Getenv(issuerEnv) + "/auth?" + url.Values{
		"client_id": {"kubernetes"}, "response_type": {"code"}, "state": {state},
		"redirect_uri":   {"http://localhost:" + strconv.Itoa(port)},
		"code_challenge": {"challenge"}, "code_challenge_method": {"S256"},
	}.Encode()
	got := make(chan string, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		if !q.Has("code") {
			http.Redirect(w, r, auth, http.StatusFound)
			return
		}
		if q.Get("state") != state {
			http.Error(w, "state does not match", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("ok"))
		select {
		case got <- q.Get("code"):
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	target := "http://localhost:" + strconv.Itoa(port) + "/"
	argv := append(strings.Split(os.Getenv(wrapEnv), "\x1f"), "xdg-open", target)
	if argv[0] == "" {
		argv = argv[1:]
	}
	opener := exec.Command(argv[0], argv[1:]...)
	if os.Getenv(directEnv) == "1" {
		opener = exec.Command(os.Getenv("BROWSER"), auth)
		opener.Env = append(os.Environ(), modeEnv+"=helper")
	}
	opener.Stderr = os.Stderr
	if err := opener.Run(); err != nil {
		fmt.Println("opener failed:", err)
		return 11
	}
	fmt.Println("port=" + strconv.Itoa(port))
	select {
	case c := <-got:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		fmt.Println("code=" + c)
		return 0
	case <-time.After(waitLimit):
		return 12
	}
}

type fakeLog struct {
	mu   sync.Mutex
	put  []approval.ActionView
	done chan [2]string
}

func newFakeLog() *fakeLog { return &fakeLog{done: make(chan [2]string, 16)} }

func (l *fakeLog) PutAction(v approval.ActionView) {
	l.mu.Lock()
	l.put = append(l.put, v)
	l.mu.Unlock()
}

func (l *fakeLog) DoneAction(id, outcome string) { l.done <- [2]string{id, outcome} }

type fakeNotifier struct{ ch chan approval.Notification }

func (n fakeNotifier) Notify(_ context.Context, x approval.Notification) error {
	n.ch <- x
	return nil
}

type fakeAudit struct {
	mu   sync.Mutex
	recs []audit.Record
}

func (a *fakeAudit) Write(r audit.Record) error {
	a.mu.Lock()
	a.recs = append(a.recs, r)
	a.mu.Unlock()
	return nil
}

func (a *fakeAudit) decisions() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, r := range a.recs {
		out = append(out, r.Decision+":"+r.Facts["reason"])
	}
	return out
}

type fakeOpener struct {
	mu   sync.Mutex
	urls []string
	ids  []string
}

func (o *fakeOpener) open(_ context.Context, argv []string, u, identity string) error {
	o.mu.Lock()
	o.urls = append(o.urls, strings.Join(argv, " ")+" "+u)
	o.ids = append(o.ids, identity)
	o.mu.Unlock()
	return nil
}

func (o *fakeOpener) calls() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.urls...)
}

type e2e struct {
	relay  *Relay
	log    *fakeLog
	notes  chan approval.Notification
	audit  *fakeAudit
	opener *fakeOpener
	issuer *httptest.Server
	sock   string
	bin    string
}

func newE2E(t *testing.T) *e2e {
	t.Helper()
	e := &e2e{log: newFakeLog(), notes: make(chan approval.Notification, 16), audit: &fakeAudit{}, opener: &fakeOpener{}}
	e.issuer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		http.Redirect(w, r, q.Get("redirect_uri")+"/?"+url.Values{"code": {"the-code"}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	}))
	t.Cleanup(e.issuer.Close)
	origin, err := NormalizeOrigin(e.issuer.URL)
	if err != nil {
		t.Fatal(err)
	}
	reg := actions.New(e.log, fakeNotifier{e.notes}, func(id string) string { return "https://gate.example.com/act/" + id })
	t.Cleanup(func() { _ = reg.Stop() })
	e.relay = New(Options{
		Settings: func() Settings { return Settings{Origins: []string{origin}, Opener: []string{"xdg-open"}} },
		Actions:  reg, Audit: e.audit, Procs: LinuxProcs{}, Open: e.opener.open,
	})
	t.Cleanup(e.relay.Stop)
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	e.sock = filepath.Join(dir, "run", "browser.sock")
	ln, err := net.Listen("unix", e.sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(e.relay)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = ln.Close(); srv.Close() })
	e.bin, err = os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	scripts := filepath.Join(dir, "bin")
	if err := os.Mkdir(scripts, 0o700); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n" + modeEnv + "=helper \"$BROWSER\" \"$1\"\n"
	if err := os.WriteFile(filepath.Join(scripts, "xdg-open"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", scripts+string(os.PathListSeparator)+os.Getenv("PATH"))
	return e
}

func (e *e2e) startTool(t *testing.T, direct bool, wrap []string) (*exec.Cmd, *bufio.Scanner) {
	t.Helper()
	cmd := exec.Command(e.bin)
	env := []string{modeEnv + "=tool", issuerEnv + "=" + e.issuer.URL, "BROWSER=" + e.bin, SocketEnv + "=" + e.sock,
		"XDG_CURRENT_DESKTOP=" + genericDesktop, "XDG_UTILS_OVERRIDE_DE=" + genericOverride, "PATH=" + os.Getenv("PATH")}
	if direct {
		env = append(env, directEnv+"=1")
	}
	if len(wrap) > 0 {
		env = append(env, wrapEnv+"="+strings.Join(wrap, "\x1f"))
	}
	cmd.Env = env
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd, bufio.NewScanner(out)
}

func (e *e2e) note(t *testing.T) approval.Notification {
	t.Helper()
	select {
	case n := <-e.notes:
		return n
	case <-time.After(waitLimit):
		t.Fatalf("no notification; audit: %v", e.audit.decisions())
	}
	return approval.Notification{}
}

func phone(t *testing.T, issuer *httptest.Server, login string) string {
	t.Helper()
	c := issuer.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Get(login)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("issuer status %d", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

func assertNoSecrets(t *testing.T, n approval.Notification, it Item) {
	t.Helper()
	for _, field := range []string{n.Summary, n.URL} {
		for _, bad := range []string{it.LoginURL, "state", "code_challenge", "user_code", "redirect_uri", it.State} {
			if bad != "" && strings.Contains(field, bad) {
				t.Fatalf("notification field %q leaks %q", field, bad)
			}
		}
	}
}

func runRelayE2E(t *testing.T, direct bool, wrap ...string) {
	e := newE2E(t)
	cmd, out := e.startTool(t, direct, wrap)
	n := e.note(t)
	q := e.relay.Queue()
	if len(q) != 1 {
		t.Fatalf("queue: %+v", q)
	}
	it := q[0]
	host := strings.TrimPrefix(e.issuer.URL, "https://")
	host = host[:strings.IndexByte(host, ':')]
	if !it.Relay || it.Kind != "browser_login" || it.ID != n.ID || it.OriginHost != host || !strings.HasPrefix(it.LoginURL, e.issuer.URL+"/auth?") || it.CallbackPath != "/" || it.State == "" {
		t.Fatalf("item: %+v", it)
	}
	if n.Kind != "action" || n.Action != "browser_login" || n.Summary != it.Tool+" needs a browser login at "+host || n.URL != "https://gate.example.com/act/"+it.ID {
		t.Fatalf("notification: %+v", n)
	}
	if !strings.HasPrefix(it.Tool, "browserrelay") {
		t.Fatalf("tool name %q is not the test binary", it.Tool)
	}
	assertNoSecrets(t, n, it)
	if !out.Scan() || out.Text() != "port="+strconv.Itoa(it.CallbackPort) {
		t.Fatalf("tool said %q", out.Text())
	}
	opened := e.opener.calls()
	for limit := time.Now().Add(waitLimit); len(opened) == 0 && time.Now().Before(limit); opened = e.opener.calls() {
		time.Sleep(10 * time.Millisecond)
	}
	if len(opened) != 1 {
		t.Fatalf("local opens: %v", opened)
	}
	if !direct && opened[0] != "xdg-open http://localhost:"+strconv.Itoa(it.CallbackPort)+"/" {
		t.Fatalf("local open: %v", opened)
	}
	cb := phone(t, e.issuer, it.LoginURL)
	if _, err := e.relay.Deliver(context.Background(), it.ID, strings.Replace(cb, "the-code", "other", 1)+"&state=x"); !errors.Is(err, ErrMismatch) {
		t.Fatalf("forged callback: %v", err)
	}
	status, err := e.relay.Deliver(context.Background(), it.ID, cb)
	if err != nil || status != http.StatusOK {
		t.Fatalf("deliver: %d %v", status, err)
	}
	if _, err := e.relay.Deliver(context.Background(), it.ID, cb); !errors.Is(err, ErrUsed) && !errors.Is(err, ErrUnknown) {
		t.Fatalf("second deliver: %v", err)
	}
	if !out.Scan() || out.Text() != "code=the-code" {
		t.Fatalf("tool said %q", out.Text())
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("tool: %v", err)
	}
	select {
	case d := <-e.log.done:
		if d != [2]string{it.ID, "done"} {
			t.Fatalf("done: %v", d)
		}
	case <-time.After(waitLimit):
		t.Fatal("action not closed after the tool exited")
	}
	if len(e.relay.Queue()) != 0 {
		t.Fatal("queue not empty after the tool exited")
	}
}

func TestE2EKubeloginStyle(t *testing.T) { runRelayE2E(t, false) }

func TestE2EDirectBrowserStyle(t *testing.T) { runRelayE2E(t, true) }

func TestE2EWrappersAreNotTheTool(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "lock")
	for _, c := range []struct {
		name string
		bins []string
		wrap []string
	}{
		{"timeout", []string{"timeout"}, []string{"timeout", "60"}},
		{"flock", []string{"flock"}, []string{"flock", "-w", "10", lock}},
		{"nested", []string{"timeout", "flock", "nice", "setsid", "env", "stdbuf"}, []string{"timeout", "60", "flock", lock, "nice", "-n", "1", "setsid", "env", "stdbuf", "-o0"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, bin := range c.bins {
				if _, err := exec.LookPath(bin); err != nil {
					t.Skipf("%s not installed", bin)
				}
			}
			runRelayE2E(t, false, c.wrap...)
		})
	}
}

func TestE2EHelperFallsBackWhenGatekeeperIsDown(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "opened")
	scripts := filepath.Join(dir, "bin")
	if err := os.Mkdir(scripts, 0o700); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nprintf '%s %s %s %s\\n' \"$1\" \"$DISPLAY\" \"${BROWSER:-unset}\" \"${XDG_CURRENT_DESKTOP:-unset}\" > " + marker + "\n"
	if err := os.WriteFile(filepath.Join(scripts, "xdg-open"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "https://example.com/x")
	cmd.Env = []string{modeEnv + "=helper", "PATH=" + scripts, SocketEnv + "=" + filepath.Join(dir, "missing.sock"),
		"BROWSER=" + bin, "XDG_CURRENT_DESKTOP=" + genericDesktop, SavedDisplay + "=:7", SavedDesktop + "=GNOME"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper: %v %s", err, out)
	}
	b, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "https://example.com/x :7 unset GNOME\n" {
		t.Fatalf("fallback ran with %q", b)
	}
}

func (o *fakeOpener) identities() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.ids...)
}
