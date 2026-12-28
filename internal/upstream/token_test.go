package upstream

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type tokenServer struct {
	*httptest.Server
	mu    sync.Mutex
	want  string
	auths []string
}

func newTokenServer(t *testing.T, want string) *tokenServer {
	t.Helper()
	var calls atomic.Int32
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return echoServer(&calls) }, &mcp.StreamableHTTPOptions{Stateless: true})
	s := &tokenServer{want: want}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.auths = append(s.auths, r.Header.Get("Authorization"))
		ok := r.Header.Get("Authorization") == "Bearer "+s.want
		s.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *tokenServer) rotate(want string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.want = want
}

func (s *tokenServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.auths...)
}

type tokenScript struct {
	argv          []string
	token, counts string
}

func newTokenScript(t *testing.T, token string) tokenScript {
	t.Helper()
	dir := t.TempDir()
	s := tokenScript{token: filepath.Join(dir, "token"), counts: filepath.Join(dir, "runs")}
	s.argv = []string{"sh", "-c", `echo >>"$2"; cat "$1"`, "sh", s.token, s.counts}
	s.set(t, token)
	return s
}

func (s tokenScript) set(t *testing.T, token string) {
	t.Helper()
	if err := os.WriteFile(s.token, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (s tokenScript) runs() int {
	b, _ := os.ReadFile(s.counts)
	return strings.Count(string(b), "\n")
}

func tokenPool(t *testing.T, srv *tokenServer, argv []string, o Options) (*Pool, Def) {
	t.Helper()
	d := Def{Type: "http", URL: srv.URL + "/mcp", Headers: map[string]string{"Authorization": "Bearer from-the-definition"}}
	o.Transport = srv.Client().Transport
	o.TokenCommands = map[string][]string{srv.URL + "/mcp/": argv}
	if o.MayUse == nil {
		o.MayUse = func(_, name string) bool { return name == "up" }
	}
	return newTestPool(t, o), d
}

func echo(t *testing.T, p *Pool, d Def) error {
	t.Helper()
	_, err := p.Call(context.Background(), "a1", "up", d, "echo", echoArgs(t, "x"))
	return err
}

func TestTheTokenOfTheCommandIsSent(t *testing.T) {
	srv := newTokenServer(t, "tok-one")
	script := newTokenScript(t, "tok-one")
	p, d := tokenPool(t, srv, script.argv, Options{})
	for range 3 {
		if err := echo(t, p, d); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range srv.seen() {
		if a != "Bearer tok-one" {
			t.Fatalf("authorization %q", a)
		}
	}
	if script.runs() != 1 {
		t.Fatalf("command ran %d times", script.runs())
	}
}

func TestARefusedTokenIsReadAgain(t *testing.T) {
	srv := newTokenServer(t, "tok-one")
	script := newTokenScript(t, "tok-one")
	p, d := tokenPool(t, srv, script.argv, Options{})
	if err := echo(t, p, d); err != nil {
		t.Fatal(err)
	}
	srv.rotate("tok-two")
	script.set(t, "tok-two")
	if err := echo(t, p, d); err != nil {
		t.Fatal(err)
	}
	if script.runs() != 2 {
		t.Fatalf("command ran %d times", script.runs())
	}
}

func TestAFailingTokenCommandSaysSoAndAlerts(t *testing.T) {
	for name, tc := range map[string]struct {
		argv []string
		want error
		log  string
	}{
		"exit":    {[]string{"sh", "-c", "echo tok-hidden; echo tok-hidden >&2; exit 1"}, ErrTokenCommand, "token command failed"},
		"empty":   {[]string{"true"}, ErrTokenCommand, "token command failed"},
		"spaces":  {[]string{"echo", "tok-hidden tok-hidden"}, ErrTokenCommand, "token command failed"},
		"missing": {[]string{"gatekeeper-test-no-such-command"}, ErrTokenCommand, "token command failed"},
		"refused": {[]string{"echo", "tok-hidden"}, ErrTokenRefused, "token refused (HTTP 401)"},
	} {
		t.Run(name, func(t *testing.T) {
			log := captureLog(t)
			srv := newTokenServer(t, "tok-one")
			clk := &clock{t: time.Unix(1_000_000, 0)}
			rec := &recFailing{}
			p, d := tokenPool(t, srv, tc.argv, Options{Now: clk.Now, OnFailing: rec.record})
			for range failingAfter {
				clk.Add(time.Minute)
				err := echo(t, p, d)
				if !errors.Is(err, tc.want) || !errors.Is(err, ErrUnavailable) {
					t.Fatalf("err = %v, want %v", err, tc.want)
				}
				if err := echo(t, p, d); !errors.Is(err, tc.want) {
					t.Fatalf("during the backoff: %v", err)
				}
				if strings.Contains(err.Error(), "tok-hidden") {
					t.Fatalf("error echoes the output: %v", err)
				}
			}
			if strings.Contains(log.String(), "tok-hidden") || !strings.Contains(log.String(), tc.log) {
				t.Fatalf("log:\n%s", log)
			}
			if got := rec.list(); len(got) != 1 || got[0] != "up: "+tc.log {
				t.Fatalf("reports = %v", got)
			}
		})
	}
}

func TestATokenRefusedOnAnOpenConnectionSaysSo(t *testing.T) {
	srv := newTokenServer(t, "tok-one")
	script := newTokenScript(t, "tok-one")
	p, d := tokenPool(t, srv, script.argv, Options{})
	if err := echo(t, p, d); err != nil {
		t.Fatal(err)
	}
	srv.rotate("tok-two")
	if err := echo(t, p, d); !errors.Is(err, ErrTokenRefused) {
		t.Fatalf("err = %v", err)
	}
	if err := echo(t, p, d); !errors.Is(err, ErrTokenRefused) {
		t.Fatalf("during the backoff: %v", err)
	}
}

type recRT struct{ got *http.Request }

func (r *recRT) RoundTrip(req *http.Request) (*http.Response, error) {
	r.got = req
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

func TestTheTokenGoesOnlyToExactlyTheConfiguredURL(t *testing.T) {
	const configured = "https://api.example.com/mcp/x/all"
	for url, want := range map[string]bool{
		configured:                               true,
		configured + "/":                         true,
		"https://API.example.com/mcp/x/all":      true,
		"https://api.example.com/mcp/x":          false,
		"https://api.example.com/mcp/x/all/y":    false,
		"https://api.example.com/mcp/x/all?a=1":  false,
		"https://api.example.com:8443/mcp/x/all": false,
		"https://other.example.com/mcp/x/all":    false,
		"http://api.example.com/mcp/x/all":       false,
	} {
		script := newTokenScript(t, "tok-one")
		base := &recRT{}
		rt := tokenRT{base: base, url: configured, src: &tokenSource{argv: script.argv}, fault: &fault{}}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if got := base.got.Header.Get("Authorization") == "Bearer tok-one"; got != want {
			t.Errorf("%s: token sent = %v, want %v", url, got, want)
		}
		if !want && script.runs() != 0 {
			t.Errorf("%s: command ran", url)
		}
	}
}

func TestOtherUpstreamsGetNoToken(t *testing.T) {
	srv := newTokenServer(t, "tok-one")
	script := newTokenScript(t, "tok-one")
	p, _ := tokenPool(t, srv, script.argv, Options{})
	_, _ = p.Tools(context.Background(), "a1", "other", Def{Type: "http", URL: srv.URL + "/elsewhere"})
	for _, a := range srv.seen() {
		if a != "" {
			t.Fatalf("authorization %q", a)
		}
	}
	if script.runs() != 0 {
		t.Fatal("command ran")
	}
}

func TestTheTokenDoesNotFollowARedirect(t *testing.T) {
	other := newTokenServer(t, "tok-one")
	first := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/mcp", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(first.Close)
	script := newTokenScript(t, "tok-one")
	p := newTestPool(t, Options{Transport: first.Client().Transport, TokenCommands: map[string][]string{first.URL + "/mcp": script.argv}, MayUse: func(string, string) bool { return true }})
	if err := echo(t, p, Def{Type: "http", URL: first.URL + "/mcp"}); err == nil {
		t.Fatal("expected an error")
	}
	if got := other.seen(); len(got) != 0 {
		t.Fatalf("redirect followed: %v", got)
	}
}

func TestADefinitionCannotNameATokenCommand(t *testing.T) {
	for _, def := range []string{
		`{"type":"http","url":"https://api.example.com/mcp","token_command":["id"]}`,
		`{"type":"http","url":"https://api.example.com/mcp","tokenCommand":["id"]}`,
	} {
		d, err := ParseDef([]byte(def))
		if err != nil {
			continue
		}
		p := newTestPool(t, Options{})
		if p.tokenSourceFor(d) != nil {
			t.Fatalf("%s gives a token source", def)
		}
	}
}

func TestWaitersShareOneRunOfTheCommandAndCanGiveUp(t *testing.T) {
	script := newTokenScript(t, "unused")
	gate := filepath.Join(t.TempDir(), "gate")
	if err := syscall.Mkfifo(gate, 0o600); err != nil {
		t.Fatal(err)
	}
	joined := make(chan struct{}, 16)
	src := &tokenSource{argv: []string{"sh", "-c", `echo >>"$2"; cat "$1"; exit 1`, "sh", gate, script.counts}, joined: func() { joined <- struct{}{} }}
	const callers = 4
	errs := make(chan error, callers)
	for range callers {
		go func() {
			_, err := src.get(context.Background(), "")
			errs <- err
		}()
	}
	for range callers {
		<-joined
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := src.get(gone, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("a caller that gave up got %v", err)
	}
	if err := os.WriteFile(gate, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range callers {
		if err := <-errs; !errors.Is(err, ErrTokenCommand) {
			t.Fatalf("err = %v", err)
		}
	}
	if script.runs() != 1 {
		t.Fatalf("command ran %d times", script.runs())
	}
}
