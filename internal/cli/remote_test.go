package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remotegit"
	"github.com/cwrau/gatekeeper-mcp/internal/remoteproxy"
)

type fakeMain struct {
	t        *testing.T
	srv      *httptest.Server
	mu       sync.Mutex
	pub      ed25519.PublicKey
	token    string
	sessions map[string]string
	deleted  []string
	verifier *hostauth.Verifier
	maxTTL   time.Duration

	dropUpstreams bool
	unknown       map[string]bool
}

func newFakeMain(t *testing.T) *fakeMain {
	t.Helper()
	f := &fakeMain{t: t, token: "enroll-token", sessions: map[string]string{}}
	f.verifier = &hostauth.Verifier{Lookup: func(host string) (ed25519.PublicKey, bool, bool) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.pub, true, f.pub != nil && host == "example-host"
	}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serveSigned))
	t.Cleanup(f.srv.Close)
	return f
}

var cliServerPriv, cliServerPub = func() (ed25519.PrivateKey, ed25519.PublicKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return priv, pub
}()

var cliFingerprint = hostauth.Fingerprint(cliServerPub)

func (f *fakeMain) serveSigned(w http.ResponseWriter, r *http.Request) {
	rec := httptest.NewRecorder()
	f.handle(rec, r)
	h := w.Header()
	maps.Copy(h, rec.Header())
	body := rec.Body.Bytes()
	if r.URL.Path == hostproto.PathServerKey {
		h.Set(hostauth.HeaderRespSig, hostauth.SignServerKey(cliServerPriv, r.URL.Query().Get("nonce"), hostauth.BodyHash(body)))
	} else if h.Get("X-Test-Unauthed") == "" {
		h.Set(hostauth.HeaderRespSig, hostauth.SignResponse(cliServerPriv, r, rec.Code, hostauth.BodyHash(body)))
	}
	h.Del("X-Test-Unauthed")
	w.WriteHeader(rec.Code)
	if _, err := w.Write(body); err != nil {
		f.t.Errorf("write response: %v", err)
	}
}

func (f *fakeMain) encode(w http.ResponseWriter, v any) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		f.t.Errorf("encode response: %v", err)
	}
}

func (f *fakeMain) handle(w http.ResponseWriter, r *http.Request) {
	{
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == hostproto.PathServerKey {
			f.encode(w, hostauth.EnrollResponse{ServerKey: base64.StdEncoding.EncodeToString(cliServerPub)})
			return
		}
		if r.URL.Path == hostproto.PathEnroll {
			var req hostproto.EnrollRequest
			if json.Unmarshal(body, &req) != nil || req.Token != f.token {
				http.Error(w, "no", http.StatusForbidden)
				return
			}
			pub, err := base64.StdEncoding.DecodeString(req.PubKey)
			if err != nil || len(pub) != ed25519.PublicKeySize {
				http.Error(w, "no", http.StatusBadRequest)
				return
			}
			f.mu.Lock()
			f.pub = pub
			f.mu.Unlock()
			f.encode(w, hostauth.EnrollResponse{ServerKey: base64.StdEncoding.EncodeToString(cliServerPub)})
			return
		}
		if _, err := f.verifier.Verify(r, body); err != nil {
			w.Header().Set("X-Test-Unauthed", "1")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == hostproto.PathSessions:
			var req hostproto.SessionRequest
			_ = json.Unmarshal(body, &req)
			for _, n := range req.Upstreams {
				if f.unknown[n] {
					w.WriteHeader(http.StatusUnprocessableEntity)
					f.encode(w, map[string]string{"error": "unknown upstream " + n})
					return
				}
			}
			f.mu.Lock()
			id := "rs-" + string(rune('a'+len(f.sessions)))
			f.sessions[id] = string(body)
			f.mu.Unlock()
			resp := hostproto.SessionResponse{ID: id}
			if !f.dropUpstreams {
				resp.Upstreams = req.Upstreams
			}
			if f.maxTTL > 0 {
				ttl := f.maxTTL
				if d := time.Duration(req.ExpiresInSeconds) * time.Second; d > 0 && d < ttl {
					ttl = d
				}
				at := time.Now().Add(ttl)
				resp.ExpiresAt = &at
			}
			f.encode(w, resp)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, hostproto.PathSessions+"/"):
			f.mu.Lock()
			f.deleted = append(f.deleted, strings.TrimPrefix(r.URL.Path, hostproto.PathSessions+"/"))
			f.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}
}

type remoteEnv struct {
	t      *testing.T
	state  string
	home   string
	stdout bytes.Buffer
	stderr bytes.Buffer
}

func newRemoteEnv(t *testing.T) *remoteEnv {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &remoteEnv{t: t, home: filepath.Join(root, "home"), state: filepath.Join(root, "state")}
}

func (e *remoteEnv) run(args ...string) int {
	e.stdout.Reset()
	e.stderr.Reset()
	env := Env{Stdout: &e.stdout, Stderr: &e.stderr, Getenv: func(k string) string {
		if k == "HOME" {
			return e.home
		}
		return ""
	}}
	return Run(append(args, "-state-dir", e.state), env)
}

func (e *remoteEnv) json(v any) {
	e.t.Helper()
	if err := json.Unmarshal(e.stdout.Bytes(), v); err != nil {
		e.t.Fatalf("stdout is not JSON: %v\n%s", err, e.stdout.String())
	}
}

func TestRemoteLifecycle(t *testing.T) {
	m := newFakeMain(t)
	e := newRemoteEnv(t)
	proj := filepath.Join(e.home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}

	if code := e.run("remote", "enroll", "-url", m.srv.URL, "-token", "enroll-token", "-host", "example-host", "-server-key-sha256", cliFingerprint); code != ExitOK {
		t.Fatalf("enroll: %d %s", code, e.stderr.String())
	}
	if !strings.Contains(e.stdout.String(), "\n  \"host\": \"example-host\"") {
		t.Fatalf("not pretty JSON: %q", e.stdout.String())
	}
	if strings.Contains(e.stdout.String(), "enroll-token") {
		t.Fatal("token echoed")
	}
	if code := e.run("remote", "enroll", "-url", m.srv.URL, "-token", "enroll-token", "-host", "example-host", "-server-key-sha256", cliFingerprint); code != ExitError {
		t.Fatalf("second enroll: %d", code)
	}

	if code := e.run("remote", "session", "register", "-label", "lab", "-expires", "24h", "-map", "/workspace="+proj); code != ExitOK {
		t.Fatalf("register: %d %s", code, e.stderr.String())
	}
	var reg struct {
		ID        string                             `json:"id"`
		Token     string                             `json:"token"`
		RemoteID  string                             `json:"remote_id"`
		ExpiresAt string                             `json:"expires_at"`
		PathMap   []struct{ Container, Host string } `json:"path_map"`
	}
	e.json(&reg)
	if len(reg.Token) != 64 || reg.RemoteID != "rs-a" || reg.ExpiresAt == "" || reg.PathMap[0].Container != "/workspace" {
		t.Fatalf("register output: %+v", reg)
	}
	raw, _ := os.ReadFile(filepath.Join(e.state, "sessions.json"))
	if strings.Contains(string(raw), reg.Token) {
		t.Fatal("token stored in clear")
	}

	if code := e.run("remote", "session", "list"); code != ExitOK || strings.Contains(e.stdout.String(), reg.Token) {
		t.Fatalf("list: %d %s", code, e.stdout.String())
	}
	var listed []struct{ ID string }
	e.json(&listed)
	if len(listed) != 1 || listed[0].ID != reg.ID {
		t.Fatalf("list = %+v", listed)
	}

	if code := e.run("remote", "session", "revoke", reg.ID); code != ExitOK {
		t.Fatalf("revoke: %d %s", code, e.stderr.String())
	}
	if len(m.deleted) != 1 || m.deleted[0] != "rs-a" {
		t.Fatalf("deleted = %v", m.deleted)
	}
	if code := e.run("remote", "session", "revoke", reg.ID); code != ExitError {
		t.Fatalf("second revoke: %d", code)
	}
}

func TestRemoteRegisterRefusesForbiddenMap(t *testing.T) {
	m := newFakeMain(t)
	e := newRemoteEnv(t)
	if err := os.MkdirAll(filepath.Join(e.home, ".ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code := e.run("remote", "enroll", "-url", m.srv.URL, "-token", "enroll-token", "-host", "example-host", "-server-key-sha256", cliFingerprint); code != ExitOK {
		t.Fatalf("enroll: %d %s", code, e.stderr.String())
	}
	for _, host := range []string{e.home, filepath.Join(e.home, ".ssh"), e.state, "/"} {
		if code := e.run("remote", "session", "register", "-map", "/w="+host); code != ExitError {
			t.Errorf("%s: code %d", host, code)
		}
	}
	if len(m.sessions) != 0 {
		t.Fatal("main gatekeeper contacted for a refused map")
	}
}

func TestRemoteRegisterWithoutEnrollment(t *testing.T) {
	e := newRemoteEnv(t)
	if err := os.MkdirAll(e.home, 0o755); err != nil {
		t.Fatal(err)
	}
	if code := e.run("remote", "session", "register", "-map", "/w="+e.home); code != ExitError || !strings.Contains(e.stderr.String(), "enroll") {
		t.Fatalf("code %d %s", code, e.stderr.String())
	}
}

func TestRemoteUsageErrors(t *testing.T) {
	e := newRemoteEnv(t)
	for _, args := range [][]string{
		{"remote"},
		{"remote", "bogus"},
		{"remote", "session"},
		{"remote", "session", "bogus"},
		{"remote", "enroll"},
		{"remote", "enroll", "-url", "https://x", "-token", "t"},
		{"remote", "enroll", "-url", "https://x", "-token", "t", "-host", "example-host"}, {"remote", "session", "register"},
		{"remote", "session", "revoke"},
		{"remote", "session", "revoke", "../x"},
		{"remote", "serve"},
		{"remote", "serve", "-listen", "127.0.0.1:0", "-max-download-mib", "0"},
		{"remote", "serve", "-listen", "127.0.0.1:0", "-max-download-mib", "65537"},
	} {
		if code := e.run(args...); code != ExitUsage {
			t.Errorf("%v: code %d", args, code)
		}
	}
}

func TestRemoteEnrollRefusesAWrongFingerprintAndLeavesNothing(t *testing.T) {
	m := newFakeMain(t)
	e := newRemoteEnv(t)
	wrong := strings.Repeat("0", 64)
	if code := e.run("remote", "enroll", "-url", m.srv.URL, "-token", "enroll-token", "-host", "example-host", "-server-key-sha256", wrong); code != ExitError {
		t.Fatalf("code %d", code)
	}
	if !strings.Contains(e.stderr.String(), "server key does not match the expected fingerprint") {
		t.Fatalf("stderr %q", e.stderr.String())
	}
	for _, n := range []string{remoteproxy.KeyFile, remoteproxy.IdentityFile} {
		if _, err := os.Lstat(filepath.Join(e.state, n)); err == nil {
			t.Fatalf("%s left behind", n)
		}
	}
	if code := e.run("remote", "enroll", "-url", m.srv.URL, "-token", "enroll-token", "-host", "example-host", "-server-key-sha256", "nothex"); code != ExitError {
		t.Fatalf("malformed fingerprint: code %d", code)
	}
}

func TestRemoteEnrollOutputCarriesTheFingerprint(t *testing.T) {
	m := newFakeMain(t)
	e := newRemoteEnv(t)
	if code := e.run("remote", "enroll", "-url", m.srv.URL, "-token", "enroll-token", "-host", "example-host", "-server-key-sha256", cliFingerprint); code != ExitOK {
		t.Fatalf("code %d %s", code, e.stderr.String())
	}
	var out remoteproxy.EnrollResult
	e.json(&out)
	if out.ServerKeySHA256 != cliFingerprint {
		t.Fatalf("out %+v", out)
	}
}

func TestRemoteEnrollRejectsPlainHTTPRemote(t *testing.T) {
	e := newRemoteEnv(t)
	if code := e.run("remote", "enroll", "-url", "http://gk.example.com", "-token", "t", "-host", "example-host", "-server-key-sha256", cliFingerprint); code != ExitError {
		t.Fatalf("code %d", code)
	}
	if _, err := os.Stat(e.state); err == nil {
		t.Fatal("state dir created")
	}
}

func TestRemoteServeRefusesNonLoopback(t *testing.T) {
	m := newFakeMain(t)
	e := newRemoteEnv(t)
	if code := e.run("remote", "enroll", "-url", m.srv.URL, "-token", "enroll-token", "-host", "example-host", "-server-key-sha256", cliFingerprint); code != ExitOK {
		t.Fatalf("enroll: %d %s", code, e.stderr.String())
	}
	if code := e.run("remote", "serve", "-listen", "0.0.0.0:0"); code != ExitError {
		t.Fatalf("code %d", code)
	}
}

func registerOutput(t *testing.T, e *remoteEnv, args ...string) (expiresAt time.Time) {
	t.Helper()
	if code := e.run(append([]string{"remote", "session", "register", "-map", "/w=" + filepath.Join(e.home, "proj")}, args...)...); code != ExitOK {
		t.Fatalf("register: %d %s", code, e.stderr.String())
	}
	var out struct {
		ExpiresAt time.Time `json:"expires_at"`
	}
	e.json(&out)
	return out.ExpiresAt
}

func enrolled(t *testing.T, m *fakeMain) *remoteEnv {
	t.Helper()
	e := newRemoteEnv(t)
	if err := os.MkdirAll(filepath.Join(e.home, "proj"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code := e.run("remote", "enroll", "-url", m.srv.URL, "-token", "enroll-token", "-host", "example-host", "-server-key-sha256", cliFingerprint); code != ExitOK {
		t.Fatalf("enroll: %d %s", code, e.stderr.String())
	}
	return e
}

func TestRemoteRegisterAdoptsTheServersShorterLifetime(t *testing.T) {
	m := newFakeMain(t)
	m.maxTTL = time.Hour
	e := enrolled(t, m)
	at := registerOutput(t, e, "-expires", "48h")
	if d := time.Until(at); d <= 0 || d > time.Hour+time.Minute {
		t.Fatalf("expires in %s, want at most the server cap of 1h", d)
	}
	var sent hostproto.SessionRequest
	for _, body := range m.sessions {
		_ = json.Unmarshal([]byte(body), &sent)
	}
	if sent.ExpiresInSeconds != 48*3600 {
		t.Fatalf("requested %d seconds", sent.ExpiresInSeconds)
	}
}

func TestRemoteRegisterKeepsTheOwnShorterLifetime(t *testing.T) {
	m := newFakeMain(t)
	m.maxTTL = 24 * time.Hour
	e := enrolled(t, m)
	at := registerOutput(t, e, "-expires", "2h")
	if d := time.Until(at); d <= 0 || d > 2*time.Hour+time.Minute {
		t.Fatalf("expires in %s", d)
	}
}

func TestRemoteRegisterWithoutExpiresFollowsTheServer(t *testing.T) {
	m := newFakeMain(t)
	m.maxTTL = 24 * time.Hour
	e := enrolled(t, m)
	at := registerOutput(t, e)
	if d := time.Until(at); d <= 23*time.Hour || d > 24*time.Hour+time.Minute {
		t.Fatalf("expires in %s, want the server default of 24h", d)
	}
}

func TestRemoteServeAllowFlag(t *testing.T) {
	var f stringFlags
	if err := f.Set("pushrules.*"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", " ", "a\nb"} {
		if err := f.Set(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	c := newRemoteCommitter(remoteproxy.Identity{Host: "example-host"}, remoteproxy.OpenStore(t.TempDir()), f)
	if len(c.ConfigAllow) != 1 || c.ConfigAllow[0] != "pushrules.*" || c.Host != "example-host" {
		t.Fatalf("%+v", c)
	}
}

func registerArgs(e *remoteEnv, extra ...string) []string {
	return append([]string{"remote", "session", "register", "-map", "/w=" + filepath.Join(e.home, "proj")}, extra...)
}

func TestRemoteRegisterWithUpstreams(t *testing.T) {
	m := newFakeMain(t)
	e := enrolled(t, m)
	if code := e.run(registerArgs(e, "-upstream", "home-assistant", "-upstream", "mail_2")...); code != ExitOK {
		t.Fatalf("register: %d %s", code, e.stderr.String())
	}
	var reg struct {
		ID        string   `json:"id"`
		Upstreams []string `json:"upstreams"`
	}
	e.json(&reg)
	if len(reg.Upstreams) != 2 || reg.Upstreams[0] != "home-assistant" || reg.Upstreams[1] != "mail_2" {
		t.Fatalf("register output: %+v", reg)
	}
	var sent hostproto.SessionRequest
	for _, body := range m.sessions {
		_ = json.Unmarshal([]byte(body), &sent)
	}
	if len(sent.Upstreams) != 2 || sent.Upstreams[0] != "home-assistant" {
		t.Fatalf("sent = %+v", sent)
	}
	store := remoteproxy.OpenStore(e.state)
	list, err := store.List()
	if err != nil || len(list) != 1 || len(list[0].Upstreams) != 2 {
		t.Fatalf("stored = %+v err=%v", list, err)
	}
	if code := e.run("remote", "session", "list"); code != ExitOK {
		t.Fatalf("list: %d", code)
	}
	var listed []struct {
		Upstreams []string `json:"upstreams"`
	}
	e.json(&listed)
	if len(listed) != 1 || len(listed[0].Upstreams) != 2 {
		t.Fatalf("list = %+v", listed)
	}
}

func TestRemoteRegisterWithoutUpstreamsStoresNone(t *testing.T) {
	m := newFakeMain(t)
	e := enrolled(t, m)
	if code := e.run(registerArgs(e)...); code != ExitOK {
		t.Fatalf("register: %d %s", code, e.stderr.String())
	}
	if strings.Contains(e.stdout.String(), "upstreams") {
		t.Fatalf("output = %s", e.stdout.String())
	}
}

func TestRemoteRegisterRejectsBadUpstreamNames(t *testing.T) {
	m := newFakeMain(t)
	e := enrolled(t, m)
	for _, bad := range []string{"", "Home", "-a", "_a", "a/b", "a b", "a.b", strings.Repeat("a", 65), "a\nb", "é"} {
		if code := e.run(registerArgs(e, "-upstream", bad)...); code == ExitOK {
			t.Errorf("%q accepted", bad)
		}
	}
	if code := e.run(registerArgs(e, "-upstream", "a", "-upstream", "a")...); code == ExitOK {
		t.Error("duplicate accepted")
	}
	var many []string
	for i := range 65 {
		many = append(many, "-upstream", "u"+strings.Repeat("x", i%5)+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	if code := e.run(registerArgs(e, many...)...); code == ExitOK {
		t.Error("65 names accepted")
	}
	if len(m.sessions) != 0 {
		t.Fatal("main gatekeeper contacted for a refused name")
	}
}

func TestRemoteRegisterRefusesWhenMainDoesNotConfirmTheUpstreams(t *testing.T) {
	m := newFakeMain(t)
	m.dropUpstreams = true
	e := enrolled(t, m)
	if code := e.run(registerArgs(e, "-upstream", "alpha")...); code != ExitError {
		t.Fatalf("code %d %s", code, e.stderr.String())
	}
	if len(m.deleted) != 1 {
		t.Fatalf("remote session not cleaned up: %v", m.deleted)
	}
	if list, _ := remoteproxy.OpenStore(e.state).List(); len(list) != 0 {
		t.Fatalf("session stored: %+v", list)
	}
}

func TestRemoteRegisterSurfacesAnUnknownUpstream(t *testing.T) {
	m := newFakeMain(t)
	m.unknown = map[string]bool{"ghost": true}
	e := enrolled(t, m)
	if code := e.run(registerArgs(e, "-upstream", "ghost")...); code != ExitError || !strings.Contains(e.stderr.String(), "ghost") {
		t.Fatalf("code %d %s", code, e.stderr.String())
	}
	if list, _ := remoteproxy.OpenStore(e.state).List(); len(list) != 0 {
		t.Fatalf("session stored: %+v", list)
	}
}

func TestServeOptionsApplyToTheCommitter(t *testing.T) {
	c := &remoteproxy.Committer{Link: &remoteproxy.Client{}}
	applyServeOptions(c, remotegit.Verifier{}, 7, true)
	if !c.RequireMemLimit || c.Link.(*remoteproxy.Client).MaxDownload != 7<<20 {
		t.Fatalf("%+v", c)
	}
	applyServeOptions(c, remotegit.Verifier{}, 7, false)
	if c.RequireMemLimit {
		t.Fatal("require-mem-limit stuck")
	}
}

func TestRemoteServeRejectsANonBooleanRequireMemLimit(t *testing.T) {
	e := newRemoteEnv(t)
	if code := e.run("remote", "serve", "-listen", "127.0.0.1:0", "-require-mem-limit=maybe"); code != ExitUsage {
		t.Fatalf("code %d", code)
	}
}
