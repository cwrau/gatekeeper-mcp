package hostlink

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/tools"
)

const (
	repoID = "0123456789abcdef0123456789abcdef"
	maxUp  = 1 << 20
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fakeCommitter struct {
	mu   sync.Mutex
	fn   func(ctx context.Context, sess session.Session, in hostproto.CommitArgs) (tools.CommitResult, error)
	seen []session.Session
}

func (f *fakeCommitter) RemoteCommit(ctx context.Context, sess session.Session, in hostproto.CommitArgs) (tools.CommitResult, error) {
	f.mu.Lock()
	f.seen = append(f.seen, sess)
	fn := f.fn
	f.mu.Unlock()
	if fn == nil {
		return tools.CommitResult{SHA: strings.Repeat("a", 40), Object: []byte("commit-bytes")}, nil
	}
	return fn(ctx, sess, in)
}

type env struct {
	t         *testing.T
	store     *session.Store
	srv       *Server
	clk       *clock
	committer *fakeCommitter
	uploadDir string
	host      string
	signer    hostauth.Signer
	opts      Options
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func (e *env) addHost(name string) hostauth.Signer {
	e.t.Helper()
	tok, err := e.store.AddHost(name)
	if err != nil {
		e.t.Fatal(err)
	}
	key := newKey(e.t)
	if err := e.store.EnrollHost(name, tok, key.Public().(ed25519.PublicKey)); err != nil {
		e.t.Fatal(err)
	}
	return hostauth.Signer{Host: name, Key: key, Now: e.clk.Now}
}

func newEnv(t *testing.T, mod func(*Options)) *env {
	t.Helper()
	dir := t.TempDir()
	store, err := session.Open(filepath.Join(dir, "state", "gatekeeper.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	mgr, err := scratch.NewManager(filepath.Join(dir, "state"), func(string) (scratch.Config, bool) {
		return scratch.Config{Dir: filepath.Join(dir, "scratch"), MaxUploadBytes: maxUp}, true
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	e := &env{t: t, store: store, clk: &clock{t: time.Unix(1_800_000_000, 0)}, committer: &fakeCommitter{},
		uploadDir: filepath.Join(dir, "state", "uploads"), host: "example-host"}
	e.opts = Options{
		Store: store, Committer: e.committer, Scratch: mgr, UploadDir: e.uploadDir, Now: e.clk.Now,
		Limits:    func(string) HostLimits { return HostLimits{MaxUploadBytes: maxUp} },
		Rates:     func(string) HostRates { return relaxed(HostRates{}) },
		ChunkSize: 1024,
	}
	if mod != nil {
		mod(&e.opts)
	}
	e.srv, err = New(e.opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = e.srv.Shutdown(ctx)
	})
	e.signer = e.addHost(e.host)
	return e
}

func (e *env) do(s *hostauth.Signer, method, path string, body []byte) *httptest.ResponseRecorder {
	return e.doCtx(context.Background(), s, method, path, body)
}

func (e *env) doCtx(ctx context.Context, s *hostauth.Signer, method, path string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body)).WithContext(ctx)
	req.RemoteAddr = "192.0.2.1:1234"
	if s != nil {
		s.Sign(req, body)
	}
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	return rec
}

func (e *env) req(method, path string, body []byte) *httptest.ResponseRecorder {
	return e.do(&e.signer, method, path, body)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("body %q: %v", rec.Body.String(), err)
	}
	return v
}

func (e *env) newSession(s *hostauth.Signer) string {
	e.t.Helper()
	rec := e.do(s, "POST", hostproto.PathSessions, mustJSON(e.t, hostproto.SessionRequest{Label: "lab"}))
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("session: %d %s", rec.Code, rec.Body)
	}
	return decode[hostproto.SessionResponse](e.t, rec).ID
}

func (e *env) submit(s *hostauth.Signer, sessionID, tool string, args any) *httptest.ResponseRecorder {
	if ca, ok := args.(hostproto.CommitArgs); ok && tool == "git_commit" && ca.UploadID == "" && ca.RepoID != "" && s != nil {
		ca.UploadID = e.fakeUpload(s.Host, ca.RepoID, ca.RepoURL)
		args = ca
	}
	return e.do(s, "POST", hostproto.PathCalls, mustJSON(e.t, hostproto.CallRequest{Session: sessionID, Tool: tool, Args: mustJSON(e.t, args)}))
}

func (e *env) poll(s *hostauth.Signer, id string, wait int) *httptest.ResponseRecorder {
	return e.do(s, "GET", hostproto.CallPath(id)+"?wait="+strconv.Itoa(wait), nil)
}

func TestAuthFailuresAreIdentical(t *testing.T) {
	e := newEnv(t, nil)
	other := e.addHost("other")
	body := mustJSON(t, hostproto.SessionRequest{Label: "x"})
	path := hostproto.PathSessions

	signed := func(mod func(*http.Request, *hostauth.Signer)) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		s := e.signer
		mod(req, &s)
		s.Sign(req, body)
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, req)
		return rec
	}
	replay := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	e.signer.Sign(replay, body)
	first := httptest.NewRecorder()
	e.srv.ServeHTTP(first, replay)
	if first.Code != http.StatusCreated {
		t.Fatalf("first: %d %s", first.Code, first.Body)
	}
	replay2 := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	replay2.Header = replay.Header.Clone()
	replayed := httptest.NewRecorder()
	e.srv.ServeHTTP(replayed, replay2)

	tampered := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(append(append([]byte{}, body...), ' ')))
	e.signer.Sign(tampered, body)
	tamperedRec := httptest.NewRecorder()
	e.srv.ServeHTTP(tamperedRec, tampered)

	unsigned := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	unsignedRec := httptest.NewRecorder()
	e.srv.ServeHTTP(unsignedRec, unsigned)

	if _, err := e.store.DisableHost("other"); err != nil {
		t.Fatal(err)
	}
	cases := map[string]*httptest.ResponseRecorder{
		"replay":        replayed,
		"tampered body": tamperedRec,
		"unsigned":      unsignedRec,
		"unknown host":  signed(func(_ *http.Request, s *hostauth.Signer) { s.Host = "nobody" }),
		"wrong key":     signed(func(_ *http.Request, s *hostauth.Signer) { s.Key = newKey(t) }),
		"skew": signed(func(_ *http.Request, s *hostauth.Signer) {
			s.Now = func() time.Time { return e.clk.Now().Add(-time.Hour) }
		}),
		"disabled host": signed(func(_ *http.Request, s *hostauth.Signer) { *s = other }),
		"bad host name": signed(func(_ *http.Request, s *hostauth.Signer) { s.Host = "../x" }),
	}
	var ref string
	for name, rec := range cases {
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: status %d", name, rec.Code)
		}
		if ref == "" {
			ref = rec.Body.String()
		}
		if rec.Body.String() != ref {
			t.Errorf("%s: body %q differs from %q", name, rec.Body.String(), ref)
		}
	}
}

func TestEnroll(t *testing.T) {
	e := newEnv(t, nil)
	tok, err := e.store.AddHost("fresh")
	if err != nil {
		t.Fatal(err)
	}
	key := newKey(t)
	enroll := func(host, token string, pub []byte) *httptest.ResponseRecorder {
		_, rec := e.enrollRequest(host, token, pub, testNonce)
		return rec
	}
	if rec := enroll("fresh", "wrong", key.Public().(ed25519.PublicKey)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", rec.Code)
	}
	unknown := enroll("nobody", "wrong", key.Public().(ed25519.PublicKey))
	wrong := enroll("fresh", "wrong", key.Public().(ed25519.PublicKey))
	if unknown.Code != wrong.Code || unknown.Body.String() != wrong.Body.String() {
		t.Fatalf("unknown host and wrong token differ: %d %q vs %d %q", unknown.Code, unknown.Body, wrong.Code, wrong.Body)
	}
	e.clk.add(time.Hour)
	if rec := enroll("fresh", tok, []byte("short")); rec.Code != http.StatusBadRequest {
		t.Fatalf("short key: %d", rec.Code)
	}
	if rec := enroll("fresh", tok, key.Public().(ed25519.PublicKey)); rec.Code != http.StatusOK {
		t.Fatalf("enroll: %d %s", rec.Code, rec.Body)
	}
	if rec := enroll("fresh", tok, newKey(t).Public().(ed25519.PublicKey)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("second enroll: %d", rec.Code)
	}
	s := hostauth.Signer{Host: "fresh", Key: key, Now: e.clk.Now}
	if rec := e.do(&s, "POST", hostproto.PathSessions, mustJSON(t, hostproto.SessionRequest{Label: "x"})); rec.Code != http.StatusCreated {
		t.Fatalf("enrolled host cannot use the API: %d %s", rec.Code, rec.Body)
	}
}

func TestEnrollBadInput(t *testing.T) {
	e := newEnv(t, nil)
	if rec := e.do(nil, "POST", hostproto.PathEnroll, []byte("{")); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad json: %d", rec.Code)
	}
	if rec := e.do(nil, "POST", hostproto.PathEnroll, []byte(`{"host":"../x","token":"t","pub_key":"AA=="}`)); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad host: %d", rec.Code)
	}
	big := bytes.Repeat([]byte("a"), jsonLimit+1)
	if rec := e.do(nil, "POST", hostproto.PathEnroll, big); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("big: %d", rec.Code)
	}
}

func TestEnrollRateLimits(t *testing.T) {
	e := newEnv(t, nil)
	pub := newKey(t).Public().(ed25519.PublicKey)
	try := func(ip, host string) int {
		req := httptest.NewRequest(http.MethodPost, hostproto.PathEnroll, bytes.NewReader(mustJSON(t, hostproto.EnrollRequest{Host: host, Token: "x", PubKey: base64.StdEncoding.EncodeToString(pub)})))
		withEnrollHeaders(req, host)
		req.RemoteAddr = ip + ":1"
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := range 5 {
		if c := try("198.51.100.1", "h"+strconv.Itoa(i)); c != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, c)
		}
	}
	if c := try("198.51.100.1", "h9"); c != http.StatusTooManyRequests {
		t.Fatalf("per-ip limit: %d", c)
	}
	if c := try("198.51.100.2", "h9"); c != http.StatusUnauthorized {
		t.Fatalf("other ip: %d", c)
	}
	for i := range 3 {
		if c := try("203.0.113.1", "same"); c != http.StatusUnauthorized {
			t.Fatalf("same host and address %d: %d", i, c)
		}
	}
	if c := try("203.0.113.1", "same"); c != http.StatusTooManyRequests {
		t.Fatalf("per-address-and-host limit: %d", c)
	}
	if c := try("203.0.113.10", "same"); c != http.StatusUnauthorized {
		t.Fatalf("another address shares the failure bucket: %d", c)
	}
	e.clk.add(time.Minute)
	if c := try("198.51.100.1", "h9"); c != http.StatusUnauthorized {
		t.Fatalf("after refill: %d", c)
	}
}

func TestClientIPHeader(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.ClientIPHeader = "CF-Connecting-IP" })
	n := 0
	try := func(ip string) int {
		n++
		req := httptest.NewRequest(http.MethodPost, hostproto.PathEnroll, strings.NewReader(`{"host":"h`+strconv.Itoa(n)+`","token":"t","pub_key":"`+base64.StdEncoding.EncodeToString(make([]byte, 32))+`"}`))
		req.Header.Set("CF-Connecting-IP", ip)
		withEnrollHeaders(req, "h"+strconv.Itoa(n))
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, req)
		return rec.Code
	}
	for range 5 {
		try("198.51.100.1")
	}
	if c := try("198.51.100.1"); c != http.StatusTooManyRequests {
		t.Fatalf("%d", c)
	}
	if c := try("198.51.100.2"); c == http.StatusTooManyRequests {
		t.Fatalf("the limit ignored the client ip header")
	}
}

func TestSessions(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.Profile = func(h string) string { return "profile-of-" + h } })
	other := e.addHost("other")
	id := e.newSession(&e.signer)
	var got session.Session
	for _, s := range e.store.List() {
		if s.ID == id {
			got = s
		}
	}
	if got.Host != "example-host" || got.Label != "example-host/lab" || got.Profile != "profile-of-example-host" || got.ExpiresAt == nil {
		t.Fatalf("session = %+v", got)
	}
	if d := time.Until(*got.ExpiresAt); d < 23*time.Hour || d > 25*time.Hour {
		t.Fatalf("expiry in %s", d)
	}
	if rec := e.do(&other, "DELETE", hostproto.SessionPath(id), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("other host's delete: %d", rec.Code)
	}
	if !e.store.Active(id) {
		t.Fatal("session revoked by another host")
	}
	if rec := e.req("DELETE", hostproto.SessionPath("nope"), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown: %d", rec.Code)
	}
	if rec := e.req("DELETE", hostproto.SessionPath(id), nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", rec.Code)
	}
	if e.store.Active(id) {
		t.Fatal("session still active")
	}
}

func TestSessionProfileFromTheRequestIsIgnored(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.req("POST", hostproto.PathSessions, mustJSON(t, hostproto.SessionRequest{Label: "x", Profile: "admin"}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	for _, s := range e.store.List() {
		if s.Profile != "" {
			t.Fatalf("profile %q came from the request", s.Profile)
		}
	}
}

func TestHostSessionsAreAlwaysSandboxed(t *testing.T) {
	e := newEnv(t, nil)
	for _, body := range []string{`{"label":"x","sandboxed":false}`, `{"label":"y","sandboxed":true}`} {
		if rec := e.req("POST", hostproto.PathSessions, []byte(body)); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", body, rec.Code, rec.Body)
		}
	}
	if rec := e.req("POST", hostproto.PathSessions, mustJSON(t, hostproto.SessionRequest{Label: "z"})); rec.Code != http.StatusCreated {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	list := e.store.List()
	if len(list) != 1 {
		t.Fatalf("%+v", list)
	}
	for _, s := range list {
		if !s.Sandboxed() {
			t.Fatalf("remote host session not sandboxed: %+v", s)
		}
	}
}

func TestSessionLabelValidation(t *testing.T) {
	e := newEnv(t, nil)
	for name, label := range map[string]string{
		"empty": "", "newline": "a\nb", "control": "a\x01b", "long": strings.Repeat("a", 129), "escape": "\x1b[31m",
	} {
		rec := e.req("POST", hostproto.PathSessions, mustJSON(t, hostproto.SessionRequest{Label: label}))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	if rec := e.req("POST", hostproto.PathSessions, mustJSON(t, hostproto.SessionRequest{Label: "ok label 1"})); rec.Code != http.StatusCreated {
		t.Fatalf("%d", rec.Code)
	}
}

func TestCallUnsupportedToolFails(t *testing.T) {
	e := newEnv(t, nil)
	sid := e.newSession(&e.signer)
	rec := e.submit(&e.signer, sid, "git_push", map[string]string{})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	st := decode[hostproto.CallStatus](t, e.poll(&e.signer, decode[hostproto.CallResponse](t, rec).CallID, 5))
	if st.State != hostproto.StateFailed || st.Error != "not supported on remote hosts yet" {
		t.Fatalf("%+v", st)
	}
}

func TestCallGitCommit(t *testing.T) {
	e := newEnv(t, nil)
	sid := e.newSession(&e.signer)
	args := hostproto.CommitArgs{RepoID: repoID, Tree: strings.Repeat("b", 40), Message: "m", Branch: "b"}
	rec := e.submit(&e.signer, sid, "git_commit", args)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	st := decode[hostproto.CallStatus](t, e.poll(&e.signer, decode[hostproto.CallResponse](t, rec).CallID, 5))
	if st.State != hostproto.StateDone || st.Output == nil || st.Output.CommitSHA != strings.Repeat("a", 40) || string(st.Output.CommitObject) != "commit-bytes" {
		t.Fatalf("%+v", st)
	}
	if len(e.committer.seen) != 1 || e.committer.seen[0].Host != "example-host" || e.committer.seen[0].ID != sid {
		t.Fatalf("seen %+v", e.committer.seen)
	}
}

func TestCallFailureIsReported(t *testing.T) {
	e := newEnv(t, nil)
	e.committer.fn = func(context.Context, session.Session, hostproto.CommitArgs) (tools.CommitResult, error) {
		return tools.CommitResult{}, errors.New("rejected: nope")
	}
	sid := e.newSession(&e.signer)
	rec := e.submit(&e.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID})
	st := decode[hostproto.CallStatus](t, e.poll(&e.signer, decode[hostproto.CallResponse](t, rec).CallID, 5))
	if st.State != hostproto.StateFailed || st.Error != "rejected: nope" {
		t.Fatalf("%+v", st)
	}
}

func TestCallsOfAnotherHostLookUnknown(t *testing.T) {
	e := newEnv(t, nil)
	other := e.addHost("other")
	sid := e.newSession(&e.signer)
	osid := e.newSession(&other)
	rec := e.submit(&e.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID})
	id := decode[hostproto.CallResponse](t, rec).CallID

	foreign := e.poll(&other, id, 0)
	missing := e.poll(&other, strings.Repeat("0", 32), 0)
	if foreign.Code != http.StatusNotFound || foreign.Code != missing.Code || foreign.Body.String() != missing.Body.String() {
		t.Fatalf("foreign %d %q vs unknown %d %q", foreign.Code, foreign.Body, missing.Code, missing.Body)
	}
	if rec := e.submit(&other, sid, "git_commit", hostproto.CommitArgs{}); rec.Code != http.StatusNotFound {
		t.Fatalf("call in another host's session: %d", rec.Code)
	}
	if rec := e.submit(&e.signer, osid, "git_commit", hostproto.CommitArgs{}); rec.Code != http.StatusNotFound {
		t.Fatalf("call in a foreign session: %d", rec.Code)
	}
	if rec := e.submit(&e.signer, "nope", "git_commit", hostproto.CommitArgs{}); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown session: %d", rec.Code)
	}
}

func TestCallNeedsAnActiveSession(t *testing.T) {
	e := newEnv(t, nil)
	sid2 := e.newSession(&e.signer)
	if _, err := e.store.Revoke(sid2); err != nil {
		t.Fatal(err)
	}
	if rec := e.submit(&e.signer, sid2, "git_commit", hostproto.CommitArgs{}); rec.Code != http.StatusNotFound {
		t.Fatalf("revoked session: %d", rec.Code)
	}
}

func TestCallBadArguments(t *testing.T) {
	e := newEnv(t, nil)
	sid := e.newSession(&e.signer)
	for name, body := range map[string][]byte{
		"not json":      []byte("{"),
		"unknown field": mustJSON(t, map[string]any{"session": sid, "tool": "git_commit", "args": map[string]string{"repo_id": repoID}, "x": 1}),
		"bad args":      mustJSON(t, map[string]any{"session": sid, "tool": "git_commit", "args": map[string]any{"nope": 1}}),
	} {
		if rec := e.req("POST", hostproto.PathCalls, body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
}

func TestRunningCallsAreBoundedPerHost(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.MaxRunningCalls = 2 })
	other := e.addHost("other")
	release := make(chan struct{})
	e.committer.fn = func(ctx context.Context, _ session.Session, _ hostproto.CommitArgs) (tools.CommitResult, error) {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return tools.CommitResult{SHA: "s"}, nil
	}
	sid := e.newSession(&e.signer)
	osid := e.newSession(&other)
	var ids []string
	for range 2 {
		rec := e.submit(&e.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID})
		if rec.Code != http.StatusAccepted {
			t.Fatalf("%d", rec.Code)
		}
		ids = append(ids, decode[hostproto.CallResponse](t, rec).CallID)
	}
	if rec := e.submit(&e.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("third call: %d", rec.Code)
	}
	if rec := e.submit(&other, osid, "git_commit", hostproto.CommitArgs{RepoID: repoID}); rec.Code != http.StatusAccepted {
		t.Fatalf("other host is limited by this one: %d", rec.Code)
	}
	close(release)
	for _, id := range ids {
		if st := decode[hostproto.CallStatus](t, e.poll(&e.signer, id, 5)); st.State != hostproto.StateDone {
			t.Fatalf("%+v", st)
		}
	}
	if rec := e.submit(&e.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID}); rec.Code != http.StatusAccepted {
		t.Fatalf("slot not freed: %d", rec.Code)
	}
}

func TestLongPollIsCappedAndContextAware(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.MaxWait = 150 * time.Millisecond })
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	e.committer.fn = func(ctx context.Context, _ session.Session, _ hostproto.CommitArgs) (tools.CommitResult, error) {
		select {
		case <-block:
		case <-ctx.Done():
		}
		return tools.CommitResult{SHA: "s"}, nil
	}
	sid := e.newSession(&e.signer)
	id := decode[hostproto.CallResponse](t, e.submit(&e.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID})).CallID

	start := time.Now()
	rec := e.poll(&e.signer, id, 3600)
	if el := time.Since(start); el < 100*time.Millisecond || el > 2*time.Second {
		t.Fatalf("wait=3600 returned after %s", el)
	}
	if st := decode[hostproto.CallStatus](t, rec); st.State != hostproto.StateRunning {
		t.Fatalf("%+v", st)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start = time.Now()
	e.doCtx(ctx, &e.signer, "GET", hostproto.CallPath(id)+"?wait=45", nil)
	if time.Since(start) > time.Second {
		t.Fatal("a canceled poll kept waiting")
	}
	if st := decode[hostproto.CallStatus](t, e.poll(&e.signer, id, 0)); st.State != hostproto.StateRunning {
		t.Fatalf("the call stopped when the poller left: %+v", st)
	}
	if rec := e.req("GET", hostproto.CallPath(id)+"?wait=-1", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("negative wait: %d", rec.Code)
	}
	if rec := e.req("GET", hostproto.CallPath(id)+"?wait=abc", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad wait: %d", rec.Code)
	}
}

func TestParseWaitCapIs45Seconds(t *testing.T) {
	e := newEnv(t, nil)
	if d, ok := e.srv.parseWait("100000"); !ok || d != 45*time.Second {
		t.Fatalf("%s %v", d, ok)
	}
	if d, ok := e.srv.parseWait("7"); !ok || d != 7*time.Second {
		t.Fatalf("%s %v", d, ok)
	}
}

func TestCallResultsExpire(t *testing.T) {
	e := newEnv(t, nil)
	sid := e.newSession(&e.signer)
	id := decode[hostproto.CallResponse](t, e.submit(&e.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID})).CallID
	if st := decode[hostproto.CallStatus](t, e.poll(&e.signer, id, 5)); st.State != hostproto.StateDone {
		t.Fatalf("%+v", st)
	}
	e.clk.add(9 * time.Minute)
	if rec := e.poll(&e.signer, id, 0); rec.Code != http.StatusOK {
		t.Fatalf("early drop: %d", rec.Code)
	}
	e.clk.add(2 * time.Minute)
	if rec := e.poll(&e.signer, id, 0); rec.Code != http.StatusNotFound {
		t.Fatalf("kept too long: %d", rec.Code)
	}
}

func TestRevokeMidCallCancelsItAndBlocksTheHost(t *testing.T) {
	e := newEnv(t, nil)
	started := make(chan struct{})
	e.committer.fn = func(ctx context.Context, _ session.Session, _ hostproto.CommitArgs) (tools.CommitResult, error) {
		close(started)
		<-ctx.Done()
		return tools.CommitResult{}, ctx.Err()
	}
	sid := e.newSession(&e.signer)
	id := decode[hostproto.CallResponse](t, e.submit(&e.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID})).CallID
	<-started
	ids, err := e.store.DisableHost("example-host")
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ids {
		e.srv.CancelSession(i)
	}
	e.srv.cmu.Lock()
	entry := e.srv.calls[id]
	e.srv.cmu.Unlock()
	select {
	case <-entry.done:
	case <-time.After(5 * time.Second):
		t.Fatal("call was not canceled")
	}
	if st := entry.snapshot(); st.State != hostproto.StateFailed || !strings.Contains(st.Error, "canceled") {
		t.Fatalf("%+v", st)
	}
	if rec := e.poll(&e.signer, id, 0); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked host still authenticates: %d", rec.Code)
	}
}

func TestCallPanicBecomesAFailure(t *testing.T) {
	e := newEnv(t, nil)
	e.committer.fn = func(context.Context, session.Session, hostproto.CommitArgs) (tools.CommitResult, error) {
		panic("boom")
	}
	sid := e.newSession(&e.signer)
	id := decode[hostproto.CallResponse](t, e.submit(&e.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID})).CallID
	if st := decode[hostproto.CallStatus](t, e.poll(&e.signer, id, 5)); st.State != hostproto.StateFailed || strings.Contains(st.Error, "boom") {
		t.Fatalf("%+v", st)
	}
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func makeBundle(t *testing.T) (data []byte, tip string) {
	t.Helper()
	src := t.TempDir()
	gitIn(t, src, "init", "-q", "-b", "main")
	noise := make([]byte, 6000)
	if _, err := rand.Read(noise); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), noise, 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, src, "add", "-A")
	gitIn(t, src, "commit", "-q", "-m", "x")
	out := filepath.Join(t.TempDir(), "b.bundle")
	gitIn(t, src, "bundle", "create", "-q", out, "main")
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b, gitIn(t, src, "rev-parse", "HEAD")
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func (e *env) createUpload(s *hostauth.Signer) string {
	e.t.Helper()
	rec := e.do(s, "POST", hostproto.UploadsPath(repoID, ""), nil)
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("create upload: %d %s", rec.Code, rec.Body)
	}
	return decode[hostproto.UploadCreateResponse](e.t, rec).UploadID
}

func (e *env) putChunks(s *hostauth.Signer, id string, data []byte, size int) int {
	e.t.Helper()
	n := 0
	for off := 0; off < len(data); off += size {
		end := min(off+size, len(data))
		if rec := e.do(s, "PUT", hostproto.ChunkPath(id, n), data[off:end]); rec.Code != http.StatusNoContent {
			e.t.Fatalf("chunk %d: %d %s", n, rec.Code, rec.Body)
		}
		n++
	}
	return n
}

func (e *env) uploadDirEntries() []string {
	var out []string
	_ = filepath.WalkDir(e.uploadDir, func(p string, d os.DirEntry, err error) error {
		if err == nil && p != e.uploadDir {
			out = append(out, p)
		}
		return nil
	})
	return out
}

func TestUploadHappyPath(t *testing.T) {
	e := newEnv(t, nil)
	data, tip := makeBundle(t)
	id := e.createUpload(&e.signer)
	fi, err := os.Stat(filepath.Join(e.uploadDir, "example-host", id))
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("upload dir: %v %v", fi, err)
	}
	n := e.putChunks(&e.signer, id, data, 1024)
	if n < 2 {
		t.Fatalf("test bundle only has %d chunks", n)
	}
	if err := filepath.WalkDir(filepath.Join(e.uploadDir, "example-host", id), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, _ := d.Info(); info.Mode().Perm() != 0o600 {
				t.Errorf("%s mode %v", p, info.Mode().Perm())
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.do(&e.signer, "PUT", hostproto.ChunkPath(id, 0), data[:1024])
	rec := e.req("POST", hostproto.UploadCommitPath(id), mustJSON(t, hostproto.UploadCommit{Chunks: n, SHA256: sum(data)}))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("commit: %d %s", rec.Code, rec.Body)
	}
	if left := e.uploadDirEntries(); len(left) != 1 || filepath.Base(left[0]) != "example-host" {
		t.Fatalf("left behind: %v", left)
	}
	have := decode[hostproto.HaveResponse](t, e.req("GET", hostproto.HavePath(repoID, ""), nil))
	if len(have.Tips) != 1 || have.Tips[0] != tip {
		t.Fatalf("have = %+v, want %s", have, tip)
	}
	if rec := e.req("POST", hostproto.UploadCommitPath(id), mustJSON(t, hostproto.UploadCommit{Chunks: n, SHA256: sum(data)})); rec.Code != http.StatusNotFound {
		t.Fatalf("second commit: %d", rec.Code)
	}
}

func TestHaveOfAFreshRepoIsEmpty(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.req("GET", hostproto.HavePath(repoID, ""), nil)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"tips":[]}` {
		t.Fatalf("%d %q", rec.Code, rec.Body)
	}
}

func TestUploadTamperLeavesNothingBehind(t *testing.T) {
	data, _ := makeBundle(t)
	cases := map[string]struct {
		prepare func(e *env, id string) hostproto.UploadCommit
		want    int
	}{
		"wrong sha": {func(e *env, id string) hostproto.UploadCommit {
			n := e.putChunks(&e.signer, id, data, 1024)
			return hostproto.UploadCommit{Chunks: n, SHA256: sum([]byte("other"))}
		}, http.StatusUnprocessableEntity},
		"missing chunk": {func(e *env, id string) hostproto.UploadCommit {
			e.do(&e.signer, "PUT", hostproto.ChunkPath(id, 0), data[:1024])
			e.do(&e.signer, "PUT", hostproto.ChunkPath(id, 2), data[2048:3072])
			return hostproto.UploadCommit{Chunks: 3, SHA256: sum(data)}
		}, http.StatusBadRequest},
		"extra chunk": {func(e *env, id string) hostproto.UploadCommit {
			n := e.putChunks(&e.signer, id, data, 1024)
			return hostproto.UploadCommit{Chunks: n - 1, SHA256: sum(data)}
		}, http.StatusBadRequest},
		"garbage with a matching hash": {func(e *env, id string) hostproto.UploadCommit {
			junk := bytes.Repeat([]byte("junk"), 300)
			n := e.putChunks(&e.signer, id, junk, 1024)
			return hostproto.UploadCommit{Chunks: n, SHA256: sum(junk)}
		}, http.StatusUnprocessableEntity},
		"too many chunks announced": {func(e *env, id string) hostproto.UploadCommit {
			e.putChunks(&e.signer, id, data, 1024)
			return hostproto.UploadCommit{Chunks: 100000, SHA256: sum(data)}
		}, http.StatusBadRequest},
		"bad sha format": {func(e *env, id string) hostproto.UploadCommit {
			n := e.putChunks(&e.signer, id, data, 1024)
			return hostproto.UploadCommit{Chunks: n, SHA256: "XYZ"}
		}, http.StatusBadRequest},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			id := e.createUpload(&e.signer)
			c := tc.prepare(e, id)
			rec := e.req("POST", hostproto.UploadCommitPath(id), mustJSON(t, c))
			if rec.Code != tc.want {
				t.Fatalf("status %d (%s), want %d", rec.Code, rec.Body, tc.want)
			}
			if tc.want != http.StatusBadRequest || name != "too many chunks announced" && name != "bad sha format" {
				if left := e.uploadDirEntries(); len(left) != 1 {
					t.Fatalf("left behind: %v", left)
				}
			}
			have := decode[hostproto.HaveResponse](t, e.req("GET", hostproto.HavePath(repoID, ""), nil))
			if len(have.Tips) != 0 {
				t.Fatalf("objects were imported: %+v", have)
			}
		})
	}
}

func TestUploadSizeLimits(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		o.Limits = func(string) HostLimits { return HostLimits{MaxUploadBytes: 3000} }
		o.ChunkSize = 1024
	})
	id := e.createUpload(&e.signer)
	if rec := e.do(&e.signer, "PUT", hostproto.ChunkPath(id, 0), make([]byte, 1025)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized chunk: %d", rec.Code)
	}
	for i := range 3 {
		if rec := e.do(&e.signer, "PUT", hostproto.ChunkPath(id, i), make([]byte, 1000)); rec.Code != http.StatusNoContent {
			t.Fatalf("chunk %d: %d", i, rec.Code)
		}
	}
	if rec := e.do(&e.signer, "PUT", hostproto.ChunkPath(id, 3), make([]byte, 1)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunk beyond the limit: %d", rec.Code)
	}
	if rec := e.do(&e.signer, "PUT", hostproto.ChunkPath(id, 0), make([]byte, 1024)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("growing a chunk past the limit: %d", rec.Code)
	}
	if rec := e.do(&e.signer, "PUT", hostproto.ChunkPath(id, 0), make([]byte, 500)); rec.Code != http.StatusNoContent {
		t.Fatalf("shrinking a chunk: %d", rec.Code)
	}
}

func TestUploadIDsAreValidatedAndHostBound(t *testing.T) {
	e := newEnv(t, nil)
	other := e.addHost("other")
	id := e.createUpload(&e.signer)
	before := e.uploadDirEntries()
	for _, bad := range []string{"..", "short", strings.Repeat("g", 32), "%2e%2e", strings.Repeat("A", 32), id + "0"} {
		for _, r := range []struct{ m, p string }{
			{"PUT", "/remote/v1/uploads/" + bad + "/chunks/0"},
			{"POST", "/remote/v1/uploads/" + bad + "/commit"},
		} {
			rec := e.req(r.m, r.p, []byte(`{"chunks":1,"sha256":"`+strings.Repeat("0", 64)+`"}`))
			if rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound && rec.Code != http.StatusTemporaryRedirect {
				t.Errorf("%s %s: %d", r.m, r.p, rec.Code)
			}
		}
	}
	for _, bad := range []string{"..", "short", strings.Repeat("G", 32)} {
		if rec := e.req("POST", "/remote/v1/repos/"+bad+"/uploads", nil); rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound && rec.Code != http.StatusTemporaryRedirect {
			t.Errorf("repo %q: %d", bad, rec.Code)
		}
		if rec := e.req("GET", "/remote/v1/repos/"+bad+"/have", nil); rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound && rec.Code != http.StatusTemporaryRedirect {
			t.Errorf("have %q: %d", bad, rec.Code)
		}
	}
	if rec := e.req("PUT", hostproto.ChunkPath(id, 0), []byte("x")); rec.Code != http.StatusNoContent {
		t.Fatalf("%d", rec.Code)
	}
	for _, p := range []string{"/remote/v1/uploads/" + id + "/chunks/-1", "/remote/v1/uploads/" + id + "/chunks/x", "/remote/v1/uploads/" + id + "/chunks/9999999999"} {
		if rec := e.req("PUT", p, []byte("x")); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
	if rec := e.do(&other, "PUT", hostproto.ChunkPath(id, 1), []byte("x")); rec.Code != http.StatusNotFound {
		t.Fatalf("other host's chunk: %d", rec.Code)
	}
	if rec := e.do(&other, "POST", hostproto.UploadCommitPath(id), mustJSON(t, hostproto.UploadCommit{Chunks: 1, SHA256: sum([]byte("x"))})); rec.Code != http.StatusNotFound {
		t.Fatalf("other host's commit: %d", rec.Code)
	}
	if got := e.uploadDirEntries(); len(got) != len(before)+1 {
		t.Fatalf("filesystem changed by invalid requests: %v -> %v", before, got)
	}
}

func TestUploadsAreBoundedPerHost(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.MaxUploadsPerHost = 2 })
	other := e.addHost("other")
	e.createUpload(&e.signer)
	e.createUpload(&e.signer)
	if rec := e.req("POST", hostproto.UploadsPath(repoID, ""), nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("third upload: %d", rec.Code)
	}
	e.createUpload(&other)
}

func TestUploadsExpireAndAreCleaned(t *testing.T) {
	e := newEnv(t, nil)
	id := e.createUpload(&e.signer)
	e.putChunks(&e.signer, id, []byte("data"), 1024)
	e.clk.add(31 * time.Minute)
	if rec := e.req("PUT", hostproto.ChunkPath(id, 1), []byte("x")); rec.Code != http.StatusNotFound {
		t.Fatalf("expired upload accepted a chunk: %d", rec.Code)
	}
	e.srv.sweep()
	if left := e.uploadDirEntries(); len(left) != 1 {
		t.Fatalf("left behind: %v", left)
	}
	e.srv.umu.Lock()
	n := len(e.srv.uploads)
	e.srv.umu.Unlock()
	if n != 0 {
		t.Fatalf("%d uploads still registered", n)
	}
}

func TestUploadsOfARevokedHostAreSwept(t *testing.T) {
	e := newEnv(t, nil)
	e.createUpload(&e.signer)
	if _, err := e.store.DisableHost("example-host"); err != nil {
		t.Fatal(err)
	}
	e.srv.sweep()
	if left := e.uploadDirEntries(); len(left) != 1 {
		t.Fatalf("left behind: %v", left)
	}
}

func TestStartupRemovesLeftoverUploads(t *testing.T) {
	e := newEnv(t, nil)
	stale := filepath.Join(e.uploadDir, "example-host", strings.Repeat("a", 32))
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "0"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := New(e.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()
	if got := e.uploadDirEntries(); len(got) != 0 {
		t.Fatalf("leftovers: %v", got)
	}
	fi, err := os.Stat(e.uploadDir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("upload dir: %v %v", fi, err)
	}
}

func TestOversizedBodiesAreRefusedBeforeAuth(t *testing.T) {
	e := newEnv(t, nil)
	big := bytes.Repeat([]byte("a"), jsonLimit+1)
	if rec := e.req("POST", hostproto.PathSessions, big); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("%d", rec.Code)
	}
	chunk := make([]byte, 1025)
	id := e.createUpload(&e.signer)
	if rec := e.req("PUT", hostproto.ChunkPath(id, 0), chunk); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("%d", rec.Code)
	}
	if rec := e.do(nil, "PUT", hostproto.ChunkPath(id, 0), chunk); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("unauthenticated oversized: %d", rec.Code)
	}
}

func TestUnauthenticatedChunkIsNotBuffered(t *testing.T) {
	e := newEnv(t, nil)
	id := e.createUpload(&e.signer)
	rec := e.do(nil, "PUT", hostproto.ChunkPath(id, 0), []byte("x"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("%d", rec.Code)
	}
}

func TestRateLimiter(t *testing.T) {
	c := &clock{t: time.Unix(1, 0)}
	l := newBucketLimiter(2, time.Second, 2, c.Now)
	first, second, third := l.allow("a"), l.allow("a"), l.allow("a")
	if !first || !second || third {
		t.Fatal("burst of 2 expected")
	}
	c.add(1500 * time.Millisecond)
	if !l.allow("a") || l.allow("a") {
		t.Fatal("one token refilled expected")
	}
	if !l.allow("b") {
		t.Fatal("b")
	}
	if l.allow("c") {
		t.Fatal("full table must refuse new keys")
	}
	c.add(time.Minute)
	if !l.allow("c") {
		t.Fatal("idle keys must be evicted")
	}
}
