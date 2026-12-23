package hostlink

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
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

const ruleURL = "https://example.test/special/proj.git"

func ruleEnv(t *testing.T) (*env, string, string) {
	t.Helper()
	root := t.TempDir()
	def, special := filepath.Join(root, "default"), filepath.Join(root, "special")
	mgr, err := scratch.NewManager(filepath.Join(root, "state"), func(string) (scratch.Config, bool) {
		return scratch.Config{
			Dir: def, MaxUploadBytes: maxUp,
			Rules: []scratch.Rule{{Match: regexp.MustCompile(`example\.test/special/.*`), Dir: special}},
		}, true
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	return newEnv(t, func(o *Options) { o.Scratch = mgr }), def, special
}

func (e *env) createUploadURL(repoURL string) string {
	e.t.Helper()
	rec := e.req("POST", hostproto.UploadsPath(repoID, repoURL), nil)
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("create upload: %d %s", rec.Code, rec.Body)
	}
	return decode[hostproto.UploadCreateResponse](e.t, rec).UploadID
}

func (e *env) uploadBundle(repoURL string) string {
	e.t.Helper()
	data, _ := makeBundle(e.t)
	id := e.createUploadURL(repoURL)
	n := e.putChunks(&e.signer, id, data, 1024)
	rec := e.req("POST", hostproto.UploadCommitPath(id), mustJSON(e.t, hostproto.UploadCommit{Chunks: n, SHA256: sum(data)}))
	if rec.Code != http.StatusNoContent {
		e.t.Fatalf("commit upload: %d %s", rec.Code, rec.Body)
	}
	return id
}

func TestHaveAndUploadResolveTheScratchDirFromTheRepoURL(t *testing.T) {
	e, def, special := ruleEnv(t)
	if rec := e.req("GET", hostproto.HavePath(repoID, ruleURL), nil); rec.Code != http.StatusOK {
		t.Fatalf("have: %d %s", rec.Code, rec.Body)
	}
	if _, err := os.Stat(filepath.Join(special, "example-host", repoID, ".git", "HEAD")); err != nil {
		t.Fatalf("repo not in the rule dir: %v", err)
	}
	e.uploadBundle(ruleURL)
	if _, err := os.Stat(filepath.Join(def, "example-host", repoID)); err == nil {
		t.Fatal("upload with a rule URL landed in the default dir")
	}
}

func TestCommitMustUseTheRepoURLOfItsUpload(t *testing.T) {
	e, _, _ := ruleEnv(t)
	sid := e.newSession(&e.signer)
	up := e.uploadBundle(ruleURL)
	call := func(args hostproto.CommitArgs) *httptest.ResponseRecorder {
		return e.submit(&e.signer, sid, "git_commit", args)
	}
	if rec := call(hostproto.CommitArgs{RepoID: repoID, RepoURL: "https://example.test/other/proj.git", UploadID: up}); rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "repo_url") {
		t.Fatalf("different url: %d %s", rec.Code, rec.Body)
	}
	if rec := call(hostproto.CommitArgs{RepoID: repoID, RepoURL: "", UploadID: up}); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("empty url: %d %s", rec.Code, rec.Body)
	}
	other := strings.Repeat("b", 32)
	if rec := call(hostproto.CommitArgs{RepoID: other, RepoURL: ruleURL, UploadID: up}); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("different repo: %d %s", rec.Code, rec.Body)
	}
	if rec := call(hostproto.CommitArgs{RepoID: repoID, RepoURL: ruleURL, UploadID: strings.Repeat("c", 32)}); rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "unknown upload") {
		t.Fatalf("unknown upload: %d %s", rec.Code, rec.Body)
	}
	if rec := call(hostproto.CommitArgs{RepoID: repoID, RepoURL: ruleURL, UploadID: up}); rec.Code != http.StatusAccepted {
		t.Fatalf("matching url: %d %s", rec.Code, rec.Body)
	}
}

func TestRepoURLIsValidated(t *testing.T) {
	e := newEnv(t, nil)
	for name, u := range map[string]string{
		"control":  "https://example.test/a\x01b",
		"newline":  "https://example.test/a\nb",
		"not utf8": "https://example.test/\xff\xfe",
		"too long": "https://example.test/" + strings.Repeat("a", 5000),
	} {
		if rec := e.req("GET", hostproto.HavePath(repoID, u), nil); rec.Code != http.StatusBadRequest {
			t.Errorf("have %s: %d", name, rec.Code)
		}
		if rec := e.req("POST", hostproto.UploadsPath(repoID, u), nil); rec.Code != http.StatusBadRequest {
			t.Errorf("upload %s: %d", name, rec.Code)
		}
	}
	sid := e.newSession(&e.signer)
	rec := e.submit(&e.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID, RepoURL: "https://example.test/a\x01b"})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("call: %d", rec.Code)
	}
}

func TestStartupOnlyRemovesUploadDirsItOwns(t *testing.T) {
	e := newEnv(t, nil)
	stale := filepath.Join(e.uploadDir, "example-host", strings.Repeat("a", 32))
	keepFile := filepath.Join(e.uploadDir, "notes.txt")
	keepInHost := filepath.Join(e.uploadDir, "example-host", "keep.txt")
	keepDir := filepath.Join(e.uploadDir, "Not-A-Host", strings.Repeat("a", 32))
	for _, p := range []string{filepath.Join(stale, "0"), keepFile, keepInHost, filepath.Join(keepDir, "0")} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := New(e.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()
	if _, err := os.Stat(stale); err == nil {
		t.Fatal("stale upload dir survived")
	}
	for _, p := range []string{keepFile, keepInHost, filepath.Join(keepDir, "0")} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("unrelated %s was removed: %v", p, err)
		}
	}
}

func TestStartupCreatesPrivateUploadDirs(t *testing.T) {
	up := filepath.Join(t.TempDir(), "hostlink", "uploads")
	newEnv(t, func(o *Options) { o.UploadDir = up })
	fi, err := os.Stat(up)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%v %v", fi, err)
	}
}

func sessionReq(t *testing.T, e *env, req hostproto.SessionRequest) *httptest.ResponseRecorder {
	t.Helper()
	return e.req("POST", hostproto.PathSessions, mustJSON(t, req))
}

func TestSessionLifetimeIsCappedByTheHostMaximum(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		o.Limits = func(string) HostLimits { return HostLimits{MaxUploadBytes: maxUp, SessionTTL: 2 * time.Hour} }
	})
	check := func(req hostproto.SessionRequest, want time.Duration) {
		t.Helper()
		rec := sessionReq(t, e, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		resp := decode[hostproto.SessionResponse](t, rec)
		if resp.ExpiresAt == nil {
			t.Fatal("no expiry returned")
		}
		if d := time.Until(*resp.ExpiresAt); d < want-time.Minute || d > want+time.Minute {
			t.Fatalf("expires in %s, want %s", d, want)
		}
		for _, s := range e.store.List() {
			if s.ID == resp.ID && (s.ExpiresAt == nil || s.ExpiresAt.Unix()-resp.ExpiresAt.Unix() > 1 || resp.ExpiresAt.Unix()-s.ExpiresAt.Unix() > 1) {
				t.Fatalf("stored expiry %v differs from the returned %v", s.ExpiresAt, resp.ExpiresAt)
			}
		}
	}
	check(hostproto.SessionRequest{Label: "a", ExpiresInSeconds: 10 * 3600}, 2*time.Hour)
	check(hostproto.SessionRequest{Label: "b", ExpiresInSeconds: 3600}, time.Hour)
	check(hostproto.SessionRequest{Label: "c"}, 2*time.Hour)
	if rec := sessionReq(t, e, hostproto.SessionRequest{Label: "d", ExpiresInSeconds: -5}); rec.Code != http.StatusBadRequest {
		t.Fatalf("negative: %d", rec.Code)
	}
}

func TestSessionLifetimeDefaultsAndHardMaximum(t *testing.T) {
	e := newEnv(t, nil)
	resp := decode[hostproto.SessionResponse](t, sessionReq(t, e, hostproto.SessionRequest{Label: "a"}))
	if d := time.Until(*resp.ExpiresAt); d < 23*time.Hour || d > 25*time.Hour {
		t.Fatalf("default lifetime %s", d)
	}
	e2 := newEnv(t, func(o *Options) {
		o.Limits = func(string) HostLimits { return HostLimits{MaxUploadBytes: maxUp, SessionTTL: 5000 * time.Hour} }
	})
	resp = decode[hostproto.SessionResponse](t, sessionReq(t, e2, hostproto.SessionRequest{Label: "a", ExpiresInSeconds: 5000 * 3600}))
	if d := time.Until(*resp.ExpiresAt); d > 721*time.Hour {
		t.Fatalf("lifetime %s exceeds 720h", d)
	}
}

func TestCallResponseCarriesTheApprovalDeadline(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.ApprovalTimeout = func() time.Duration { return 20 * time.Minute } })
	sid := e.newSession(&e.signer)
	rec := e.submit(&e.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID})
	if got := decode[hostproto.CallResponse](t, rec).DeadlineSeconds; got != 22*60 {
		t.Fatalf("deadline = %d", got)
	}
	e2 := newEnv(t, nil)
	sid = e2.newSession(&e2.signer)
	rec = e2.submit(&e2.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID})
	if got := decode[hostproto.CallResponse](t, rec).DeadlineSeconds; got != 0 {
		t.Fatalf("deadline without a configured timeout = %d", got)
	}
}

func TestSessionsAreBoundedPerHost(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		o.Limits = func(string) HostLimits { return HostLimits{MaxUploadBytes: maxUp, MaxSessions: 2} }
	})
	other := e.addHost("other")
	first := e.newSession(&e.signer)
	e.newSession(&e.signer)
	rec := sessionReq(t, e, hostproto.SessionRequest{Label: "third"})
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "sessions") {
		t.Fatalf("third session: %d %s", rec.Code, rec.Body)
	}
	e.newSession(&other)
	if rec := e.req("DELETE", hostproto.SessionPath(first), nil); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}
	e.newSession(&e.signer)
}

func TestSessionCapDefaultIs32(t *testing.T) {
	e := newEnv(t, nil)
	for range 32 {
		e.newSession(&e.signer)
	}
	if rec := sessionReq(t, e, hostproto.SessionRequest{Label: "x"}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("33rd session: %d", rec.Code)
	}
}

func TestSessionCapIsRaceFree(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		o.Limits = func(string) HostLimits { return HostLimits{MaxUploadBytes: maxUp, MaxSessions: 3} }
	})
	var wg sync.WaitGroup
	var mu sync.Mutex
	created := 0
	for i := range 10 {
		wg.Go(func() {
			if sessionReq(t, e, hostproto.SessionRequest{Label: "s" + strconv.Itoa(i)}).Code == http.StatusCreated {
				mu.Lock()
				created++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if created != 3 {
		t.Fatalf("%d sessions created, cap 3", created)
	}
}

func TestRepoCapIsReportedClearly(t *testing.T) {
	root := t.TempDir()
	mgr, err := scratch.NewManager(filepath.Join(root, "state"), func(string) (scratch.Config, bool) {
		return scratch.Config{Dir: filepath.Join(root, "s"), MaxUploadBytes: maxUp, MaxRepos: 1}, true
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	e := newEnv(t, func(o *Options) { o.Scratch = mgr })
	if rec := e.req("GET", hostproto.HavePath(repoID, ""), nil); rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	rec := e.req("GET", hostproto.HavePath(strings.Repeat("b", 32), ""), nil)
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "repositories") {
		t.Fatalf("second repo: %d %s", rec.Code, rec.Body)
	}
	rec = e.req("POST", hostproto.UploadsPath(strings.Repeat("c", 32), ""), nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("upload for a third repo: %d %s", rec.Code, rec.Body)
	}
}

func TestLongPollsAreBoundedPerHost(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.MaxPollsPerHost = 2; o.MaxWait = 3 * time.Second })
	other := e.addHost("other")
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
	osid := e.newSession(&other)
	id := decode[hostproto.CallResponse](t, e.submit(&e.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID})).CallID
	oid := decode[hostproto.CallResponse](t, e.submit(&other, osid, "git_commit", hostproto.CommitArgs{RepoID: repoID})).CallID
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { ; e.poll(&e.signer, id, 2) })
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		e.srv.pmu.Lock()
		n := e.srv.polls["example-host"]
		e.srv.pmu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("polls registered = %d", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if rec := e.poll(&e.signer, id, 2); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("third long poll: %d", rec.Code)
	}
	if rec := e.poll(&e.signer, id, 0); rec.Code != http.StatusOK {
		t.Fatalf("an immediate status read is blocked: %d", rec.Code)
	}
	if rec := e.poll(&other, oid, 0); rec.Code != http.StatusOK {
		t.Fatalf("other host: %d", rec.Code)
	}
	wg.Wait()
	if rec := e.poll(&e.signer, id, 0); rec.Code != http.StatusOK {
		t.Fatalf("%d", rec.Code)
	}
}

func TestLongPollDefaultCapIs16(t *testing.T) {
	e := newEnv(t, nil)
	if e.srv.o.MaxPollsPerHost != 16 {
		t.Fatalf("%d", e.srv.o.MaxPollsPerHost)
	}
}

func TestCancelReasonsAreDistinct(t *testing.T) {
	e := newEnv(t, nil)
	started := make(chan struct{}, 2)
	e.committer.fn = func(ctx context.Context, _ session.Session, _ hostproto.CommitArgs) (tools.CommitResult, error) {
		started <- struct{}{}
		<-ctx.Done()
		return tools.CommitResult{}, ctx.Err()
	}
	revoked := e.newSession(&e.signer)
	shut := e.newSession(&e.signer)
	rid := decode[hostproto.CallResponse](t, e.submit(&e.signer, revoked, "git_commit", hostproto.CommitArgs{RepoID: repoID})).CallID
	sid := decode[hostproto.CallResponse](t, e.submit(&e.signer, shut, "git_commit", hostproto.CommitArgs{RepoID: repoID})).CallID
	<-started
	<-started
	e.srv.CancelSession(revoked)
	if st := decode[hostproto.CallStatus](t, e.poll(&e.signer, rid, 5)); !strings.Contains(st.Error, "session was revoked") {
		t.Fatalf("%+v", st)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	st := decode[hostproto.CallStatus](t, e.poll(&e.signer, sid, 0))
	if !strings.Contains(st.Error, "shutting down") || strings.Contains(st.Error, "revoked") {
		t.Fatalf("%+v", st)
	}
}

func TestEnrollChargesTheHostBucketOnlyForFailedTokens(t *testing.T) {
	e := newEnv(t, nil)
	pub := newKey(t).Public().(ed25519.PublicKey)
	tok, err := e.store.AddHost("fresh")
	if err != nil {
		t.Fatal(err)
	}
	post := func(ip, host, token, key string) int {
		req := httptest.NewRequest(http.MethodPost, hostproto.PathEnroll, bytes.NewReader(mustJSON(t, hostproto.EnrollRequest{Host: host, Token: token, PubKey: key})))
		withEnrollHeaders(req, host)
		req.RemoteAddr = ip + ":1"
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, req)
		return rec.Code
	}
	good := base64.StdEncoding.EncodeToString(pub)
	for i := range 6 {
		if c := post("198.51.100."+strconv.Itoa(i+1), "fresh", tok, "not-base64"); c != http.StatusBadRequest {
			t.Fatalf("malformed key %d: %d", i, c)
		}
	}
	if c := post("203.0.113.1", "fresh", tok, good); c != http.StatusOK {
		t.Fatalf("legit enrollment locked out by malformed requests: %d", c)
	}
}

func TestEnrollBlocksAHostNameAfterRepeatedBadTokens(t *testing.T) {
	e := newEnv(t, nil)
	pub := base64.StdEncoding.EncodeToString(newKey(t).Public().(ed25519.PublicKey))
	tok, err := e.store.AddHost("fresh")
	if err != nil {
		t.Fatal(err)
	}
	post := func(i int, token string) int {
		req := httptest.NewRequest(http.MethodPost, hostproto.PathEnroll, bytes.NewReader(mustJSON(t, hostproto.EnrollRequest{Host: "fresh", Token: token, PubKey: pub})))
		withEnrollHeaders(req, "fresh")
		req.RemoteAddr = "198.51.100." + strconv.Itoa(i+1) + ":1"
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := range 3 {
		if c := post(0, "wrong"); c != http.StatusUnauthorized {
			t.Fatalf("bad token %d: %d", i, c)
		}
	}
	if c := post(0, tok); c != http.StatusTooManyRequests {
		t.Fatalf("after three bad tokens from one address: %d", c)
	}
}

type gatedBody struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	reads   int
}

func newGatedBody() *gatedBody {
	return &gatedBody{started: make(chan struct{}), release: make(chan struct{})}
}

func (b *gatedBody) Read([]byte) (int, error) {
	b.reads++
	b.once.Do(func() { close(b.started) })
	<-b.release
	return 0, io.EOF
}

func (b *gatedBody) Close() error { return nil }

func (e *env) gatedRequest(s *hostauth.Signer, method, path, ip string) (*gatedBody, <-chan int) {
	e.t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = ip + ":1"
	if s != nil {
		s.Sign(req, nil)
	}
	body := newGatedBody()
	req.Body = body
	req.ContentLength = -1
	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, req)
		done <- rec.Code
	}()
	return body, done
}

func TestEnrollIsRateLimitedBeforeTheBodyIsRead(t *testing.T) {
	e := newEnv(t, nil)
	var last *gatedBody
	for range 6 {
		body := newGatedBody()
		close(body.release)
		req := httptest.NewRequest(http.MethodPost, hostproto.PathEnroll, nil)
		req.Body = body
		req.ContentLength = -1
		req.RemoteAddr = "198.51.100.7:1"
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, req)
		last = body
		if body.reads == 0 {
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("limited request: %d", rec.Code)
			}
		}
	}
	if last.reads != 0 {
		t.Fatalf("the body of a rate-limited request was read %d times", last.reads)
	}
}

func TestEnrollBodyIsCappedAt4KiB(t *testing.T) {
	e := newEnv(t, nil)
	req := httptest.NewRequest(http.MethodPost, hostproto.PathEnroll, bytes.NewReader(make([]byte, 4097)))
	req.RemoteAddr = "198.51.100.8:1"
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("declared oversize: %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, hostproto.PathEnroll, io.MultiReader(bytes.NewReader(make([]byte, 4097))))
	req.ContentLength = -1
	req.RemoteAddr = "198.51.100.9:1"
	rec = httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("undeclared oversize: %d", rec.Code)
	}
}

func TestUnauthenticatedEnrollsInFlightAreCapped(t *testing.T) {
	e := newEnv(t, nil)
	var bodies []*gatedBody
	var dones []<-chan int
	for i := range 16 {
		b, d := e.gatedRequest(nil, "POST", hostproto.PathEnroll, "198.51.100."+strconv.Itoa(i+10))
		<-b.started
		bodies = append(bodies, b)
		dones = append(dones, d)
	}
	req := httptest.NewRequest(http.MethodPost, hostproto.PathEnroll, bytes.NewReader([]byte("{}")))
	req.RemoteAddr = "203.0.113.50:1"
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("17th in-flight enroll: %d", rec.Code)
	}
	for _, b := range bodies {
		close(b.release)
	}
	for _, d := range dones {
		<-d
	}
	req = httptest.NewRequest(http.MethodPost, hostproto.PathEnroll, bytes.NewReader([]byte("{}")))
	req.RemoteAddr = "203.0.113.51:1"
	rec = httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("after the slots were freed: %d", rec.Code)
	}
}

func TestLargeBodySlotsAreSharedFairlyPerHost(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.ChunkSize = 2 << 20 })
	other := e.addHost("other")
	id := e.createUpload(&e.signer)
	oid := e.createUpload(&other)
	var held []*gatedBody
	var dones []<-chan int
	for i := range 2 {
		b, d := e.gatedRequest(&e.signer, "PUT", hostproto.ChunkPath(id, i), "192.0.2.1")
		<-b.started
		held = append(held, b)
		dones = append(dones, d)
	}
	if rec := e.do(&e.signer, "PUT", hostproto.ChunkPath(id, 2), []byte("x")); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("third large request of one host: %d", rec.Code)
	}
	for i := range 2 {
		b, d := e.gatedRequest(&other, "PUT", hostproto.ChunkPath(oid, i), "192.0.2.2")
		<-b.started
		held = append(held, b)
		dones = append(dones, d)
	}
	if rec := e.do(&other, "PUT", hostproto.ChunkPath(oid, 2), []byte("x")); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("third large request of the other host: %d", rec.Code)
	}
	for _, b := range held {
		close(b.release)
	}
	for _, d := range dones {
		<-d
	}
	if rec := e.do(&e.signer, "PUT", hostproto.ChunkPath(id, 0), []byte("x")); rec.Code != http.StatusNoContent {
		t.Fatalf("after the slots were freed: %d", rec.Code)
	}
}

func TestUnauthenticatedRequestsNeverTakeALargeSlot(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.ChunkSize = 2 << 20 })
	id := e.createUpload(&e.signer)
	for range 8 {
		if rec := e.do(nil, "PUT", hostproto.ChunkPath(id, 0), []byte("x")); rec.Code != http.StatusUnauthorized {
			t.Fatalf("unsigned chunk: %d", rec.Code)
		}
	}
	if len(e.srv.bodySem) != 0 {
		t.Fatalf("slots held: %d", len(e.srv.bodySem))
	}
}
