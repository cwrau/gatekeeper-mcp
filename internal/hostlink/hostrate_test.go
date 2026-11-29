package hostlink

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/tools"
)

func ratesEnv(t *testing.T, r HostRates, mod ...func(*Options)) *env {
	t.Helper()
	return newEnv(t, func(o *Options) {
		o.Rates = func(string) HostRates { return r }
		for _, m := range mod {
			m(o)
		}
	})
}

func relaxed(r HostRates) HostRates {
	if r.RequestsPerMinute == 0 {
		r.RequestsPerMinute = 60000
	}
	if r.SessionsPerMinute == 0 {
		r.SessionsPerMinute = 60000
	}
	if r.DailySessions == 0 {
		r.DailySessions = 100000
	}
	if r.UploadsPerMinute == 0 {
		r.UploadsPerMinute = 60000
	}
	if r.CallsPerMinute == 0 {
		r.CallsPerMinute = 60000
	}
	if r.DailyUploadBytes == 0 {
		r.DailyUploadBytes = 1 << 40
	}
	return r
}

func TestAuthenticatedRequestsAreRateLimitedPerHost(t *testing.T) {
	e := ratesEnv(t, relaxed(HostRates{RequestsPerMinute: 5}))
	other := e.addHost("other")
	unknown := "0123456789abcdef0123456789abcdef"
	for i := range 5 {
		if rec := e.poll(&e.signer, unknown, 0); rec.Code != http.StatusNotFound {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
	rec := e.poll(&e.signer, unknown, 0)
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "rate limit exceeded for this host") {
		t.Fatalf("sixth request: %d %s", rec.Code, rec.Body)
	}
	if rec := e.poll(&other, unknown, 0); rec.Code != http.StatusNotFound {
		t.Fatalf("another host shares the bucket: %d", rec.Code)
	}
	e.clk.add(time.Minute)
	if rec := e.poll(&e.signer, unknown, 0); rec.Code != http.StatusNotFound {
		t.Fatalf("no refill: %d", rec.Code)
	}
}

func TestSessionCreateAndDeleteChurnCannotResetTheCreateLimit(t *testing.T) {
	e := ratesEnv(t, relaxed(HostRates{SessionsPerMinute: 6}))
	for i := range 3 {
		id := e.newSession(&e.signer)
		if rec := e.req("DELETE", hostproto.SessionPath(id), nil); rec.Code != http.StatusNoContent {
			t.Fatalf("delete %d: %d", i, rec.Code)
		}
	}
	rec := sessionReq(t, e, hostproto.SessionRequest{Label: "again"})
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "rate limit exceeded for this host") {
		t.Fatalf("fourth create: %d %s", rec.Code, rec.Body)
	}
	e.clk.add(10 * time.Second)
	e.newSession(&e.signer)
}

func TestSessionCreatesAreLimitedPerUTCDay(t *testing.T) {
	e := ratesEnv(t, relaxed(HostRates{DailySessions: 2}))
	e.opts.Scratch.SetClock(e.clk.Now)
	e.newSession(&e.signer)
	e.newSession(&e.signer)
	rec := sessionReq(t, e, hostproto.SessionRequest{Label: "third"})
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "daily session limit reached") {
		t.Fatalf("third create: %d %s", rec.Code, rec.Body)
	}
	e.clk.add(24 * time.Hour)
	e.newSession(&e.signer)
}

func TestUploadCreatesAreRateLimitedPerHost(t *testing.T) {
	e := ratesEnv(t, relaxed(HostRates{UploadsPerMinute: 2}))
	for i := range 2 {
		if rec := e.req("POST", hostproto.UploadsPath(repoID, ""), nil); rec.Code != http.StatusCreated {
			t.Fatalf("upload %d: %d", i, rec.Code)
		}
	}
	if rec := e.req("POST", hostproto.UploadsPath(repoID, ""), nil); rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "rate limit exceeded for this host") {
		t.Fatalf("third upload: %d %s", rec.Code, rec.Body)
	}
}

func TestCallSubmissionsAreRateLimitedPerHost(t *testing.T) {
	e := ratesEnv(t, relaxed(HostRates{CallsPerMinute: 2}))
	sid := e.newSession(&e.signer)
	for i := range 2 {
		if rec := e.submit(&e.signer, sid, "other_tool", struct{}{}); rec.Code != http.StatusAccepted {
			t.Fatalf("call %d: %d %s", i, rec.Code, rec.Body)
		}
	}
	if rec := e.submit(&e.signer, sid, "other_tool", struct{}{}); rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "rate limit exceeded for this host") {
		t.Fatalf("third call: %d %s", rec.Code, rec.Body)
	}
	sid2 := e.newSession(&e.signer)
	if rec := e.submit(&e.signer, sid2, "other_tool", struct{}{}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("a new session reset the host's call bucket: %d", rec.Code)
	}
}

func TestCommitCallsCountAgainstTheSessionRunningCap(t *testing.T) {
	e := ratesEnv(t, relaxed(HostRates{}), func(o *Options) { o.MaxCallsPerSession = 1 })
	release := make(chan struct{})
	e.committer.fn = func(ctx context.Context, _ session.Session, _ hostproto.CommitArgs) (tools.CommitResult, error) {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return tools.CommitResult{SHA: "s"}, nil
	}
	sid := e.newSession(&e.signer)
	args := hostproto.CommitArgs{RepoID: repoID}
	if rec := e.submit(&e.signer, sid, "git_commit", args); rec.Code != http.StatusAccepted {
		t.Fatalf("first commit: %d %s", rec.Code, rec.Body)
	}
	rec := e.submit(&e.signer, sid, "git_commit", args)
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "this session") {
		t.Fatalf("second commit in the same session: %d %s", rec.Code, rec.Body)
	}
	close(release)
}

func rawCommit(e *env, sid string, args hostproto.CommitArgs) *httptest.ResponseRecorder {
	return e.do(&e.signer, "POST", hostproto.PathCalls, mustJSON(e.t, hostproto.CallRequest{Session: sid, Tool: "git_commit", Args: mustJSON(e.t, args)}))
}

func TestCommitNeedsAnUploadID(t *testing.T) {
	e := ratesEnv(t, relaxed(HostRates{}))
	sid := e.newSession(&e.signer)
	rec := rawCommit(e, sid, hostproto.CommitArgs{RepoID: repoID, Tree: strings.Repeat("b", 40), Message: "m", Branch: "b"})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "upload_id is required") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(e.committer.seen) != 0 {
		t.Fatal("the committer ran")
	}
}

func TestUploadIDIsOneShotAndItsBundleHashReachesTheCommit(t *testing.T) {
	e := ratesEnv(t, relaxed(HostRates{}))
	var got string
	e.committer.fn = func(ctx context.Context, _ session.Session, _ hostproto.CommitArgs) (tools.CommitResult, error) {
		got = tools.BundleSHA256(ctx)
		return tools.CommitResult{SHA: "s"}, nil
	}
	data, _ := makeBundle(t)
	id := e.createUpload(&e.signer)
	n := e.putChunks(&e.signer, id, data, 1024)
	if rec := e.req("POST", hostproto.UploadCommitPath(id), mustJSON(t, hostproto.UploadCommit{Chunks: n, SHA256: sum(data)})); rec.Code != http.StatusNoContent {
		t.Fatalf("commit upload: %d %s", rec.Code, rec.Body)
	}
	sid := e.newSession(&e.signer)
	args := hostproto.CommitArgs{RepoID: repoID, UploadID: id, Tree: strings.Repeat("b", 40), Message: "m", Branch: "b"}
	rec := rawCommit(e, sid, args)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("first use: %d %s", rec.Code, rec.Body)
	}
	st := decode[hostproto.CallStatus](t, e.poll(&e.signer, decode[hostproto.CallResponse](t, rec).CallID, 5))
	if st.State != hostproto.StateDone || got != sum(data) {
		t.Fatalf("state %s, bundle hash %q, want %q", st.State, got, sum(data))
	}
	if rec := rawCommit(e, sid, args); rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "unknown upload") {
		t.Fatalf("second use: %d %s", rec.Code, rec.Body)
	}
}

func TestUploadIDIsKeptWhenTheCallIsRefusedAsBusy(t *testing.T) {
	e := ratesEnv(t, relaxed(HostRates{}), func(o *Options) { o.MaxRunningCalls = 1 })
	release := make(chan struct{})
	e.committer.fn = func(ctx context.Context, _ session.Session, _ hostproto.CommitArgs) (tools.CommitResult, error) {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return tools.CommitResult{SHA: "s"}, nil
	}
	sid := e.newSession(&e.signer)
	if rec := e.submit(&e.signer, sid, "git_commit", hostproto.CommitArgs{RepoID: repoID}); rec.Code != http.StatusAccepted {
		t.Fatalf("%d", rec.Code)
	}
	id := e.fakeUpload("example-host", repoID, "")
	args := hostproto.CommitArgs{RepoID: repoID, UploadID: id}
	if rec := rawCommit(e, sid, args); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("busy: %d", rec.Code)
	}
	close(release)
	for i := 0; i < 100; i++ {
		e.srv.cmu.Lock()
		n := e.srv.running["example-host"]
		e.srv.cmu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if rec := rawCommit(e, sid, args); rec.Code != http.StatusAccepted {
		t.Fatalf("the upload id was consumed by a refused call: %d %s", rec.Code, rec.Body)
	}
}

func TestDailyUploadBytesAreLimitedPerHost(t *testing.T) {
	e := ratesEnv(t, relaxed(HostRates{DailyUploadBytes: 2500}))
	e.opts.Scratch.SetClock(e.clk.Now)
	id := e.createUpload(&e.signer)
	chunk := bytes.Repeat([]byte("x"), 1000)
	for n := range 2 {
		if rec := e.do(&e.signer, "PUT", hostproto.ChunkPath(id, n), chunk); rec.Code != http.StatusNoContent {
			t.Fatalf("chunk %d: %d %s", n, rec.Code, rec.Body)
		}
	}
	rec := e.do(&e.signer, "PUT", hostproto.ChunkPath(id, 2), chunk)
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "daily upload limit reached") {
		t.Fatalf("third chunk: %d %s", rec.Code, rec.Body)
	}
	other := e.addHost("other")
	oid := e.createUpload(&other)
	if rec := e.do(&other, "PUT", hostproto.ChunkPath(oid, 0), chunk); rec.Code != http.StatusNoContent {
		t.Fatalf("another host shares the counter: %d", rec.Code)
	}
	e.clk.add(24 * time.Hour)
	id = e.createUpload(&e.signer)
	if rec := e.do(&e.signer, "PUT", hostproto.ChunkPath(id, 0), chunk); rec.Code != http.StatusNoContent {
		t.Fatalf("a new UTC day did not reset the counter: %d %s", rec.Code, rec.Body)
	}
}

func TestImportOverTheScratchQuotaIsRefusedWithAFixedText(t *testing.T) {
	root := t.TempDir()
	mgr, err := scratch.NewManager(root+"/state", func(string) (scratch.Config, bool) {
		return scratch.Config{Dir: root + "/scratch", MaxUploadBytes: maxUp, MaxScratchBytes: 2 << 10}, true
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	e := ratesEnv(t, relaxed(HostRates{}), func(o *Options) { o.Scratch = mgr })
	data, _ := makeBundle(t)
	id := e.createUpload(&e.signer)
	n := e.putChunks(&e.signer, id, data, 1024)
	rec := e.req("POST", hostproto.UploadCommitPath(id), mustJSON(t, hostproto.UploadCommit{Chunks: n, SHA256: sum(data)}))
	if rec.Code != http.StatusInsufficientStorage || !strings.Contains(rec.Body.String(), "host storage quota exceeded") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestUploadForARepoWithoutIdentityBindingIsRefusedEarly(t *testing.T) {
	root := t.TempDir()
	mgr, err := scratch.NewManager(root+"/state", func(string) (scratch.Config, bool) {
		return scratch.Config{MaxUploadBytes: maxUp, Rules: []scratch.Rule{{Match: regexp.MustCompile(`example\.test/special/.*`), Dir: root + "/special"}}}, true
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	e := ratesEnv(t, relaxed(HostRates{}), func(o *Options) { o.Scratch = mgr })
	rec := e.req("POST", hostproto.UploadsPath(repoID, "https://example.test/other/proj.git"), nil)
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "no identity is configured for this repository") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := e.req("POST", hostproto.UploadsPath(repoID, "https://example.test/special/proj.git"), nil); rec.Code != http.StatusCreated {
		t.Fatalf("bound repo refused: %d %s", rec.Code, rec.Body)
	}
}

func TestEnrollmentFailuresAreCountedPerClientAddressAndHost(t *testing.T) {
	e := newEnv(t, nil)
	pub := base64.StdEncoding.EncodeToString(newKey(t).Public().(ed25519.PublicKey))
	tok, err := e.store.AddHost("fresh")
	if err != nil {
		t.Fatal(err)
	}
	post := func(ip, token string) int {
		req := httptest.NewRequest("POST", hostproto.PathEnroll, bytes.NewReader(mustJSON(t, hostproto.EnrollRequest{Host: "fresh", Token: token, PubKey: pub})))
		withEnrollHeaders(req, "fresh")
		req.RemoteAddr = ip + ":1"
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := range 3 {
		if c := post("198.51.100.1", "wrong"); c != http.StatusUnauthorized {
			t.Fatalf("bad token %d: %d", i, c)
		}
	}
	if c := post("198.51.100.1", tok); c != http.StatusTooManyRequests {
		t.Fatalf("the failing address is not blocked: %d", c)
	}
	if c := post("198.51.100.2", tok); c != http.StatusOK {
		t.Fatalf("another address was starved by the attacker: %d", c)
	}
}

func (e *env) fakeUpload(host, repoID, repoURL string) string {
	e.t.Helper()
	id := randomID()
	e.srv.umu.Lock()
	defer e.srv.umu.Unlock()
	e.srv.done[id] = doneUpload{host: host, repoID: repoID, repoURL: repoURL, at: e.clk.Now(), bundleSHA: strings.Repeat("0", 64)}
	return id
}

func TestUploadStorageFailureIsAFixedText(t *testing.T) {
	e := ratesEnv(t, relaxed(HostRates{}))
	id := e.createUpload(&e.signer)
	if err := os.RemoveAll(filepath.Join(e.uploadDir, "example-host", id)); err != nil {
		t.Fatal(err)
	}
	rec := e.do(&e.signer, "PUT", hostproto.ChunkPath(id, 0), []byte("x"))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), `"could not store the upload"`) || strings.Contains(rec.Body.String(), e.uploadDir) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestRetriedChunkIsChargedAgainstTheDailyLimitOnce(t *testing.T) {
	e := ratesEnv(t, relaxed(HostRates{DailyUploadBytes: 2500}))
	e.opts.Scratch.SetClock(e.clk.Now)
	id := e.createUpload(&e.signer)
	chunk := bytes.Repeat([]byte("x"), 1000)
	for attempt := range 5 {
		if rec := e.do(&e.signer, "PUT", hostproto.ChunkPath(id, 0), chunk); rec.Code != http.StatusNoContent {
			t.Fatalf("attempt %d: %d %s", attempt, rec.Code, rec.Body)
		}
	}
	if rec := e.do(&e.signer, "PUT", hostproto.ChunkPath(id, 1), chunk); rec.Code != http.StatusNoContent {
		t.Fatalf("second chunk: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(&e.signer, "PUT", hostproto.ChunkPath(id, 2), chunk); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("a third distinct chunk exceeds 2500 bytes: %d", rec.Code)
	}
}
