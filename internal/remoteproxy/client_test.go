package remoteproxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

const testRepoID = "00112233445566778899aabbccddeeff"

func newTestClient(t *testing.T) (*Client, *fakeHost) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeHost(t, pub)
	c := &Client{
		BaseURL: f.srv.URL, Signer: hostauth.Signer{Host: testHost, Key: priv}, ServerKey: testServerPub,
		RetryBase: time.Millisecond, RetryMax: 5 * time.Millisecond, MinPollGap: time.Millisecond,
		PollWait: time.Second, PollDeadline: 5 * time.Second,
	}
	return c, f
}

func TestClientSignsEveryRequest(t *testing.T) {
	c, f := newTestClient(t)
	ctx := context.Background()
	if _, err := c.CreateSession(ctx, "lab", "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Have(ctx, testRepoID, ""); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteSession(ctx, "rs-1"); err != nil {
		t.Fatal(err)
	}
	if f.authFailed != 0 {
		t.Fatalf("%d requests failed signature verification", f.authFailed)
	}
}

func TestClientWrongKeyIsRejected(t *testing.T) {
	c, _ := newTestClient(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	c.Signer.Key = other
	_, err := c.CreateSession(context.Background(), "lab", "", 0)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 401 {
		t.Fatalf("err = %v", err)
	}
}

func TestHaveRetriesTransientGets(t *testing.T) {
	c, f := newTestClient(t)
	f.tips = []string{strings.Repeat("a", 40)}
	f.statusFor["have"] = []int{530, 530}
	tips, err := c.Have(context.Background(), testRepoID, "")
	if err != nil || len(tips) != 1 || f.count("have") != 3 {
		t.Fatalf("tips=%v err=%v calls=%d", tips, err, f.count("have"))
	}
}

func TestHaveGivesUpAsUnreachable(t *testing.T) {
	c, f := newTestClient(t)
	f.statusFor["have"] = []int{530, 530, 530, 530}
	_, err := c.Have(context.Background(), testRepoID, "")
	if !errors.Is(err, ErrUnreachable) || f.count("have") != 3 {
		t.Fatalf("err=%v calls=%d", err, f.count("have"))
	}
}

func TestNetworkErrorIsUnreachable(t *testing.T) {
	c, f := newTestClient(t)
	f.srv.Close()
	_, err := c.Have(context.Background(), testRepoID, "")
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("error leaks the address: %v", err)
	}
}

func TestCallIsNeverRetried(t *testing.T) {
	c, f := newTestClient(t)
	f.statusFor["call"] = []int{530, 530}
	_, _, err := c.Call(context.Background(), "rs-1", "git_commit", hostproto.CommitArgs{})
	if !errors.Is(err, ErrUnreachable) || f.count("call") != 1 {
		t.Fatalf("err=%v calls=%d", err, f.count("call"))
	}
}

func TestPollLoopsUntilDone(t *testing.T) {
	c, f := newTestClient(t)
	f.runningN = 2
	f.buildCommit = func(hostproto.CommitArgs) ([]byte, error) { return []byte("obj"), nil }
	st, err := c.Poll(context.Background(), "call-1", 0)
	if err != nil || st.State != hostproto.StateDone || string(st.Output.CommitObject) != "obj" || f.count("poll") != 3 {
		t.Fatalf("st=%+v err=%v polls=%d", st, err, f.count("poll"))
	}
}

func TestPollRetriesTunnelErrors(t *testing.T) {
	c, f := newTestClient(t)
	f.statusFor["poll"] = []int{524, 530, 502}
	f.buildCommit = func(hostproto.CommitArgs) ([]byte, error) { return []byte("obj"), nil }
	st, err := c.Poll(context.Background(), "call-1", 0)
	if err != nil || st.State != hostproto.StateDone || f.count("poll") != 4 {
		t.Fatalf("st=%+v err=%v polls=%d", st, err, f.count("poll"))
	}
}

func TestPollGivesUpAfterManyFailures(t *testing.T) {
	c, f := newTestClient(t)
	c.MaxPollFailures = 3
	f.statusFor["poll"] = []int{530, 530, 530, 530, 530}
	_, err := c.Poll(context.Background(), "call-1", 0)
	if !errors.Is(err, ErrUnreachable) || f.count("poll") != 3 {
		t.Fatalf("err=%v polls=%d", err, f.count("poll"))
	}
}

func TestPollPermanentErrorIsNotRetried(t *testing.T) {
	c, f := newTestClient(t)
	f.statusFor["poll"] = []int{404}
	_, err := c.Poll(context.Background(), "call-1", 0)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 404 || f.count("poll") != 1 {
		t.Fatalf("err=%v polls=%d", err, f.count("poll"))
	}
}

func TestPollDeadline(t *testing.T) {
	c, f := newTestClient(t)
	c.PollDeadline = 50 * time.Millisecond
	f.runningN = 1 << 30
	_, err := c.Poll(context.Background(), "call-1", 0)
	if !errors.Is(err, ErrPollTimeout) {
		t.Fatalf("err = %v", err)
	}
}

func TestPollFailedState(t *testing.T) {
	c, f := newTestClient(t)
	f.failWith = "denied by policy"
	st, err := c.Poll(context.Background(), "call-1", 0)
	if err != nil || st.State != hostproto.StateFailed || st.Error != "denied by policy" {
		t.Fatalf("st=%+v err=%v", st, err)
	}
}

func TestUploadChunksAndCommit(t *testing.T) {
	c, f := newTestClient(t)
	c.ChunkSize = 10
	data := bytes.Repeat([]byte("0123456789abc"), 4)
	path := filepath.Join(t.TempDir(), "b.bundle")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	id, err := c.Upload(context.Background(), testRepoID, "", path)
	if err != nil || id != testUpload {
		t.Fatalf("id=%q err=%v", id, err)
	}
	if f.count("chunk") != 6 {
		t.Fatalf("chunks = %d", f.count("chunk"))
	}
	if !bytes.Equal(f.bundle, data) {
		t.Fatal("server reassembled a different bundle")
	}
	if uc := f.committed[testUpload]; uc.Chunks != 6 {
		t.Fatalf("commit = %+v", uc)
	}
	if f.authFailed != 0 {
		t.Fatal("bad signature on a chunk request")
	}
}

func TestUploadRetriesTransientChunk(t *testing.T) {
	c, f := newTestClient(t)
	f.statusFor["chunk"] = []int{524}
	path := filepath.Join(t.TempDir(), "b.bundle")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Upload(context.Background(), testRepoID, "", path); err != nil || f.count("chunk") != 2 {
		t.Fatalf("err=%v chunks=%d", err, f.count("chunk"))
	}
}

func TestClientRejectsBadRepoID(t *testing.T) {
	c, _ := newTestClient(t)
	if _, err := c.Have(context.Background(), "../x", ""); err == nil {
		t.Fatal("bad repo id accepted")
	}
}

func TestDeleteSessionMissingIsOK(t *testing.T) {
	c, f := newTestClient(t)
	f.statusFor["delete-session"] = []int{404}
	if err := c.DeleteSession(context.Background(), "rs-1"); err != nil {
		t.Fatal(err)
	}
}

func TestHaveAndUploadSendTheRepoURL(t *testing.T) {
	c, f := newTestClient(t)
	url := "https://example.test/me/proj.git?x=1&y=2"
	if _, err := c.Have(context.Background(), testRepoID, url); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "b.bundle")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Upload(context.Background(), testRepoID, url, path); err != nil {
		t.Fatal(err)
	}
	if f.haveURL != url || f.uploadURL != url {
		t.Fatalf("have=%q upload=%q", f.haveURL, f.uploadURL)
	}
	if f.authFailed != 0 {
		t.Fatal("query string is not covered by the signature")
	}
}

func TestUploadCommitStepHasItsOwnTimeout(t *testing.T) {
	c, f := newTestClient(t)
	c.RequestTimeout = 50 * time.Millisecond
	c.CommitTimeout = 5 * time.Second
	f.commitDelay = 300 * time.Millisecond
	path := filepath.Join(t.TempDir(), "b.bundle")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Upload(context.Background(), testRepoID, "", path); err != nil {
		t.Fatalf("slow commit step was cut: %v", err)
	}
}

func TestDefaultCommitTimeoutStaysBelowTheTunnelLimit(t *testing.T) {
	if commitTimeout != 110*time.Second || commitTimeout <= requestTimeout {
		t.Fatalf("commitTimeout = %s", commitTimeout)
	}
}

func TestPollUsesTheDeadlineTheServerAnnounced(t *testing.T) {
	c, f := newTestClient(t)
	c.PollDeadline = time.Minute
	f.runningN = 1 << 30
	f.deadlineSeconds = 1
	id, deadline, err := c.Call(context.Background(), "rs-1", "git_commit", hostproto.CommitArgs{})
	if err != nil || deadline != time.Second {
		t.Fatalf("deadline=%s err=%v", deadline, err)
	}
	start := time.Now()
	_, err = c.Poll(context.Background(), id, deadline)
	if !errors.Is(err, ErrPollTimeout) || time.Since(start) > 10*time.Second {
		t.Fatalf("err=%v after %s", err, time.Since(start))
	}
}

func TestPollFallsBackToTheClientDeadline(t *testing.T) {
	c, f := newTestClient(t)
	c.PollDeadline = 50 * time.Millisecond
	f.runningN = 1 << 30
	if _, err := c.Poll(context.Background(), "call-1", 0); !errors.Is(err, ErrPollTimeout) {
		t.Fatal(err)
	}
}

func TestCreateSessionSendsAndReturnsTheLifetime(t *testing.T) {
	c, f := newTestClient(t)
	f.maxTTL = time.Hour
	got, err := c.CreateSession(context.Background(), "lab", "", 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if f.sessionReq.ExpiresInSeconds != 48*3600 {
		t.Fatalf("request = %+v", f.sessionReq)
	}
	if got.ExpiresAt == nil || time.Until(*got.ExpiresAt) > time.Hour+time.Minute {
		t.Fatalf("response = %+v", got)
	}
}

func TestStatusErrorKeepsABoundedScrubbedServerMessage(t *testing.T) {
	c, f := newTestClient(t)
	f.errorBody = "too many sessions\x1b[31m " + strings.Repeat("x", 800)
	f.statusFor["have"] = []int{429}
	_, err := c.Have(context.Background(), testRepoID, "")
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 429 {
		t.Fatalf("err = %v", err)
	}
	if !strings.HasPrefix(se.Message, "too many sessions") || strings.ContainsRune(se.Message, 0x1b) || len([]rune(se.Message)) > 500 {
		t.Fatalf("message = %q", se.Message)
	}
}

func TestClientsNeverFollowRedirects(t *testing.T) {
	var hits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	c := &Client{BaseURL: redirector.URL, Signer: hostauth.Signer{Host: testHost, Key: priv}, ServerKey: testServerPub, HTTP: defaultHTTPClient()}
	_, err := c.CreateSession(context.Background(), "lab", "", 0)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != http.StatusTemporaryRedirect {
		t.Fatalf("err = %v", err)
	}
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := Enroll(context.Background(), nil, redirector.URL, "tok", testHost, dir, testFingerprint); err == nil {
		t.Fatal("enroll followed a redirect")
	}
	if hits != 0 {
		t.Fatalf("redirect target was reached %d times", hits)
	}
}

func TestCreateSessionSendsUpstreams(t *testing.T) {
	c, f := newTestClient(t)
	if _, err := c.CreateSession(context.Background(), "lab", "", 0, "alpha", "beta"); err != nil {
		t.Fatal(err)
	}
	if got := f.sessionReq.Upstreams; len(got) != 2 || got[0] != "alpha" || got[1] != "beta" {
		t.Fatalf("upstreams = %v", got)
	}
}

func TestClientUpstreamsAndTools(t *testing.T) {
	c, f := newTestClient(t)
	f.upstreamInfos = []hostproto.UpstreamInfo{{Name: "alpha", Type: "stdio"}}
	f.upstreamTools["alpha"] = []hostproto.ToolInfo{{Name: "echo", InputSchema: []byte(`{"type":"object"}`)}}
	ctx := context.Background()
	ups, err := c.Upstreams(ctx, "rs-1")
	if err != nil || len(ups) != 1 || ups[0].Name != "alpha" {
		t.Fatalf("ups=%v err=%v", ups, err)
	}
	tools, err := c.UpstreamTools(ctx, "rs-1", "alpha")
	if err != nil || len(tools) != 1 || tools[0].Name != "echo" {
		t.Fatalf("tools=%v err=%v", tools, err)
	}
	if f.authFailed != 0 {
		t.Fatal("unsigned request")
	}
}

func TestClientUpstreamToolsRetriesTransientAndSurfacesNotFound(t *testing.T) {
	c, f := newTestClient(t)
	f.upstreamTools["alpha"] = []hostproto.ToolInfo{{Name: "echo", InputSchema: []byte(`{"type":"object"}`)}}
	f.statusFor["upstream-tools"] = []int{530}
	if _, err := c.UpstreamTools(context.Background(), "rs-1", "alpha"); err != nil || f.count("upstream-tools") != 2 {
		t.Fatalf("err=%v calls=%d", err, f.count("upstream-tools"))
	}
	_, err := c.UpstreamTools(context.Background(), "rs-1", "nope")
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 404 {
		t.Fatalf("err = %v", err)
	}
}

func TestClientUpstreamToolsRejectsOversizeAndGarbage(t *testing.T) {
	c, f := newTestClient(t)
	f.rawTools["junk"] = `{"tools": "no"}`
	if _, err := c.UpstreamTools(context.Background(), "rs-1", "junk"); err == nil || !strings.Contains(err.Error(), "invalid response") {
		t.Fatalf("err = %v", err)
	}
}

func TestClientCallRelaysRawArguments(t *testing.T) {
	c, f := newTestClient(t)
	id, _, err := c.Call(context.Background(), "rs-1", "mcp:alpha/echo", json.RawMessage(`{"a": 1}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Poll(context.Background(), id, 0); err != nil {
		t.Fatal(err)
	}
	if got := string(f.callOrder[0].Args); got != `{"a":1}` && got != `{"a": 1}` {
		t.Fatalf("args = %s", got)
	}
}

func TestTransientStatusList(t *testing.T) {
	for _, code := range []int{502, 503, 504, 524, 530} {
		if !transient(code) {
			t.Errorf("%d is not transient", code)
		}
	}
	for _, code := range []int{200, 400, 401, 404, 500, 1033} {
		if transient(code) {
			t.Errorf("%d is transient", code)
		}
	}
}
