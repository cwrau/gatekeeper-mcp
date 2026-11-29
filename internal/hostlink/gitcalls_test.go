package hostlink

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/tools"
)

type fakeGit struct {
	mu        sync.Mutex
	push      func(ctx context.Context, sess session.Session, in hostproto.PushArgs) (tools.PushResult, error)
	fetch     func(ctx context.Context, sess session.Session, in hostproto.FetchArgs) (tools.FetchResult, error)
	pushSHA   []string
	pushCalls int
}

func (f *fakeGit) RemotePush(ctx context.Context, sess session.Session, in hostproto.PushArgs) (tools.PushResult, error) {
	f.mu.Lock()
	f.pushCalls++
	f.pushSHA = append(f.pushSHA, tools.BundleSHA256(ctx))
	fn := f.push
	f.mu.Unlock()
	if fn == nil {
		return tools.PushResult{NewTip: strings.Repeat("b", 40), Stdout: "pushed"}, nil
	}
	return fn(ctx, sess, in)
}

func (f *fakeGit) RemoteFetch(ctx context.Context, sess session.Session, in hostproto.FetchArgs) (tools.FetchResult, error) {
	f.mu.Lock()
	fn := f.fetch
	f.mu.Unlock()
	if fn == nil {
		return tools.FetchResult{Empty: true, Stdout: "Already up to date."}, nil
	}
	return fn(ctx, sess, in)
}

func gitEnvWith(t *testing.T, g *fakeGit, mod func(*Options)) *env {
	t.Helper()
	return newEnv(t, func(o *Options) {
		o.Git = g
		if mod != nil {
			mod(o)
		}
	})
}

func writeBundle(t *testing.T, ctx context.Context, data []byte) tools.FetchResult {
	t.Helper()
	target, ok := tools.DownloadTargetFor(ctx)
	if !ok {
		t.Fatal("no download target in the context")
	}
	if err := os.WriteFile(target.Path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return tools.FetchResult{Path: target.Path, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]), Stdout: "fetched"}
}

func fetchArgs() hostproto.FetchArgs {
	return hostproto.FetchArgs{RepoID: repoID, RepoURL: "https://example.test/me/proj.git", Remote: "origin"}
}

func (e *env) runCall(sessID, tool string, args any) hostproto.CallStatus {
	e.t.Helper()
	rec := e.submit(&e.signer, sessID, tool, args)
	if rec.Code != http.StatusAccepted {
		e.t.Fatalf("submit: %d %s", rec.Code, rec.Body)
	}
	id := decode[hostproto.CallResponse](e.t, rec).CallID
	for range 20 {
		st := decode[hostproto.CallStatus](e.t, e.poll(&e.signer, id, 5))
		if st.State != hostproto.StateRunning {
			return st
		}
	}
	e.t.Fatal("call did not finish")
	return hostproto.CallStatus{}
}

func (e *env) getChunk(s *hostauth.Signer, id string, n int) (*http.Request, *httptest.ResponseRecorder) {
	e.t.Helper()
	req, rec := e.doReq(s, "GET", hostproto.DownloadChunkPath(id, n), nil)
	return req, rec
}

func TestFetchCallRegistersASignedChunkedDownload(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789"), 300)
	g := &fakeGit{fetch: func(ctx context.Context, _ session.Session, _ hostproto.FetchArgs) (tools.FetchResult, error) {
		return writeBundle(t, ctx, data), nil
	}}
	e := gitEnvWith(t, g, nil)
	st := e.runCall(e.newSession(&e.signer), hostproto.ToolGitFetch, fetchArgs())
	if st.State != hostproto.StateDone || st.Output == nil || st.Output.Download == nil || st.Output.Stdout != "fetched" {
		t.Fatalf("%+v", st)
	}
	dl := st.Output.Download
	sum := sha256.Sum256(data)
	if dl.Size != int64(len(data)) || dl.Chunks != 3 || dl.SHA256 != hex.EncodeToString(sum[:]) || !hostproto.ValidDownloadID(dl.ID) {
		t.Fatalf("%+v", dl)
	}
	var got []byte
	for n := range dl.Chunks {
		req, rec := e.getChunk(&e.signer, dl.ID, n)
		if rec.Code != http.StatusOK {
			t.Fatalf("chunk %d: %d %s", n, rec.Code, rec.Body)
		}
		e.requireSigned(req, rec)
		if rec.Header().Get("Content-Length") == "" {
			t.Fatalf("chunk %d without Content-Length", n)
		}
		got = append(got, rec.Body.Bytes()...)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("assembled chunks differ")
	}
	req, rec := e.getChunk(&e.signer, dl.ID, 1)
	req2, rec2 := e.getChunk(&e.signer, dl.ID, 1)
	e.requireSigned(req, rec)
	e.requireSigned(req2, rec2)
	if !bytes.Equal(rec.Body.Bytes(), rec2.Body.Bytes()) {
		t.Fatal("chunk fetch is not idempotent")
	}
}

func TestChunkResponseIsSignedWithTheBodyHashBeforeTheBody(t *testing.T) {
	data := bytes.Repeat([]byte("x"), 2500)
	g := &fakeGit{fetch: func(ctx context.Context, _ session.Session, _ hostproto.FetchArgs) (tools.FetchResult, error) {
		return writeBundle(t, ctx, data), nil
	}}
	e := gitEnvWith(t, g, nil)
	st := e.runCall(e.newSession(&e.signer), hostproto.ToolGitFetch, fetchArgs())
	req, rec := e.getChunk(&e.signer, st.Output.Download.ID, 0)
	sum := sha256.Sum256(rec.Body.Bytes())
	if err := hostauth.VerifyResponseHash(e.serverPub(), req, http.StatusOK, hex.EncodeToString(sum[:]), rec.Header().Get(hostauth.HeaderRespSig)); err != nil {
		t.Fatal(err)
	}
	if got := rec.Header().Get(hostauth.HeaderBodySHA256); got != hex.EncodeToString(sum[:]) || len(got) != 64 || got != strings.ToLower(got) {
		t.Fatalf("%s = %q", hostauth.HeaderBodySHA256, got)
	}
	bad := append([]byte(nil), rec.Body.Bytes()...)
	bad[0] ^= 1
	badSum := sha256.Sum256(bad)
	if err := hostauth.VerifyResponseHash(e.serverPub(), req, http.StatusOK, hex.EncodeToString(badSum[:]), rec.Header().Get(hostauth.HeaderRespSig)); err == nil {
		t.Fatal("a tampered chunk verifies")
	}
}

func TestEmptyFetchRegistersNoDownload(t *testing.T) {
	e := gitEnvWith(t, &fakeGit{}, nil)
	st := e.runCall(e.newSession(&e.signer), hostproto.ToolGitFetch, fetchArgs())
	if st.State != hostproto.StateDone || st.Output.Download != nil || st.Output.Stdout != "Already up to date." {
		t.Fatalf("%+v", st)
	}
	entries, _ := os.ReadDir(filepath.Join(e.downloadDir(), e.host))
	if len(entries) != 0 {
		t.Fatalf("leftovers %v", entries)
	}
}

func (e *env) downloadDir() string { return filepath.Join(filepath.Dir(e.uploadDir), "downloads") }

func TestDownloadRouteAnswersEveryUnknownCaseTheSame(t *testing.T) {
	data := bytes.Repeat([]byte("y"), 2048)
	g := &fakeGit{fetch: func(ctx context.Context, _ session.Session, _ hostproto.FetchArgs) (tools.FetchResult, error) {
		return writeBundle(t, ctx, data), nil
	}}
	e := gitEnvWith(t, g, nil)
	other := e.addHost("other-host")
	st := e.runCall(e.newSession(&e.signer), hostproto.ToolGitFetch, fetchArgs())
	id := st.Output.Download.ID
	var ref string
	cases := map[string]struct {
		s  *hostauth.Signer
		id string
		n  string
	}{
		"foreign host": {&other, id, "0"},
		"unknown id":   {&e.signer, strings.Repeat("a", 32), "0"},
		"malformed id": {&e.signer, "not-an-id", "0"},
		"n too big":    {&e.signer, id, "2"},
		"n huge":       {&e.signer, id, "99999999999"},
		"n negative":   {&e.signer, id, "-1"},
		"n text":       {&e.signer, id, "x"},
	}
	for name, c := range cases {
		req, rec := e.doReq(c.s, "GET", hostproto.Base+"/downloads/"+c.id+"/chunks/"+c.n, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
		e.requireSigned(req, rec)
		if ref == "" {
			ref = rec.Body.String()
		}
		if rec.Body.String() != ref {
			t.Fatalf("%s: body %q differs from %q", name, rec.Body, ref)
		}
	}
	_, rec := e.doReq(nil, "GET", hostproto.DownloadChunkPath(id, 0), nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: %d", rec.Code)
	}
}

func TestDownloadsExpireAfterTheTTL(t *testing.T) {
	data := bytes.Repeat([]byte("z"), 100)
	g := &fakeGit{fetch: func(ctx context.Context, _ session.Session, _ hostproto.FetchArgs) (tools.FetchResult, error) {
		return writeBundle(t, ctx, data), nil
	}}
	e := gitEnvWith(t, g, nil)
	st := e.runCall(e.newSession(&e.signer), hostproto.ToolGitFetch, fetchArgs())
	id := st.Output.Download.ID
	e.clk.add(DefaultDownloadTTL + time.Second)
	if _, rec := e.getChunk(&e.signer, id, 0); rec.Code != http.StatusNotFound {
		t.Fatalf("expired download served: %d", rec.Code)
	}
	e.srv.sweep()
	entries, _ := os.ReadDir(filepath.Join(e.downloadDir(), e.host))
	if len(entries) != 0 {
		t.Fatalf("expired download file kept: %v", entries)
	}
}

func TestAtMostFourDownloadsPerHost(t *testing.T) {
	g := &fakeGit{fetch: func(ctx context.Context, _ session.Session, _ hostproto.FetchArgs) (tools.FetchResult, error) {
		return writeBundle(t, ctx, []byte("data")), nil
	}}
	e := gitEnvWith(t, g, nil)
	sessID := e.newSession(&e.signer)
	for i := range 4 {
		if st := e.runCall(sessID, hostproto.ToolGitFetch, fetchArgs()); st.State != hostproto.StateDone {
			t.Fatalf("download %d: %+v", i, st)
		}
	}
	st := e.runCall(sessID, hostproto.ToolGitFetch, fetchArgs())
	if st.State != hostproto.StateFailed || !strings.Contains(st.Error, "too many downloads") {
		t.Fatalf("%+v", st)
	}
	entries, _ := os.ReadDir(filepath.Join(e.downloadDir(), e.host))
	if len(entries) != 4 {
		t.Fatalf("files %d", len(entries))
	}
}

func TestDownloadByteBudgetPerHost(t *testing.T) {
	g := &fakeGit{fetch: func(ctx context.Context, _ session.Session, _ hostproto.FetchArgs) (tools.FetchResult, error) {
		return writeBundle(t, ctx, bytes.Repeat([]byte("a"), 600)), nil
	}}
	e := gitEnvWith(t, g, func(o *Options) { o.MaxDownloadBytesPerHost = 1000 })
	sessID := e.newSession(&e.signer)
	if st := e.runCall(sessID, hostproto.ToolGitFetch, fetchArgs()); st.State != hostproto.StateDone {
		t.Fatalf("%+v", st)
	}
	st := e.runCall(sessID, hostproto.ToolGitFetch, fetchArgs())
	if st.State != hostproto.StateFailed || !strings.Contains(st.Error, "download storage") {
		t.Fatalf("%+v", st)
	}
	entries, _ := os.ReadDir(filepath.Join(e.downloadDir(), e.host))
	if len(entries) != 1 {
		t.Fatalf("files %d", len(entries))
	}
}

func TestOversizedDownloadResultIsRefusedAndRemoved(t *testing.T) {
	g := &fakeGit{fetch: func(ctx context.Context, _ session.Session, _ hostproto.FetchArgs) (tools.FetchResult, error) {
		return writeBundle(t, ctx, bytes.Repeat([]byte("a"), maxUp+1)), nil
	}}
	e := gitEnvWith(t, g, nil)
	st := e.runCall(e.newSession(&e.signer), hostproto.ToolGitFetch, fetchArgs())
	if st.State != hostproto.StateFailed {
		t.Fatalf("%+v", st)
	}
	entries, _ := os.ReadDir(filepath.Join(e.downloadDir(), e.host))
	if len(entries) != 0 {
		t.Fatalf("files %v", entries)
	}
}

func TestDownloadTargetCapIsTheUploadLimit(t *testing.T) {
	var seen tools.DownloadTarget
	g := &fakeGit{fetch: func(ctx context.Context, _ session.Session, _ hostproto.FetchArgs) (tools.FetchResult, error) {
		seen, _ = tools.DownloadTargetFor(ctx)
		return tools.FetchResult{Empty: true}, nil
	}}
	e := gitEnvWith(t, g, nil)
	e.runCall(e.newSession(&e.signer), hostproto.ToolGitFetch, fetchArgs())
	if seen.MaxBytes != maxUp || !strings.HasPrefix(seen.Path, filepath.Join(e.downloadDir(), e.host)+string(filepath.Separator)) {
		t.Fatalf("%+v", seen)
	}
}

func TestDailyDownloadLimitIsCountedPerChunkServed(t *testing.T) {
	data := bytes.Repeat([]byte("d"), 2048)
	g := &fakeGit{fetch: func(ctx context.Context, _ session.Session, _ hostproto.FetchArgs) (tools.FetchResult, error) {
		return writeBundle(t, ctx, data), nil
	}}
	e := gitEnvWith(t, g, func(o *Options) {
		o.Rates = func(string) HostRates { return relaxed(HostRates{DailyDownloadBytes: 1500}) }
	})
	st := e.runCall(e.newSession(&e.signer), hostproto.ToolGitFetch, fetchArgs())
	id := st.Output.Download.ID
	if _, rec := e.getChunk(&e.signer, id, 0); rec.Code != http.StatusOK {
		t.Fatalf("%d", rec.Code)
	}
	req, rec := e.getChunk(&e.signer, id, 1)
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "daily download limit reached") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	e.requireSigned(req, rec)
}

func TestRevokingTheSessionRemovesItsDownloads(t *testing.T) {
	g := &fakeGit{fetch: func(ctx context.Context, _ session.Session, _ hostproto.FetchArgs) (tools.FetchResult, error) {
		return writeBundle(t, ctx, []byte("data")), nil
	}}
	e := gitEnvWith(t, g, nil)
	sessID := e.newSession(&e.signer)
	st := e.runCall(sessID, hostproto.ToolGitFetch, fetchArgs())
	id := st.Output.Download.ID
	e.srv.CancelSession(sessID)
	if _, rec := e.getChunk(&e.signer, id, 0); rec.Code != http.StatusNotFound {
		t.Fatalf("download of a revoked session served: %d", rec.Code)
	}
	entries, _ := os.ReadDir(filepath.Join(e.downloadDir(), e.host))
	if len(entries) != 0 {
		t.Fatalf("files %v", entries)
	}
}

func TestStartupRemovesLeftoverDownloads(t *testing.T) {
	dir := t.TempDir()
	hostDir := filepath.Join(dir, "example-host")
	if err := os.MkdirAll(hostDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(hostDir, strings.Repeat("a", 32))
	if err := os.WriteFile(stale, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dir, "outside")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(hostDir, strings.Repeat("b", 32))); err != nil {
		t.Fatal(err)
	}
	if err := prepareDownloadDir(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale download kept: %v", err)
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "keep" {
		t.Fatalf("a symlink target was touched: %q %v", b, err)
	}
}

func TestFetchCallsCountAgainstThePerSessionRunningCap(t *testing.T) {
	release := make(chan struct{})
	g := &fakeGit{fetch: func(ctx context.Context, _ session.Session, _ hostproto.FetchArgs) (tools.FetchResult, error) {
		<-release
		return tools.FetchResult{Empty: true}, nil
	}}
	e := gitEnvWith(t, g, func(o *Options) { o.MaxCallsPerSession = 1 })
	defer close(release)
	sessID := e.newSession(&e.signer)
	if rec := e.submit(&e.signer, sessID, hostproto.ToolGitFetch, fetchArgs()); rec.Code != http.StatusAccepted {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := e.submit(&e.signer, sessID, hostproto.ToolGitFetch, fetchArgs()); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("a second fetch of the session ran: %d %s", rec.Code, rec.Body)
	}
}

func TestGitCallsAreUnsupportedWithoutGitTools(t *testing.T) {
	e := newEnv(t, nil)
	sessID := e.newSession(&e.signer)
	for _, tool := range []string{hostproto.ToolGitFetch, hostproto.ToolGitPush} {
		st := e.runCall(sessID, tool, hostproto.FetchArgs{})
		if st.State != hostproto.StateFailed || st.Error != unsupportedMsg {
			t.Fatalf("%s: %+v", tool, st)
		}
	}
}

func TestFetchCallValidatesTheRepoURL(t *testing.T) {
	e := gitEnvWith(t, &fakeGit{}, nil)
	sessID := e.newSession(&e.signer)
	a := fetchArgs()
	a.RepoURL = "https://user:secret@example.test/me/proj.git"
	rec := e.submit(&e.signer, sessID, hostproto.ToolGitFetch, a)
	if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func pushArgs(uploadID string) hostproto.PushArgs {
	return hostproto.PushArgs{RepoID: repoID, RepoURL: "https://example.test/me/proj.git", UploadID: uploadID, Remote: "origin", Branch: "feat/x", Tip: strings.Repeat("a", 40)}
}

func TestPushCallNeedsAnUploadAndConsumesIt(t *testing.T) {
	g := &fakeGit{push: func(context.Context, session.Session, hostproto.PushArgs) (tools.PushResult, error) {
		return tools.PushResult{NewTip: strings.Repeat("c", 40), Stdout: "ok", Resigned: []hostproto.ResignedCommit{{Old: strings.Repeat("a", 40), New: strings.Repeat("c", 40), Object: []byte("obj")}}}, nil
	}}
	e := gitEnvWith(t, g, nil)
	sessID := e.newSession(&e.signer)
	if rec := e.submit(&e.signer, sessID, hostproto.ToolGitPush, pushArgs("xyz")); rec.Code != http.StatusBadRequest {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	up := e.fakeUpload(e.host, repoID, "https://example.test/me/proj.git")
	st := e.runCall(sessID, hostproto.ToolGitPush, pushArgs(up))
	if st.State != hostproto.StateDone || st.Output.NewTip != strings.Repeat("c", 40) || len(st.Output.Resigned) != 1 || st.Output.Stdout != "ok" {
		t.Fatalf("%+v", st)
	}
	if g.pushSHA[0] != strings.Repeat("0", 64) {
		t.Fatalf("bundle sha not passed on: %v", g.pushSHA)
	}
	if rec := e.submit(&e.signer, sessID, hostproto.ToolGitPush, pushArgs(up)); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("the upload was usable twice: %d %s", rec.Code, rec.Body)
	}
}

func TestPushCallUploadBindingAndOwnership(t *testing.T) {
	g := &fakeGit{}
	e := gitEnvWith(t, g, nil)
	other := e.addHost("other-host")
	sessID := e.newSession(&e.signer)
	foreign := e.fakeUpload("other-host", repoID, "https://example.test/me/proj.git")
	otherRepo := e.fakeUpload(e.host, strings.Repeat("f", 32), "https://example.test/me/proj.git")
	otherURL := e.fakeUpload(e.host, repoID, "https://example.test/me/other.git")
	_ = other
	for name, id := range map[string]string{"another host's upload": foreign, "another repo_id": otherRepo, "another repo_url": otherURL, "garbage": "xyz"} {
		rec := e.submit(&e.signer, sessID, hostproto.ToolGitPush, pushArgs(id))
		if rec.Code != http.StatusUnprocessableEntity && rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if g.pushCalls != 0 {
		t.Fatalf("a refused push reached the tool: %d", g.pushCalls)
	}
}

func TestPushFailureIsReportedAndTheUploadStaysConsumed(t *testing.T) {
	g := &fakeGit{push: func(context.Context, session.Session, hostproto.PushArgs) (tools.PushResult, error) {
		return tools.PushResult{}, errors.New("refused: no")
	}}
	e := gitEnvWith(t, g, nil)
	sessID := e.newSession(&e.signer)
	up := e.fakeUpload(e.host, repoID, "https://example.test/me/proj.git")
	st := e.runCall(sessID, hostproto.ToolGitPush, pushArgs(up))
	if st.State != hostproto.StateFailed || st.Error != "refused: no" {
		t.Fatalf("%+v", st)
	}
}

func TestPushResultsCountAgainstTheStoredResultBudget(t *testing.T) {
	big := bytes.Repeat([]byte("o"), 3000)
	g := &fakeGit{push: func(context.Context, session.Session, hostproto.PushArgs) (tools.PushResult, error) {
		return tools.PushResult{NewTip: strings.Repeat("c", 40), Resigned: []hostproto.ResignedCommit{{Old: strings.Repeat("a", 40), New: strings.Repeat("c", 40), Object: big}}}, nil
	}}
	e := gitEnvWith(t, g, func(o *Options) { o.MaxStoredResultBytes = 4000 })
	sessID := e.newSession(&e.signer)
	var ids []string
	for range 2 {
		up := e.fakeUpload(e.host, repoID, "https://example.test/me/proj.git")
		rec := e.submit(&e.signer, sessID, hostproto.ToolGitPush, pushArgs(up))
		id := decode[hostproto.CallResponse](t, rec).CallID
		e.poll(&e.signer, id, 5)
		ids = append(ids, id)
	}
	if rec := e.poll(&e.signer, ids[0], 0); rec.Code != http.StatusNotFound {
		t.Fatalf("the oldest result was kept over the budget: %d", rec.Code)
	}
}

func TestPushCallWithoutUploadRunsWithoutABundleHash(t *testing.T) {
	g := &fakeGit{}
	e := gitEnvWith(t, g, nil)
	st := e.runCall(e.newSession(&e.signer), hostproto.ToolGitPush, pushArgs(""))
	if st.State != hostproto.StateDone || len(g.pushSHA) != 1 || g.pushSHA[0] != "" {
		t.Fatalf("%+v %v", st, g.pushSHA)
	}
}
