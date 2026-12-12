package remoteproxy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

const (
	testHost   = "example-host"
	testUpload = "0123456789abcdef0123456789abcdef"
)

type fakeUpload struct {
	chunks map[int][]byte
	repoID string
}

type fakeHost struct {
	t        *testing.T
	srv      *httptest.Server
	pub      ed25519.PublicKey
	verifier *hostauth.Verifier

	mu          sync.Mutex
	counts      map[string]int
	authFailed  int
	tips        []string
	uploads     map[string]*fakeUpload
	committed   map[string]hostproto.UploadCommit
	lastArgs    hostproto.CommitArgs
	lastSession string
	runningN    int
	polls       int
	failWith    string
	statusFor   map[string][]int
	buildCommit func(args hostproto.CommitArgs) ([]byte, error)
	bundle      []byte

	haveURL, uploadURL string
	sessionReq         hostproto.SessionRequest
	maxTTL             time.Duration
	deadlineSeconds    int
	commitDelay        time.Duration
	errorBody          string

	upstreamInfos []hostproto.UpstreamInfo
	upstreamTools map[string][]hostproto.ToolInfo
	toolsGets     int
	reqs          map[string]hostproto.CallRequest
	callOrder     []hostproto.CallRequest
	handle        func(hostproto.CallRequest) hostproto.CallStatus
	rawTools      map[string]string
	toolsDown     atomic.Bool

	downloads  map[string][]byte
	dlChunk    int
	dlMangle   func(n int, part []byte) []byte
	dlHash     func(n int, hash string) string
	dlNoHash   bool
	dlUnsigned bool
	deleted    []string
}

const testDownload = "fedcba9876543210fedcba9876543210"

func (f *fakeHost) serveDownload(data []byte, chunk int) hostproto.DownloadInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.downloads == nil {
		f.downloads = map[string][]byte{}
	}
	f.downloads[testDownload] = data
	f.dlChunk = chunk
	if chunk <= 0 {
		chunk = hostproto.ChunkSize
	}
	sum := sha256.Sum256(data)
	return hostproto.DownloadInfo{
		ID: testDownload, Size: int64(len(data)), Chunks: (len(data) + chunk - 1) / chunk, SHA256: hex.EncodeToString(sum[:]),
	}
}

func newFakeHost(t *testing.T, pub ed25519.PublicKey) *fakeHost {
	t.Helper()
	f := &fakeHost{
		t: t, pub: pub, counts: map[string]int{}, uploads: map[string]*fakeUpload{},
		committed: map[string]hostproto.UploadCommit{}, statusFor: map[string][]int{},
		upstreamTools: map[string][]hostproto.ToolInfo{}, reqs: map[string]hostproto.CallRequest{}, rawTools: map[string]string{},
	}
	f.verifier = &hostauth.Verifier{Lookup: func(host string) (ed25519.PublicKey, bool, bool) {
		return pub, true, host == testHost
	}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeHost) count(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.counts[key]
}

func (f *fakeHost) forced(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	codes := f.statusFor[key]
	if len(codes) == 0 {
		return 0
	}
	f.statusFor[key] = codes[1:]
	return codes[0]
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (f *fakeHost) serve(w http.ResponseWriter, r *http.Request) {
	rec := httptest.NewRecorder()
	f.serveInner(rec, r)
	h := w.Header()
	maps.Copy(h, rec.Header())
	body := rec.Body.Bytes()
	if rec.Header().Get("X-Test-Unauthed") == "" && !transient(rec.Code) {
		signHash := hostauth.BodyHash(body)
		if sh := rec.Header().Get("X-Test-Sig-Hash"); sh != "" {
			signHash = sh
		}
		h.Set(hostauth.HeaderRespSig, hostauth.SignResponse(testServerPriv, r, rec.Code, signHash))
	}
	h.Del("X-Test-Unauthed")
	h.Del("X-Test-Sig-Hash")
	w.WriteHeader(rec.Code)
	_, _ = w.Write(body)
}

func (f *fakeHost) serveInner(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if _, err := f.verifier.Verify(r, body); err != nil {
		f.mu.Lock()
		f.authFailed++
		f.mu.Unlock()
		w.Header().Set("X-Test-Unauthed", "1")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	path := r.URL.Path
	var key string
	switch {
	case r.Method == http.MethodPost && path == hostproto.PathSessions:
		key = "create-session"
	case r.Method == http.MethodDelete && strings.HasPrefix(path, hostproto.PathSessions+"/"):
		key = "delete-session"
	case r.Method == http.MethodGet && strings.HasSuffix(path, "/have"):
		key = "have"
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/uploads"):
		key = "upload-create"
	case r.Method == http.MethodPut && strings.Contains(path, "/chunks/"):
		key = "chunk"
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/commit"):
		key = "upload-commit"
	case r.Method == http.MethodGet && strings.HasSuffix(path, "/tools") && strings.Contains(path, "/upstreams/"):
		key = "upstream-tools"
	case r.Method == http.MethodGet && strings.HasSuffix(path, "/upstreams"):
		key = "upstreams"
	case r.Method == http.MethodPost && path == hostproto.PathCalls:
		key = "call"
	case r.Method == http.MethodGet && strings.HasPrefix(path, hostproto.Base+"/downloads/"):
		key = "download"
	case r.Method == http.MethodDelete && strings.HasPrefix(path, hostproto.Base+"/downloads/"):
		key = "delete-download"
	case r.Method == http.MethodGet && strings.HasPrefix(path, hostproto.PathCalls+"/"):
		key = "poll"
	default:
		http.NotFound(w, r)
		return
	}
	f.mu.Lock()
	f.counts[key]++
	f.mu.Unlock()
	if code := f.forced(key); code != 0 {
		if f.errorBody != "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			if err := json.NewEncoder(w).Encode(map[string]string{"error": f.errorBody}); err != nil {
				f.t.Error(err)
			}
			return
		}
		http.Error(w, "forced", code)
		return
	}
	switch key {
	case "create-session":
		var req hostproto.SessionRequest
		_ = json.Unmarshal(body, &req)
		resp := hostproto.SessionResponse{ID: "rs-1"}
		f.mu.Lock()
		f.sessionReq = req
		if req.ExpiresInSeconds > 0 {
			d := time.Duration(req.ExpiresInSeconds) * time.Second
			if f.maxTTL > 0 && d > f.maxTTL {
				d = f.maxTTL
			}
			at := time.Now().Add(d)
			resp.ExpiresAt = &at
		}
		f.mu.Unlock()
		writeJSON(w, resp)
	case "delete-session":
		w.WriteHeader(http.StatusNoContent)
	case "delete-download":
		f.mu.Lock()
		f.deleted = append(f.deleted, path)
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case "have":
		f.mu.Lock()
		f.haveURL = r.URL.Query().Get("repo_url")
		f.mu.Unlock()
		writeJSON(w, hostproto.HaveResponse{Tips: f.tips})
	case "upload-create":
		repoID := strings.Split(path, "/")[4]
		f.mu.Lock()
		f.uploadURL = r.URL.Query().Get("repo_url")
		f.uploads[testUpload] = &fakeUpload{chunks: map[int][]byte{}, repoID: repoID}
		f.mu.Unlock()
		writeJSON(w, hostproto.UploadCreateResponse{UploadID: testUpload})
	case "chunk":
		parts := strings.Split(path, "/")
		n, _ := strconv.Atoi(parts[len(parts)-1])
		f.mu.Lock()
		f.uploads[parts[len(parts)-3]].chunks[n] = body
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case "upload-commit":
		var uc hostproto.UploadCommit
		if json.Unmarshal(body, &uc) != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		id := strings.Split(path, "/")[4]
		time.Sleep(f.commitDelay)
		f.mu.Lock()
		defer f.mu.Unlock()
		up := f.uploads[id]
		var all []byte
		for i := range uc.Chunks {
			c, ok := up.chunks[i]
			if !ok {
				http.Error(w, "missing chunk", http.StatusBadRequest)
				return
			}
			all = append(all, c...)
		}
		sum := sha256.Sum256(all)
		if hex.EncodeToString(sum[:]) != uc.SHA256 {
			http.Error(w, "sha mismatch", http.StatusBadRequest)
			return
		}
		f.committed[id] = uc
		f.bundle = all
		w.WriteHeader(http.StatusNoContent)
	case "upstreams":
		writeJSON(w, hostproto.UpstreamsResponse{Upstreams: f.upstreamInfos})
	case "upstream-tools":
		if f.toolsDown.Load() {
			http.Error(w, "down", 530)
			return
		}
		parts := strings.Split(path, "/")
		name := parts[len(parts)-2]
		f.mu.Lock()
		f.toolsGets++
		tools, ok := f.upstreamTools[name]
		raw, rawOK := f.rawTools[name]
		f.mu.Unlock()
		switch {
		case rawOK:
			w.Header().Set("Content-Type", "application/json")
			if _, err := w.Write([]byte(raw)); err != nil {
				f.t.Error(err)
			}
		case ok:
			writeJSON(w, hostproto.ToolsResponse{Tools: tools})
		default:
			http.NotFound(w, r)
		}
	case "call":
		var cr hostproto.CallRequest
		if json.Unmarshal(body, &cr) != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		if cr.Tool != "git_commit" {
			f.mu.Lock()
			id := "x-" + strconv.Itoa(len(f.callOrder)+1)
			f.reqs[id] = cr
			f.callOrder = append(f.callOrder, cr)
			f.mu.Unlock()
			writeJSON(w, hostproto.CallResponse{CallID: id, DeadlineSeconds: f.deadlineSeconds})
			return
		}
		var args hostproto.CommitArgs
		if json.Unmarshal(cr.Args, &args) != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.lastArgs, f.lastSession = args, cr.Session
		f.mu.Unlock()
		writeJSON(w, hostproto.CallResponse{CallID: "call-1", DeadlineSeconds: f.deadlineSeconds})
	case "download":
		parts := strings.Split(path, "/")
		n, _ := strconv.Atoi(parts[len(parts)-1])
		f.mu.Lock()
		data, ok := f.downloads[parts[len(parts)-3]]
		chunk := f.dlChunk
		f.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		if chunk <= 0 {
			chunk = hostproto.ChunkSize
		}
		lo := min(n*chunk, len(data))
		hi := min(lo+chunk, len(data))
		part := data[lo:hi]
		signedHash := hostauth.BodyHash(part)
		if f.dlMangle != nil {
			part = f.dlMangle(n, part)
		}
		if f.dlHash != nil {
			signedHash = f.dlHash(n, signedHash)
		}
		if !f.dlNoHash {
			w.Header().Set(hostauth.HeaderBodySHA256, signedHash)
			w.Header().Set("X-Test-Sig-Hash", signedHash)
		}
		if f.dlUnsigned {
			w.Header().Set("X-Test-Unauthed", "1")
		}
		if _, err := w.Write(part); err != nil {
			f.t.Error(err)
		}
	case "poll":
		id := path[strings.LastIndex(path, "/")+1:]
		f.mu.Lock()
		cr, generic := f.reqs[id]
		handle := f.handle
		f.mu.Unlock()
		if generic {
			st := hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{}}
			if handle != nil {
				st = handle(cr)
			}
			writeJSON(w, st)
			return
		}
		f.mu.Lock()
		f.polls++
		running := f.polls <= f.runningN
		failWith := f.failWith
		args := f.lastArgs
		f.mu.Unlock()
		switch {
		case running:
			writeJSON(w, hostproto.CallStatus{State: hostproto.StateRunning})
		case failWith != "":
			writeJSON(w, hostproto.CallStatus{State: hostproto.StateFailed, Error: failWith})
		default:
			obj, err := f.buildCommit(args)
			if err != nil {
				f.t.Errorf("build commit: %v", err)
				http.Error(w, "x", http.StatusInternalServerError)
				return
			}
			writeJSON(w, hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{CommitObject: obj}})
		}
	}
}

func gitCommitObject(t *testing.T, repo string, args hostproto.CommitArgs) ([]byte, error) {
	t.Helper()
	argv := []string{"-C", repo, "commit-tree", "-m", args.Message}
	if args.Base != "" {
		argv = append(argv, "-p", args.Base)
	}
	cmd := exec.Command("git", append(argv, args.Tree)...)
	cmd.Env = append(cleanEnv(), "GIT_AUTHOR_NAME=Main", "GIT_AUTHOR_EMAIL=main@example.com",
		"GIT_COMMITTER_NAME=Main", "GIT_COMMITTER_EMAIL=main@example.com", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	obj := exec.Command("git", "-C", repo, "cat-file", "commit", strings.TrimSpace(string(out)))
	obj.Env = cleanEnv()
	raw, err := obj.Output()
	if err != nil {
		return nil, err
	}
	return withFakeSignature(raw), nil
}

func withFakeSignature(obj []byte) []byte {
	header, rest, _ := strings.Cut(string(obj), "\n\n")
	return []byte(header + "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n fake\n -----END PGP SIGNATURE-----\n\n" + rest)
}

func cleanEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			out = append(out, kv)
		}
	}
	return out
}
