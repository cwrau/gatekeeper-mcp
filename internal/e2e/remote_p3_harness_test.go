package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remotegit"
	"github.com/cwrau/gatekeeper-mcp/internal/remoteproxy"
)

const (
	p3ResignCapText   = "main gatekeeper: rejected: too many commits to re-sign in one push"
	p3TipText         = "main gatekeeper: rejected: tip is not available: upload it first"
	p3DiffTooLarge    = "main gatekeeper: rejected: the change is too large to record and sign"
	p3TooManyCommits  = "main gatekeeper: rejected: too many commits in the pushed range"
	p3AdoptText       = "main gatekeeper returned re-signed commits that failed verification; the push may have happened, the local branch is unchanged"
	p3BadPushText     = "main gatekeeper returned an invalid push result; the push may have happened, check the remote branch"
	p3UpToDate        = "Already up to date."
	p3DailyDownload   = "main gatekeeper: daily download limit reached"
	p3UnknownDownload = "unknown download"
	p3AgentName       = "Agent Author"
	p3AgentEmail      = "agent.author@example.com"
)

type p3Opts struct {
	rcfg          rcfg
	over          []cfgOverride
	mitm          bool
	verifySigners bool
	allow         []string
}

type p3w struct {
	*rworld
	s       *server
	h       *rhost
	p       *fixProxy
	m       *p3mitm
	repo    string
	token   string
	remote  string
	cs      *mcp.ClientSession
	baseSHA string
}

func newP3(t *testing.T, o p3Opts) *p3w {
	t.Helper()
	rw := newRWorld(t, o.rcfg)
	if len(o.over) > 0 {
		rw.reconfigure(t, o.over...)
	}
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	w := &p3w{rworld: rw, s: s, h: h}
	opts := fixProxyOpts{allow: o.allow}
	if o.verifySigners {
		opts.verify = remotegit.Verifier{SSHAllowedSigners: rw.signers}
	}
	if o.mitm {
		w.m = newP3Mitm(t, s.addrs.Hosts, rw.serverKey(t))
		opts.client = w.m.client(h)
	}
	w.p = rw.newFixProxy(t, h, opts)
	w.repo = rw.newRepo(t, "proj", forkURL)
	sh(t, w.repo, "push", "-q", rw.forkBare, "main:main")
	w.baseSHA = sh(t, w.repo, "rev-parse", "HEAD")
	w.token, w.remote = w.p.register(t, "lab", w.repo)
	w.cs = w.p.connect(t, w.token)
	return w
}

func (w *p3w) push(t *testing.T, branch string) *mcp.CallToolResult {
	t.Helper()
	return toolDo(t, w.cs, "git_push", map[string]any{"repo_path": "/workspace", "remote": "origin", "branch": branch})
}

func (w *p3w) pushForce(t *testing.T, branch string) *mcp.CallToolResult {
	t.Helper()
	return toolDo(t, w.cs, "git_push", map[string]any{"repo_path": "/workspace", "remote": "origin", "branch": branch, "force": true})
}

func (w *p3w) pushAsync(branch string, force bool) <-chan callResult {
	return toolAsync(w.cs, "git_push", map[string]any{"repo_path": "/workspace", "remote": "origin", "branch": branch, "force": force})
}

func (w *p3w) rawCommit(t *testing.T, tree string, parents []string, author, committer string, msg []byte) string {
	t.Helper()
	var b bytes.Buffer
	b.WriteString("tree " + tree + "\n")
	for _, p := range parents {
		b.WriteString("parent " + p + "\n")
	}
	b.WriteString("author " + author + "\ncommitter " + committer + "\n\n")
	b.Write(msg)
	return shStdin(t, w.repo, b.String(), "hash-object", "-t", "commit", "-w", "--literally", "--stdin")
}

func (w *p3w) setBranch(t *testing.T, branch, sha string) {
	t.Helper()
	sh(t, w.repo, "update-ref", "refs/heads/"+branch, sha)
}

func (w *p3w) hostPushCall(t *testing.T, h *rhost, sessionID string, args hostproto.PushArgs) (hostproto.CallStatus, error) {
	t.Helper()
	ctx, cancel := contextWithRemoteWait()
	defer cancel()
	callID, dl, err := h.client.Call(ctx, sessionID, hostproto.ToolGitPush, args)
	if err != nil {
		return hostproto.CallStatus{}, err
	}
	return h.client.Poll(ctx, callID, dl)
}

func (w *p3w) hostFetchCall(t *testing.T, h *rhost, sessionID string, args hostproto.FetchArgs) (hostproto.CallStatus, error) {
	t.Helper()
	ctx, cancel := contextWithRemoteWait()
	defer cancel()
	callID, dl, err := h.client.Call(ctx, sessionID, hostproto.ToolGitFetch, args)
	if err != nil {
		return hostproto.CallStatus{}, err
	}
	return h.client.Poll(ctx, callID, dl)
}

func (w *p3w) repoID() string { return remoteproxy.RepoID(w.commonDir(), hostA) }

func (w *p3w) commonDir() string {
	dir, err := filepath.EvalSymlinks(filepath.Join(w.repo, ".git"))
	if err != nil {
		return filepath.Join(w.repo, ".git")
	}
	return dir
}

func (w *p3w) fetch(t *testing.T) *mcp.CallToolResult {
	t.Helper()
	return toolDo(t, w.cs, "git_fetch", map[string]any{"repo_path": "/workspace", "remote": "origin"})
}

func (w *p3w) mustPush(t *testing.T, branch string) string {
	t.Helper()
	res := w.push(t, branch)
	if res.IsError {
		t.Fatalf("git_push %s failed: %s", branch, textOf(res))
	}
	return stdoutOf(t, res)
}

func (w *p3w) mustFetch(t *testing.T) string {
	t.Helper()
	res := w.fetch(t)
	if res.IsError {
		t.Fatalf("git_fetch failed: %s", textOf(res))
	}
	return stdoutOf(t, res)
}

func stdoutOf(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	var out struct {
		ExitCode int    `json:"exit_code"`
		Stdout   string `json:"stdout"`
		Stderr   string `json:"stderr"`
	}
	if err := json.Unmarshal([]byte(textOf(res)), &out); err != nil {
		t.Fatalf("tool output %q: %v", textOf(res), err)
	}
	if out.ExitCode != 0 || out.Stderr != "" {
		t.Fatalf("tool output = %+v", out)
	}
	return out.Stdout
}

func (w *p3w) switchBranch(t *testing.T, branch string) {
	t.Helper()
	sh(t, w.repo, "switch", "-q", "-C", branch, w.baseSHA)
}

type plainCommit struct {
	sha, name, email, date, msg, tree string
}

func (w *p3w) plain(t *testing.T, file, content, msg, name, email, date string) plainCommit {
	t.Helper()
	mustWrite(t, filepath.Join(w.repo, file), content, 0o644)
	sh(t, w.repo, "add", file)
	sh(t, w.repo, "commit", "-q", "--no-gpg-sign", "-m", msg, "--author", name+" <"+email+">", "--date", date)
	return w.describe(t, w.repo, "HEAD")
}

func (w *p3w) describe(t *testing.T, repo, rev string) plainCommit {
	t.Helper()
	f := strings.Split(sh(t, repo, "log", "-1", "--format=%H%x00%an%x00%ae%x00%aI%x00%s%x00%T", rev), "\x00")
	return plainCommit{sha: f[0], name: f[1], email: f[2], date: f[3], msg: f[4], tree: f[5]}
}

func (w *p3w) plainN(t *testing.T, n int, prefix string) []plainCommit {
	t.Helper()
	var out []plainCommit
	for i := range n {
		out = append(out, w.plain(t, fmt.Sprintf("%s%d.txt", prefix, i), fmt.Sprintf("%s %d\n", prefix, i), fmt.Sprintf("feat: %s %d", prefix, i),
			p3AgentName, p3AgentEmail, fmt.Sprintf("2024-03-%02dT10:%02d:00+01:00", i%27+1, i%60)))
	}
	return out
}

func (w *p3w) bareRefs(t *testing.T) string {
	t.Helper()
	return sh(t, w.forkBare, "for-each-ref", "--format=%(refname) %(objectname)")
}

func (w *p3w) bareRange(t *testing.T, branch string) []string {
	t.Helper()
	out := sh(t, w.forkBare, "rev-list", "--reverse", w.baseSHA+".."+branch)
	if out == "" {
		return nil
	}
	return strings.Split(out, "\n")
}

func (w *p3w) objectCount(t *testing.T, repo string) string {
	t.Helper()
	return sh(t, repo, "count-objects", "-v")
}

func (w *p3w) fullState(t *testing.T) string {
	t.Helper()
	return w.refs(t, w.repo) + "\n--\n" + w.objectCount(t, w.repo) + "\n--\n" + sh(t, w.repo, "rev-parse", "HEAD")
}

func (w *p3w) goodSignature(t *testing.T, repo, sha string) {
	t.Helper()
	out := sh(t, repo, "-c", "gpg.ssh.allowedSignersFile="+w.signers, "verify-commit", sha)
	if !strings.Contains(out, "Good \"git\" signature for "+workEmail) {
		t.Fatalf("verify-commit %s:\n%s", sha, out)
	}
}

func (w *p3w) committerOf(t *testing.T, repo, sha string) string {
	t.Helper()
	return sh(t, repo, "log", "-1", "--format=%cn <%ce>", sha)
}

func (w *p3w) assertResigned(t *testing.T, orig []plainCommit, newShas []string) {
	t.Helper()
	if len(orig) != len(newShas) {
		t.Fatalf("%d new commits on the remote, want %d", len(newShas), len(orig))
	}
	for i, o := range orig {
		n := w.describe(t, w.forkBare, newShas[i])
		if n.sha == o.sha {
			t.Fatalf("commit %d was pushed unchanged", i)
		}
		if n.tree != o.tree || n.name != o.name || n.email != o.email || n.date != o.date || n.msg != o.msg {
			t.Fatalf("commit %d changed beyond the signature: orig %+v new %+v", i, o, n)
		}
		w.goodSignature(t, w.forkBare, n.sha)
		if got := w.committerOf(t, w.forkBare, n.sha); got != workName+" <"+workEmail+">" {
			t.Fatalf("commit %d committer = %q", i, got)
		}
		wantParent := w.baseSHA
		if i > 0 {
			wantParent = newShas[i-1]
		}
		if parents := sh(t, w.forkBare, "rev-list", "--parents", "-n1", n.sha); parents != n.sha+" "+wantParent {
			t.Fatalf("commit %d parents = %q, want %s", i, parents, wantParent)
		}
	}
}

func (w *p3w) pushRecords(t *testing.T) []audit.Record {
	t.Helper()
	return w.auditFor(t, w.remote, "git_push")
}

func (w *p3w) failedExact(t *testing.T, res *mcp.CallToolResult, want string) {
	t.Helper()
	w.failedWith(t, res, want)
}

func (w *p3w) failedContaining(t *testing.T, res *mcp.CallToolResult, want string) string {
	t.Helper()
	text := textOf(res)
	if !res.IsError || !strings.Contains(text, want) {
		t.Fatalf("want an error containing %q, got IsError=%v %q", want, res.IsError, text)
	}
	w.assertPathFree(t, text)
	return text
}

func (w *p3w) uploads() int {
	_, uploads := w.p.link.snapshot()
	return len(uploads)
}

func (w *p3w) toolCount(tool string) int {
	n := 0
	for _, c := range w.p.link.toolCalls() {
		if c == tool {
			n++
		}
	}
	return n
}

func contextWithRemoteWait() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), remoteWait)
}

func newP3Config(t *testing.T, failure string) (rcfg, string) {
	t.Helper()
	dir := resolvedTemp(t)
	marker := filepath.Join(dir, "prepush.marker")
	script := filepath.Join(dir, "hook-prepush")
	body := "#!/bin/sh\n{\n echo \"remote=$1\"\n git for-each-ref --format='%(refname) %(objectname)' refs/remotes\n cat\n} >> " + marker + "\n"
	if failure != "" {
		body += "printf '%s\\n' '" + failure + "' >&2\nexit 1\n"
	} else {
		body += "exit 0\n"
	}
	mustWrite(t, script, body, 0o755)
	return rcfg{gitHooks: "host", hostGit: "[hook \"e2e\"]\n\tevent = pre-push\n\tcommand = " + script}, marker
}

type p3Rewrite func(r *http.Request, status int, body []byte) (int, []byte)

type p3mitm struct {
	target string
	srv    *httptest.Server
	real   ed25519.PrivateKey

	mu      sync.Mutex
	match   func(*http.Request) bool
	rewrite p3Rewrite
	resign  bool
	strip   bool
	hdrFix  bool
	matched int
	chunks  [][]byte
	gate    chan struct{}
	reached chan struct{}
}

func (m *p3mitm) hold() (reached <-chan struct{}, release func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gate = make(chan struct{})
	m.reached = make(chan struct{}, 8)
	g := m.gate
	return m.reached, func() { close(g) }
}

func (m *p3mitm) chunkSizes() []int {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []int
	for _, c := range m.chunks {
		out = append(out, len(c))
	}
	return out
}

func (m *p3mitm) resetChunks() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.chunks = nil
}

func newP3Mitm(t *testing.T, target string, real ed25519.PrivateKey) *p3mitm {
	t.Helper()
	m := &p3mitm{target: target, real: real}
	m.srv = httptest.NewServer(m)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *p3mitm) arm(match func(*http.Request) bool, rewrite p3Rewrite, resign, strip bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.match, m.rewrite, m.resign, m.strip, m.hdrFix, m.matched = match, rewrite, resign, strip, false, 0
}

func (m *p3mitm) armChunkHash(match func(*http.Request) bool, rewrite p3Rewrite) {
	m.arm(match, rewrite, false, false)
	m.mu.Lock()
	m.hdrFix = true
	m.mu.Unlock()
}

func (m *p3mitm) disarm() { m.arm(nil, nil, false, false) }

func (m *p3mitm) hits() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.matched
}

func (m *p3mitm) client(h *rhost) *remoteproxy.Client {
	id := h.id
	id.URL = m.srv.URL
	c := remoteproxy.NewClient(id)
	c.RetryBase = 5 * time.Millisecond
	c.RetryMax = 10 * time.Millisecond
	c.PollWait = time.Second
	return c
}

func (m *p3mitm) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	m.mu.Lock()
	match, rewrite, resign, strip, hdrFix := m.match, m.rewrite, m.resign, m.strip, m.hdrFix
	hit := match != nil && match(r)
	if hit {
		m.matched++
	}
	gate, reached := m.gate, m.reached
	m.mu.Unlock()
	if hit && gate != nil {
		select {
		case reached <- struct{}{}:
		default:
		}
		select {
		case <-gate:
		case <-r.Context().Done():
			w.WriteHeader(http.StatusBadGateway)
			return
		}
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, "http://"+m.target+r.URL.RequestURI(), bytes.NewReader(body))
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	req.Header = r.Header.Clone()
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	status, hdr := resp.StatusCode, resp.Header.Clone()
	if hit {
		if isChunkGet(r) && status == http.StatusOK {
			m.mu.Lock()
			m.chunks = append(m.chunks, append([]byte(nil), data...))
			m.mu.Unlock()
		}
		if rewrite != nil {
			status, data = rewrite(r, status, data)
		}
		switch {
		case strip:
			hdr.Del(hostauth.HeaderRespSig)
			hdr.Del(hostauth.HeaderBodySHA256)
		case resign:
			hdr.Set(hostauth.HeaderRespSig, hostauth.SignResponse(m.real, r, status, hostauth.BodyHash(data)))
		case hdrFix:
			sum := sha256.Sum256(data)
			hdr.Set(hostauth.HeaderBodySHA256, hex.EncodeToString(sum[:]))
		}
	}
	writeResp(w, status, hdr, data)
}

func isChunkGet(r *http.Request) bool {
	return r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/downloads/")
}

func isCallPost(r *http.Request) bool {
	return r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/calls")
}

func isPollGet(r *http.Request) bool {
	return r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/calls/")
}

func mapStatus(body []byte, fn func(st *hostproto.CallStatus)) []byte {
	var st hostproto.CallStatus
	if err := json.Unmarshal(body, &st); err != nil || st.State != hostproto.StateDone || st.Output == nil {
		return body
	}
	fn(&st)
	out, err := json.Marshal(st)
	if err != nil {
		return body
	}
	return out
}

func flipLast(b []byte) []byte {
	out := append([]byte(nil), b...)
	if len(out) > 0 {
		out[len(out)-1] ^= 0xff
	}
	return out
}

func (w *p3w) scanNoLaptopPaths(t *testing.T, what, text string) {
	t.Helper()
	for _, p := range []string{w.root, w.home, os.TempDir(), w.forkBare, w.upBare, w.stateDir, w.workDir} {
		if p != "" && strings.Contains(text, p) {
			t.Fatalf("%s leaks the laptop path %q: %q", what, p, text)
		}
	}
}

func (w *p3w) stateDirDiffs() string { return filepath.Join(w.stateDir, "diffs", hostA) }

func (w *p3w) scratchWorktreeFiles(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, id := range scratchRepoDirs(t, w.hostScratchDir(hostA)) {
		dir := filepath.Join(w.hostScratchDir(hostA), id)
		for _, n := range dirEntries(t, dir) {
			if n != ".git" {
				out = append(out, filepath.Join(id, n))
			}
		}
	}
	return out
}

func (w *p3w) downloadsDir() string {
	return filepath.Join(w.stateDir, "hostlink", "downloads")
}

func (w *p3w) gitOut(t *testing.T, repo string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	cmd.Env = gitEnv()
	out, _ := cmd.CombinedOutput()
	return strings.TrimSpace(string(out))
}
