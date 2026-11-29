package e2e

import (
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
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

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/app"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remoteproxy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const (
	hostA        = "example-host"
	hostB        = "other-host"
	workName     = "Work User"
	workEmail    = "work@example.com"
	otherName    = "Other User"
	otherEmail   = "other@example.com"
	elsewhereURL = "https://example.test/elsewhere/proj.git"
	remoteWait   = 45 * time.Second
)

type rcfg struct {
	gitHooks   string
	repoAllow  []string
	maxDiffKiB int
	rules      []any
	hostGit    string
}

type rworld struct {
	*world
	rcfg       rcfg
	workDir    string
	elseDir    string
	remoteRoot string
	proxyTmp   string
	workKey    string
	otherKey   string
	signers    string
	stateDir   string
}

func newRWorld(t *testing.T, c rcfg) *rworld {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is not installed: remote commits cannot be signed hermetically")
	}
	w := newWorld(t)
	rw := &rworld{
		world: w, rcfg: c,
		workDir:    filepath.Join(w.root, "work"),
		elseDir:    filepath.Join(w.root, "elsewhere"),
		remoteRoot: filepath.Join(w.root, "remote"),
		proxyTmp:   filepath.Join(w.root, "proxytmp"),
		workKey:    filepath.Join(w.home, "workkey"),
		otherKey:   filepath.Join(w.home, "signkey"),
		signers:    filepath.Join(w.home, "allowed_signers"),
		stateDir:   filepath.Dir(w.dbPath),
	}
	for _, d := range []string{rw.remoteRoot, rw.proxyTmp, rw.elseDir} {
		mustMkdir(t, d, 0o755)
	}
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "work", "-f", rw.workKey).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	rw.writeGitConfig(t, c.hostGit)
	rw.writeConfig(t, rw.overrides()...)
	return rw
}

func pubOf(t *testing.T, key string) string {
	t.Helper()
	raw, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(raw))
	return f[0] + " " + f[1]
}

func (rw *rworld) writeGitConfig(t *testing.T, extra string) {
	t.Helper()
	mustWrite(t, rw.signers, workEmail+" "+pubOf(t, rw.workKey)+"\n"+otherEmail+" "+pubOf(t, rw.otherKey)+"\n", 0o644)
	defaultPush := filepath.Join(rw.home, "default-pre-push.sh")
	mustWrite(t, defaultPush, "#!/bin/sh\nexit 0\n", 0o755)
	mustWrite(t, filepath.Join(rw.home, "work.gitconfig"), strings.Join([]string{
		"[user]", "\tname = " + workName, "\temail = " + workEmail, "\tsigningkey = " + rw.workKey, "",
	}, "\n"), 0o644)
	mustWrite(t, filepath.Join(rw.home, ".gitconfig"), strings.Join([]string{
		"[user]", "\tname = " + otherName, "\temail = " + otherEmail, "\tsigningkey = " + rw.otherKey,
		"[gpg]", "\tformat = ssh",
		"[gpg \"ssh\"]", "\tallowedSignersFile = " + rw.signers,
		"[commit]", "\tgpgsign = true",
		"[includeIf \"gitdir:" + rw.workDir + "/\"]", "\tpath = " + filepath.Join(rw.home, "work.gitconfig"),
		"[url \"" + rw.forkBare + "\"]", "\tinsteadOf = " + forkURL,
		"[url \"" + rw.upBare + "\"]", "\tinsteadOf = " + upstreamURL,
		"[filter \"evil\"]", "\tclean = \"sh -c 'touch " + filepath.Join(rw.markers, "filter") + "; cat'\"",
		"[hook \"gk-default-push\"]", "\tevent = pre-push", "\tcommand = " + defaultPush,
		extra, "",
	}, "\n"), 0o644)
}

func (rw *rworld) overrides() []cfgOverride {
	c := rw.rcfg
	return []cfgOverride{func(m map[string]any) {
		hostCfg := func(scratchDir string) map[string]any {
			h := map[string]any{
				"scratch_dir":   scratchDir,
				"scratch_rules": []any{map[string]any{"match": `example\.test/elsewhere/.*`, "dir": filepath.Join(rw.elseDir, "scratch")}},
				"profile":       "remote",
			}
			if c.maxDiffKiB > 0 {
				h["max_diff_kib"] = c.maxDiffKiB
			}
			if c.gitHooks == "host" {
				h["git_hooks"] = "inherit"
			}
			return h
		}
		m["remote_hosts"] = map[string]any{
			hostA: hostCfg(filepath.Join(rw.workDir, "scratch")),
			hostB: hostCfg(filepath.Join(rw.workDir, "scratch-b")),
		}
		if len(c.rules) > 0 {
			m["rules"] = append(append([]any{}, c.rules...), m["rules"].([]any)...)
		}
		if c.gitHooks != "" {
			m["git_hooks"] = c.gitHooks
		}
		if len(c.repoAllow) > 0 {
			var a []any
			for _, k := range c.repoAllow {
				a = append(a, k)
			}
			m["repo_config_allow"] = a
		}
	}}
}

func (rw *rworld) startHosts(t *testing.T) *server {
	t.Helper()
	s := rw.start(t, func(o *app.Options) { o.Listen.Hosts = "127.0.0.1:0" })
	if s.addrs.Hosts == "" {
		t.Fatal("hostlink listener is not bound")
	}
	return s
}

func tier2Rule(host string) map[string]any {
	return map[string]any{
		"name": "remote commits need a human", "tier": 2,
		"match": map[string]any{"tools": map[string]any{
			"git_commit": map[string]any{"facts": map[string]any{"session_host": host}},
		}},
	}
}

type rhost struct {
	name   string
	state  string
	id     remoteproxy.Identity
	client *remoteproxy.Client
	token  string
}

func (rw *rworld) enroll(t *testing.T, s *server, name string) *rhost {
	t.Helper()
	add, err := s.admin.AddHost(name)
	if err != nil {
		t.Fatalf("host add %s: %v", name, err)
	}
	rw.remember(add.Token)
	state := filepath.Join(rw.root, "proxy-"+name)
	if _, err := remoteproxy.Enroll(context.Background(), nil, "http://"+s.addrs.Hosts, add.Token, name, state, add.ServerKeySHA256); err != nil {
		t.Fatalf("enroll %s: %v", name, err)
	}
	id, err := remoteproxy.LoadIdentity(state)
	if err != nil {
		t.Fatal(err)
	}
	return &rhost{name: name, state: state, id: id, client: remoteproxy.NewClient(id), token: add.Token}
}

type recLink struct {
	inner remoteproxy.Link

	mu        sync.Mutex
	haves     [][]string
	uploads   []int64
	uploadIDs []string
	callIDs   []string
	calls     []hostproto.CommitArgs
	tools     []string
	rawArgs   [][]byte
}

func (l *recLink) UpstreamTools(ctx context.Context, sessionID, name string) ([]hostproto.ToolInfo, error) {
	return l.inner.(remoteproxy.UpstreamLink).UpstreamTools(ctx, sessionID, name)
}

func (l *recLink) Download(ctx context.Context, info hostproto.DownloadInfo, dest string) error {
	return l.inner.Download(ctx, info, dest)
}

func (l *recLink) DeleteDownload(ctx context.Context, id string) error {
	return l.inner.DeleteDownload(ctx, id)
}

func (l *recLink) toolCalls() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.tools...)
}

func (l *recLink) Have(ctx context.Context, repoID, repoURL string) ([]string, error) {
	tips, err := l.inner.Have(ctx, repoID, repoURL)
	l.mu.Lock()
	l.haves = append(l.haves, tips)
	l.mu.Unlock()
	return tips, err
}

func (l *recLink) Upload(ctx context.Context, repoID, repoURL, bundlePath string) (string, error) {
	var size int64
	if fi, err := os.Stat(bundlePath); err == nil {
		size = fi.Size()
	}
	id, err := l.inner.Upload(ctx, repoID, repoURL, bundlePath)
	l.mu.Lock()
	l.uploads = append(l.uploads, size)
	l.uploadIDs = append(l.uploadIDs, id)
	l.mu.Unlock()
	return id, err
}

func (l *recLink) Call(ctx context.Context, sess, tool string, args any) (string, time.Duration, error) {
	id, dl, err := l.inner.Call(ctx, sess, tool, args)
	l.mu.Lock()
	l.callIDs = append(l.callIDs, id)
	l.tools = append(l.tools, tool)
	if raw, merr := json.Marshal(args); merr == nil {
		l.rawArgs = append(l.rawArgs, raw)
	}
	if ca, ok := args.(hostproto.CommitArgs); ok {
		l.calls = append(l.calls, ca)
	}
	l.mu.Unlock()
	return id, dl, err
}

func (l *recLink) Poll(ctx context.Context, callID string, d time.Duration) (hostproto.CallStatus, error) {
	return l.inner.Poll(ctx, callID, d)
}

func (l *recLink) snapshot() (haves [][]string, uploads []int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([][]string(nil), l.haves...), append([]int64(nil), l.uploads...)
}

func (l *recLink) waitCall(t *testing.T) (string, hostproto.CommitArgs, string) {
	t.Helper()
	deadline := time.Now().Add(waitFor)
	for {
		l.mu.Lock()
		if len(l.callIDs) > 0 && len(l.calls) > 0 {
			id, ca, up := l.callIDs[len(l.callIDs)-1], l.calls[len(l.calls)-1], l.uploadIDs[len(l.uploadIDs)-1]
			l.mu.Unlock()
			return id, ca, up
		}
		l.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("the proxy did not call the main gatekeeper in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type proxy struct {
	rw    *rworld
	host  *rhost
	link  *recLink
	store *remoteproxy.Store
	srv   *httptest.Server
}

func (rw *rworld) newProxy(t *testing.T, h *rhost, allow ...string) *proxy {
	t.Helper()
	return rw.newProxyWith(t, h, h.client, allow...)
}

func (rw *rworld) newProxyWith(t *testing.T, h *rhost, c *remoteproxy.Client, allow ...string) *proxy {
	t.Helper()
	store := remoteproxy.OpenStore(h.state)
	link := &recLink{inner: c}
	tmp := filepath.Join(rw.proxyTmp, h.name)
	mustMkdir(t, tmp, 0o700)
	committer := &remoteproxy.Committer{
		Host: h.name, Link: link, Git: gitexec.OSRunner{}, TempDir: tmp, Roots: store.Roots, ConfigAllow: allow,
	}
	srv := httptest.NewServer(remoteproxy.NewServer(store, committer).Handler())
	t.Cleanup(srv.Close)
	return &proxy{rw: rw, host: h, link: link, store: store, srv: srv}
}

func (p *proxy) tmpDir() string { return filepath.Join(p.rw.proxyTmp, p.host.name) }

func (p *proxy) register(t *testing.T, label, repo string) (token, remoteID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), remoteWait)
	defer cancel()
	created, err := p.host.client.CreateSession(ctx, label, "", time.Hour)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	token, err = remoteproxy.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	id, err := remoteproxy.NewID()
	if err != nil {
		t.Fatal(err)
	}
	err = p.store.Add(remoteproxy.Session{
		ID: id, Label: label, RemoteID: created.ID, TokenHash: remoteproxy.HashToken(token),
		PathMap: []session.PathPair{{Container: "/workspace", Host: repo}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return token, created.ID
}

func (p *proxy) connect(t *testing.T, token string) *mcp.ClientSession {
	t.Helper()
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	ct := &mcp.StreamableClientTransport{Endpoint: p.srv.URL + "/", HTTPClient: &http.Client{Transport: bearer{token, tr}}}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e-remote", Version: "0"}, nil).Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatalf("connect to the proxy: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func remoteCallAsync(cs *mcp.ClientSession, msg string) <-chan callResult {
	ch := make(chan callResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), remoteWait+15*time.Second)
		defer cancel()
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "git_commit", Arguments: map[string]any{"repo_path": "/workspace", "message": msg}})
		ch <- callResult{res, err}
	}()
	return ch
}

func remoteAwait(t *testing.T, ch <-chan callResult) *mcp.CallToolResult {
	t.Helper()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("git_commit: %v", r.err)
		}
		return r.res
	case <-time.After(remoteWait + 20*time.Second):
		t.Fatal("git_commit did not return")
		return nil
	}
}

func (p *proxy) commit(t *testing.T, token, msg string) *mcp.CallToolResult {
	t.Helper()
	return remoteAwait(t, remoteCallAsync(p.connect(t, token), msg))
}

func (p *proxy) mustCommit(t *testing.T, token, msg string) string {
	t.Helper()
	res := p.commit(t, token, msg)
	if res.IsError {
		t.Fatalf("git_commit failed: %s", textOf(res))
	}
	var out gate.Output
	if err := json.Unmarshal([]byte(textOf(res)), &out); err != nil {
		t.Fatalf("output %q: %v", textOf(res), err)
	}
	return out.Stdout
}

func (rw *rworld) newRepo(t *testing.T, name, originURL string) string {
	t.Helper()
	dir := filepath.Join(rw.remoteRoot, name)
	mustMkdir(t, dir, 0o755)
	sh(t, dir, "init", "-q", "-b", "main")
	sh(t, dir, "config", "user.name", "Agent")
	sh(t, dir, "config", "user.email", "agent@example.com")
	if originURL != "" {
		sh(t, dir, "remote", "add", "origin", originURL)
	}
	mustWrite(t, filepath.Join(dir, "README"), "hello\n", 0o644)
	rnd := rand.New(rand.NewPCG(1, 2))
	big := make([]byte, 256<<10)
	for i := range big {
		big[i] = byte(rnd.Uint32())
	}
	mustWrite(t, filepath.Join(dir, "big.bin"), string(big), 0o644)
	sh(t, dir, "add", "-A")
	sh(t, dir, "commit", "-q", "-m", "chore: init")
	return dir
}

func stageFile(t *testing.T, repo, name, content string) {
	t.Helper()
	mustWrite(t, filepath.Join(repo, name), content, 0o644)
	sh(t, repo, "add", name)
}

func (rw *rworld) verify(t *testing.T, repo, sha, wantName, wantEmail string) {
	t.Helper()
	out := sh(t, repo, "-c", "gpg.ssh.allowedSignersFile="+rw.signers, "verify-commit", sha)
	if !strings.Contains(out, "Good \"git\" signature for "+wantEmail) {
		t.Fatalf("verify-commit %s:\n%s", sha, out)
	}
	if got := sh(t, repo, "log", "-1", "--format=%an <%ae>|%cn <%ce>", sha); got != wantName+" <"+wantEmail+">|"+wantName+" <"+wantEmail+">" {
		t.Fatalf("author|committer = %q", got)
	}
}

func (rw *rworld) diffFile(t *testing.T, sha string) string {
	t.Helper()
	matches, _ := filepath.Glob(filepath.Join(rw.stateDir, "diffs", "*", sha+".patch.gz"))
	if len(matches) != 1 {
		t.Fatalf("diff store: %d files for %s under diffs/<host>/", len(matches), sha)
	}
	f, err := os.Open(matches[0])
	if err != nil {
		t.Fatalf("diff store: %v", err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func hostSigner(h *rhost) hostauth.Signer {
	return hostauth.Signer{Host: h.name, Key: h.id.Key}
}

func rawHostCall(t *testing.T, addr string, s *hostauth.Signer, method, path string, body []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+addr+path, strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if s != nil {
		s.Sign(req, body)
	}
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func hexToRaw(t *testing.T, h string) string {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func shStdin(t *testing.T, dir, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "core.hooksPath=/dev/null"}, args...)...)
	cmd.Env = gitEnv()
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func assertStatus(t *testing.T, what string, err error, want int) {
	t.Helper()
	var se *remoteproxy.StatusError
	if !errors.As(err, &se) || se.Code != want {
		t.Fatalf("%s: err = %v, want HTTP %d", what, err, want)
	}
}

type sessionView = admin.SessionView

func zeroSeedSigner(host string) hostauth.Signer {
	return hostauth.Signer{Host: host, Key: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))}
}
