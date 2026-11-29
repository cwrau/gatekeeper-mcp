package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/cli"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/remotegit"
	"github.com/cwrau/gatekeeper-mcp/internal/remoteproxy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const (
	unverifiedText = "main gatekeeper response could not be verified"
	quotaText      = "main gatekeeper: host storage quota exceeded"
	dailyText      = "main gatekeeper: daily upload limit reached"
	noIdentityText = "no identity is configured for this repository"
	hostRateText   = "rate limit exceeded for this host"
)

func withHost(host string, kv map[string]any) cfgOverride {
	return func(m map[string]any) {
		h := m["remote_hosts"].(map[string]any)[host].(map[string]any)
		for k, v := range kv {
			if v == nil {
				delete(h, k)
				continue
			}
			h[k] = v
		}
	}
}

func withRules(rules ...any) cfgOverride {
	return func(m map[string]any) {
		m["rules"] = append(append([]any{}, rules...), m["rules"].([]any)...)
	}
}

func namedTier2Rule(name, host string) map[string]any {
	r := tier2Rule(host)
	r["name"] = name
	return r
}

func randomText(seed uint64, n int) string {
	rnd := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	raw := make([]byte, n*3/4+3)
	for i := range raw {
		raw[i] = byte(rnd.Uint32())
	}
	enc := base64.StdEncoding.EncodeToString(raw)
	var sb strings.Builder
	for len(enc) > 76 {
		sb.WriteString(enc[:76])
		sb.WriteByte('\n')
		enc = enc[76:]
	}
	sb.WriteString(enc)
	sb.WriteByte('\n')
	return sb.String()
}

func treeBytes(t *testing.T, dir string) int64 {
	t.Helper()
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

func filesUnder(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			out = append(out, p)
		}
		return nil
	})
	return out
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type sumLink struct {
	*recLink
	smu  sync.Mutex
	sums []string
}

func (l *sumLink) Upload(ctx context.Context, repoID, repoURL, bundlePath string) (string, error) {
	b, err := os.ReadFile(bundlePath)
	if err == nil {
		sum := sha256.Sum256(b)
		l.smu.Lock()
		l.sums = append(l.sums, hex.EncodeToString(sum[:]))
		l.smu.Unlock()
	}
	return l.recLink.Upload(ctx, repoID, repoURL, bundlePath)
}

func (l *sumLink) bundleSums() []string {
	l.smu.Lock()
	defer l.smu.Unlock()
	return append([]string(nil), l.sums...)
}

type fixProxy struct {
	*proxy
	sums *sumLink
}

type fixProxyOpts struct {
	client *remoteproxy.Client
	verify remotegit.Verifier
	allow  []string
}

func (rw *rworld) newFixProxy(t *testing.T, h *rhost, o fixProxyOpts) *fixProxy {
	t.Helper()
	c := o.client
	if c == nil {
		c = h.client
	}
	store := remoteproxy.OpenStore(h.state)
	rec := &recLink{inner: c}
	link := &sumLink{recLink: rec}
	tmp := filepath.Join(rw.proxyTmp, h.name)
	mustMkdir(t, tmp, 0o700)
	committer := &remoteproxy.Committer{
		Host: h.name, Link: link, Git: gitexec.OSRunner{}, TempDir: tmp, Roots: store.Roots,
		ConfigAllow: o.allow, Verify: o.verify,
	}
	srv := httptest.NewServer(remoteproxy.NewServer(store, committer).Handler())
	t.Cleanup(srv.Close)
	return &fixProxy{proxy: &proxy{rw: rw, host: h, link: rec, store: store, srv: srv}, sums: link}
}

func (p *proxy) registerRepos(t *testing.T, label string, repos map[string]string, upstreams ...string) (token, remoteID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), remoteWait)
	defer cancel()
	created, err := p.host.client.CreateSession(ctx, label, "", time.Hour, upstreams...)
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
	var pm []session.PathPair
	for container, hostPath := range repos {
		pm = append(pm, session.PathPair{Container: container, Host: hostPath})
	}
	err = p.store.Add(remoteproxy.Session{
		ID: id, Label: label, RemoteID: created.ID, TokenHash: remoteproxy.HashToken(token),
		PathMap: pm, Upstreams: upstreams,
	})
	if err != nil {
		t.Fatal(err)
	}
	return token, created.ID
}

func commitInAsync(cs *mcp.ClientSession, repoPath, msg string) <-chan callResult {
	ch := make(chan callResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), remoteWait+15*time.Second)
		defer cancel()
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "git_commit", Arguments: map[string]any{"repo_path": repoPath, "message": msg}})
		ch <- callResult{res, err}
	}()
	return ch
}

func commitIn(t *testing.T, cs *mcp.ClientSession, repoPath, msg string) *mcp.CallToolResult {
	t.Helper()
	return remoteAwait(t, commitInAsync(cs, repoPath, msg))
}

func (rw *rworld) failedWith(t *testing.T, res *mcp.CallToolResult, want string) {
	t.Helper()
	if !res.IsError {
		t.Fatalf("call succeeded, want the error %q: %s", want, textOf(res))
	}
	if got := textOf(res); got != want {
		t.Fatalf("agent error = %q, want exactly %q", got, want)
	}
	rw.assertPathFree(t, textOf(res))
}

func (rw *rworld) openScratchDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := (&url.URL{Scheme: "file", Path: filepath.Join(rw.stateDir, "scratch.db"), RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func (rw *rworld) signedRows(t *testing.T, host string) int {
	t.Helper()
	db := rw.openScratchDB(t)
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM signed_commits_v2 WHERE host = ?`, host).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (rw *rworld) serverKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	st, err := session.Open(rw.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	key, err := st.ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func (rw *rworld) cliRun(t *testing.T, s *server, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := cli.Run(args, cli.Env{
		Stdout: &out, Stderr: &errb, Getenv: os.Getenv,
		Dial: func(socket string) cli.Client { return admin.NewUnixClient(socket) },
	})
	return code, out.String(), errb.String()
}

func (rw *rworld) hostScratchDir(host string) string {
	return filepath.Join(rw.workDir, "scratch", host)
}

func (rw *rworld) refs(t *testing.T, repo string) string {
	t.Helper()
	return sh(t, repo, "for-each-ref", "--format=%(refname) %(objectname)")
}

type mitmMode int

const (
	mitmPass mitmMode = iota
	mitmStrip
	mitmOtherKey
	mitmTamperBody
	mitmStatus
	mitmReplay
	mitmUnsigned
	mitmSigned
	mitmTunnel
)

type capturedResp struct {
	status int
	sig    string
	body   []byte
}

type mitm struct {
	target string
	srv    *httptest.Server
	rogue  ed25519.PrivateKey
	real   ed25519.PrivateKey

	mu       sync.Mutex
	mode     mitmMode
	match    func(*http.Request) bool
	forge    func(*http.Request) (int, []byte)
	tunnel   int
	captured *capturedResp
	hits     int
	matched  int
}

func newMitm(t *testing.T, target string, real ed25519.PrivateKey) *mitm {
	t.Helper()
	_, rogue, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := &mitm{target: target, rogue: rogue, real: real}
	m.srv = httptest.NewServer(m)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mitm) set(mode mitmMode, match func(*http.Request) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mode, m.match = mode, match
	m.hits, m.matched = 0, 0
}

func (m *mitm) counts() (hits, matched int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hits, m.matched
}

func (m *mitm) forward(r *http.Request, body []byte) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(r.Context(), r.Method, "http://"+m.target+r.URL.RequestURI(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header = r.Header.Clone()
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Clone(), data, err
}

func writeResp(w http.ResponseWriter, status int, hdr http.Header, body []byte) {
	for k, vs := range hdr {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	if status != http.StatusNoContent {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	}
	w.WriteHeader(status)
	if status != http.StatusNoContent {
		_, _ = w.Write(body)
	}
}

func (m *mitm) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	m.mu.Lock()
	m.hits++
	mode, match, forge, tunnel, captured := m.mode, m.match, m.forge, m.tunnel, m.captured
	hit := match == nil || match(r)
	if hit {
		m.matched++
	}
	m.mu.Unlock()
	if !hit {
		mode = mitmPass
	}
	switch mode {
	case mitmTunnel:
		w.WriteHeader(tunnel)
		return
	case mitmUnsigned:
		status, b := forge(r)
		hdr := http.Header{}
		hdr.Set("Content-Type", "application/json")
		writeResp(w, status, hdr, b)
		return
	case mitmSigned:
		status, b := forge(r)
		hdr := http.Header{}
		hdr.Set("Content-Type", "application/json")
		hdr.Set(hostauth.HeaderRespSig, hostauth.SignResponse(m.real, r, status, hostauth.BodyHash(b)))
		writeResp(w, status, hdr, b)
		return
	case mitmReplay:
		if captured == nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		hdr := http.Header{}
		hdr.Set("Content-Type", "application/json")
		hdr.Set(hostauth.HeaderRespSig, captured.sig)
		writeResp(w, captured.status, hdr, captured.body)
		return
	}
	status, hdr, data, err := m.forward(r, body)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	switch mode {
	case mitmPass:
		if hit && match != nil {
			m.mu.Lock()
			m.captured = &capturedResp{status: status, sig: hdr.Get(hostauth.HeaderRespSig), body: append([]byte(nil), data...)}
			m.mu.Unlock()
		}
	case mitmStrip:
		hdr.Del(hostauth.HeaderRespSig)
	case mitmOtherKey:
		hdr.Set(hostauth.HeaderRespSig, hostauth.SignResponse(m.rogue, r, status, hostauth.BodyHash(data)))
	case mitmTamperBody:
		if len(data) == 0 {
			data = []byte("{}")
			if status == http.StatusNoContent {
				status = http.StatusOK
			}
		} else {
			data = append(append([]byte(nil), data...), ' ')
		}
	case mitmStatus:
		switch {
		case status == http.StatusNoContent:
			status = http.StatusOK
		case status/100 == 2:
			status++
		default:
			status = http.StatusOK
		}
	}
	writeResp(w, status, hdr, data)
}

func (m *mitm) client(h *rhost) *remoteproxy.Client {
	id := h.id
	id.URL = m.srv.URL
	c := remoteproxy.NewClient(id)
	c.RetryBase = 5 * time.Millisecond
	c.RetryMax = 10 * time.Millisecond
	c.PollWait = time.Second
	return c
}

func pathHas(sub string) func(*http.Request) bool {
	return func(r *http.Request) bool { return strings.Contains(r.URL.Path, sub) }
}

func methodPath(method, sub string) func(*http.Request) bool {
	return func(r *http.Request) bool { return r.Method == method && strings.Contains(r.URL.Path, sub) }
}

func (rw *rworld) rogueKey(t *testing.T, name string) string {
	t.Helper()
	key := filepath.Join(rw.home, name)
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	return key
}
