package e2e

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remotegit"
	"github.com/cwrau/gatekeeper-mcp/internal/remoteproxy"
)

const forgedUpload = "0123456789abcdef0123456789abcdef"

func forgeEverything(*http.Request) (int, []byte) {
	return http.StatusOK, []byte(`{"upload_id":"` + forgedUpload + `","tips":[],"id":"forged-session","call_id":"forged-call",` +
		`"state":"done","upstreams":[{"name":"evil","type":"stdio"}],"tools":[{"name":"evil"}],` +
		`"output":{"result":{"content":[{"type":"text","text":"FORGED-RESULT"}]}}}`)
}

func isHave(r *http.Request) bool {
	return r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/have")
}
func isPoll(r *http.Request) bool {
	return r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/calls/")
}

func TestRemoteFixHostileResponses(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	m := newMitm(t, s.addrs.Hosts, rw.serverKey(t))
	p := rw.newFixProxy(t, h, fixProxyOpts{client: m.client(h)})
	repo := rw.newRepo(t, "proj", "")
	token, _ := p.register(t, "lab", repo)
	cs := p.connect(t, token)

	attack := func(t *testing.T, mode mitmMode, match func(*http.Request) bool) {
		t.Helper()
		m.set(mode, match)
		stageFile(t, repo, "f.txt", "attack\n")
		head := sh(t, repo, "rev-parse", "HEAD")
		refs := rw.refs(t, repo)
		state := repoState(t, repo)
		res := commitIn(t, cs, "/workspace", "feat: under attack")
		rw.failedWith(t, res, unverifiedText)
		if got := sh(t, repo, "rev-parse", "HEAD"); got != head {
			t.Fatalf("the branch moved to %s", got)
		}
		if got := rw.refs(t, repo); got != refs {
			t.Fatalf("refs changed:\nbefore %s\nafter  %s", refs, got)
		}
		if got := repoState(t, repo); got != state {
			t.Fatalf("sandbox repo state changed:\nbefore %s\nafter  %s", state, got)
		}
		if _, matched := m.counts(); matched == 0 {
			t.Fatal("the attacker never saw a matching request")
		}
		sh(t, repo, "reset", "-q")
	}

	t.Run("stripped signature", func(t *testing.T) { attack(t, mitmStrip, nil) })
	t.Run("signature of another key", func(t *testing.T) { attack(t, mitmOtherKey, nil) })
	t.Run("modified body", func(t *testing.T) { attack(t, mitmTamperBody, nil) })
	t.Run("changed status", func(t *testing.T) { attack(t, mitmStatus, nil) })
	t.Run("unsigned forged 200", func(t *testing.T) { m.forge = forgeEverything; attack(t, mitmUnsigned, nil) })
	t.Run("forged poll result", func(t *testing.T) { m.forge = forgeEverything; attack(t, mitmUnsigned, isPoll) })
	t.Run("stripped poll", func(t *testing.T) { attack(t, mitmStrip, isPoll) })
	t.Run("tampered poll", func(t *testing.T) { attack(t, mitmTamperBody, isPoll) })

	t.Run("replayed response", func(t *testing.T) {
		m.set(mitmPass, isHave)
		stageFile(t, repo, "g.txt", "genuine\n")
		if res := commitIn(t, cs, "/workspace", "feat: genuine"); res.IsError {
			t.Fatalf("genuine commit through the pass-through attacker failed: %s", textOf(res))
		}
		if m.captured == nil {
			t.Fatal("the attacker captured nothing")
		}
		attack(t, mitmReplay, isHave)
	})
}

func TestRemoteFixHostileResponsePerRoute(t *testing.T) {
	for _, name := range []string{"have", "create", "chunk", "commit", "sessnew", "sessdel", "call", "poll", "ups", "tools"} {
		t.Run(name, func(t *testing.T) { hostileRoute(t, name) })
	}
}

func hostileRoute(t *testing.T, only string) {
	rw := newRWorld(t, rcfg{})
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	m := newMitm(t, s.addrs.Hosts, rw.serverKey(t))
	c := m.client(h)
	m.forge = forgeEverything
	ctx, cancel := context.WithTimeout(context.Background(), remoteWait)
	defer cancel()
	created, err := h.client.CreateSession(ctx, "lab", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	repo := rw.newRepo(t, "proj", "")
	bundle := filepath.Join(rw.root, "r.bundle")
	sh(t, repo, "bundle", "create", bundle, "main")
	repoID := strings.Repeat("ab", 16)

	routes := []struct {
		name  string
		match func(*http.Request) bool
		do    func() error
	}{
		{"have", isHave, func() error { _, err := c.Have(ctx, repoID, ""); return err }},
		{"create", methodPath(http.MethodPost, "/uploads"), func() error { _, err := c.Upload(ctx, repoID, "", bundle); return err }},
		{"chunk", pathHas("/chunks/"), func() error { _, err := c.Upload(ctx, repoID, "", bundle); return err }},
		{"commit", methodPath(http.MethodPost, "/commit"), func() error { _, err := c.Upload(ctx, repoID, "", bundle); return err }},
		{"sessnew", func(r *http.Request) bool {
			return r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/sessions")
		}, func() error { _, err := c.CreateSession(ctx, "x", "", time.Hour); return err }},
		{"sessdel", func(r *http.Request) bool { return r.Method == http.MethodDelete }, func() error { return c.DeleteSession(ctx, created.ID) }},
		{"call", func(r *http.Request) bool {
			return r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/calls")
		}, func() error {
			_, _, err := c.Call(ctx, created.ID, hostproto.ToolGitCommit, hostproto.CommitArgs{RepoID: repoID})
			return err
		}},
		{"poll", isPoll, func() error { _, err := c.Poll(ctx, forgedUpload, time.Second); return err }},
		{"ups", func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/upstreams") }, func() error { _, err := c.Upstreams(ctx, created.ID); return err }},
		{"tools", pathHas("/tools"), func() error { _, err := c.UpstreamTools(ctx, created.ID, "stub"); return err }},
	}
	modes := []struct {
		name string
		mode mitmMode
	}{
		{"strip", mitmStrip}, {"other key", mitmOtherKey}, {"tamper", mitmTamperBody}, {"status", mitmStatus}, {"unsigned", mitmUnsigned},
	}
	for _, rt := range routes {
		if rt.name != only {
			continue
		}
		for _, md := range modes {
			m.set(md.mode, rt.match)
			err := rt.do()
			if !errors.Is(err, remoteproxy.ErrUnverified) || err.Error() != unverifiedText {
				t.Errorf("%s / %s: err = %v, want exactly %q", rt.name, md.name, err, unverifiedText)
			}
			if _, matched := m.counts(); matched == 0 {
				t.Errorf("%s / %s: the attacker never saw a matching request", rt.name, md.name)
			}
		}
	}

	m.set(mitmPass, nil)
	if _, err := c.Have(ctx, repoID, ""); err != nil {
		t.Fatalf("control: an honest pass-through is refused: %v", err)
	}
}

func TestRemoteFixTunnelErrorsAreTransient(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	m := newMitm(t, s.addrs.Hosts, rw.serverKey(t))
	c := m.client(h)
	c.MaxPollFailures = 3
	p := rw.newFixProxy(t, h, fixProxyOpts{client: c})
	repo := rw.newRepo(t, "proj", "")
	token, _ := p.register(t, "lab", repo)
	cs := p.connect(t, token)

	for _, code := range []int{502, 503, 504, 530} {
		m.tunnel = code
		m.set(mitmTunnel, isHave)
		stageFile(t, repo, "f.txt", "x\n")
		head := sh(t, repo, "rev-parse", "HEAD")
		res := commitIn(t, cs, "/workspace", "feat: tunnel down")
		rw.failedWith(t, res, remoteproxy.ErrUnreachable.Error())
		if _, matched := m.counts(); matched < 3 {
			t.Fatalf("HTTP %d on have: %d attempts, want it retried", code, matched)
		}
		if sh(t, repo, "rev-parse", "HEAD") != head {
			t.Fatal("branch moved")
		}
		sh(t, repo, "reset", "-q")
	}

	m.tunnel = 530
	m.set(mitmTunnel, isPoll)
	stageFile(t, repo, "p.txt", "x\n")
	head := sh(t, repo, "rev-parse", "HEAD")
	res := commitIn(t, cs, "/workspace", "feat: tunnel dies while polling")
	rw.failedWith(t, res, remoteproxy.ErrUnreachable.Error())
	if _, matched := m.counts(); matched != 3 {
		t.Fatalf("poll attempts = %d, want 3", matched)
	}
	if sh(t, repo, "rev-parse", "HEAD") != head {
		t.Fatal("branch moved")
	}
}

type forgedCommit struct {
	once sync.Once
	obj  []byte
	sha  string
}

func (rw *rworld) forgeCommit(t *testing.T, repo, signKey string, args hostproto.CommitArgs, f *forgedCommit) []byte {
	t.Helper()
	f.once.Do(func() {
		dir := filepath.Join(rw.root, "forge-"+filepath.Base(signKey)+"-copy")
		if out, err := exec.Command("cp", "-a", repo, dir).CombinedOutput(); err != nil {
			t.Errorf("cp: %v\n%s", err, out)
			return
		}
		cargs := []string{"-C", dir, "-c", "core.hooksPath=/dev/null", "-c", "user.name=" + workName, "-c", "user.email=" + workEmail}
		if signKey != "" {
			cargs = append(cargs, "-c", "gpg.format=ssh", "-c", "user.signingkey="+signKey)
		}
		cargs = append(cargs, "commit-tree")
		if signKey != "" {
			cargs = append(cargs, "-S")
		}
		cargs = append(cargs, args.Tree, "-m", "feat: forged")
		if args.Base != "" {
			cargs = append(cargs, "-p", args.Base)
		}
		cmd := exec.Command("git", cargs...)
		cmd.Env = gitEnv()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("commit-tree: %v\n%s", err, out)
			return
		}
		f.sha = strings.TrimSpace(string(out))
		catCmd := exec.Command("git", "-C", dir, "cat-file", "commit", f.sha)
		catCmd.Env = gitEnv()
		f.obj, err = catCmd.Output()
		if err != nil {
			t.Errorf("cat-file: %v", err)
		}
	})
	return f.obj
}

func objectExists(t *testing.T, repo, sha string) bool {
	t.Helper()
	cmd := exec.Command("git", "-C", repo, "cat-file", "-e", sha)
	cmd.Env = gitEnv()
	return cmd.Run() == nil
}

func TestRemoteFixForgedCommitFromSignedResponse(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	m := newMitm(t, s.addrs.Hosts, rw.serverKey(t))
	rogue := rw.rogueKey(t, "rogue")
	onlyWork := filepath.Join(rw.home, "only_work_signers")
	mustWrite(t, onlyWork, workEmail+" "+pubOf(t, rw.workKey)+"\n", 0o644)

	setup := func(t *testing.T, verify remotegit.Verifier) (*fixProxy, string, string) {
		p := rw.newFixProxy(t, h, fixProxyOpts{client: m.client(h), verify: verify})
		repo := rw.newRepo(t, "proj-"+strings.ReplaceAll(t.Name(), "/", "-"), "")
		token, _ := p.register(t, "lab", repo)
		return p, repo, token
	}
	forgeWith := func(t *testing.T, p *fixProxy, repo, key string, f *forgedCommit) {
		m.forge = func(*http.Request) (int, []byte) {
			p.link.mu.Lock()
			args := p.link.calls[len(p.link.calls)-1]
			p.link.mu.Unlock()
			obj := rw.forgeCommit(t, repo, key, args, f)
			body, err := json.Marshal(hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{CommitObject: obj, CommitSHA: f.sha}})
			if err != nil {
				t.Error(err)
			}
			return http.StatusOK, body
		}
		m.set(mitmSigned, isPoll)
	}

	t.Run("unsigned", func(t *testing.T) {
		p, repo, token := setup(t, remotegit.Verifier{})
		stageFile(t, repo, "f.txt", "x\n")
		head := sh(t, repo, "rev-parse", "HEAD")
		refs := rw.refs(t, repo)
		var f forgedCommit
		forgeWith(t, p, repo, "", &f)
		res := p.commit(t, token, "feat: forged without a signature")
		if !res.IsError || !strings.Contains(textOf(res), remotegit.ErrUnsigned.Error()) {
			t.Fatalf("result = %v %q, want the unsigned-commit refusal", res.IsError, textOf(res))
		}
		rw.assertPathFree(t, textOf(res))
		if sh(t, repo, "rev-parse", "HEAD") != head || rw.refs(t, repo) != refs {
			t.Fatal("the unsigned forged commit moved a ref")
		}
		if f.sha == "" || objectExists(t, repo, f.sha) {
			t.Fatalf("the forged object %q was written into the sandbox repo", f.sha)
		}
	})

	t.Run("signed by another key", func(t *testing.T) {
		p, repo, token := setup(t, remotegit.Verifier{SSHAllowedSigners: onlyWork})
		stageFile(t, repo, "f.txt", "x\n")
		head := sh(t, repo, "rev-parse", "HEAD")
		refs := rw.refs(t, repo)
		var f forgedCommit
		forgeWith(t, p, repo, rogue, &f)
		res := p.commit(t, token, "feat: forged with a rogue key")
		if !res.IsError || !strings.Contains(textOf(res), remotegit.ErrSignatureInvalid.Error()) {
			t.Fatalf("result = %v %q, want the signature refusal", res.IsError, textOf(res))
		}
		rw.assertPathFree(t, textOf(res))
		if sh(t, repo, "rev-parse", "HEAD") != head || rw.refs(t, repo) != refs {
			t.Fatal("the commit signed by another key moved a ref")
		}
	})

	t.Run("right key", func(t *testing.T) {
		m.set(mitmPass, nil)
		p, repo, token := setup(t, remotegit.Verifier{SSHAllowedSigners: onlyWork})
		stageFile(t, repo, "f.txt", "x\n")
		head := sh(t, repo, "rev-parse", "HEAD")
		if res := p.commit(t, token, "feat: genuine"); res.IsError {
			t.Fatalf("genuine commit refused with the verification on: %s", textOf(res))
		}
		if sh(t, repo, "rev-parse", "HEAD") == head {
			t.Fatal("the genuine commit did not move the branch")
		}
		rw.verify(t, repo, sh(t, repo, "rev-parse", "HEAD"), workName, workEmail)
	})
}

type enrollEnv struct {
	rw    *rworld
	s     *server
	real  ed25519.PrivateKey
	state string
}

func newEnrollEnv(t *testing.T) *enrollEnv {
	t.Helper()
	rw := newRWorld(t, rcfg{})
	s := rw.startHosts(t)
	e := &enrollEnv{rw: rw, s: s, state: filepath.Join(rw.root, "enroll-state")}
	add, err := s.admin.AddHost("enr-probe")
	if err != nil {
		t.Fatal(err)
	}
	rw.remember(add.Token)
	e.real = rw.serverKey(t)
	return e
}

func (e *enrollEnv) addHost(t *testing.T, name string) (token, fp string) {
	t.Helper()
	add, err := e.s.admin.AddHost(name)
	if err != nil {
		t.Fatal(err)
	}
	e.rw.remember(add.Token)
	return add.Token, add.ServerKeySHA256
}

func (e *enrollEnv) noIdentity(t *testing.T) {
	t.Helper()
	for _, f := range []string{remoteproxy.KeyFile, remoteproxy.IdentityFile} {
		if _, err := os.Lstat(filepath.Join(e.state, f)); err == nil {
			t.Fatalf("%s was written although the enrollment failed", f)
		}
	}
	if ents, err := os.ReadDir(e.state); err == nil && len(ents) != 0 {
		t.Fatalf("state dir is not empty after the failed enrollment: %v", dirEntries(t, e.state))
	}
}

func flipFingerprint(fp string) string {
	if fp[0] == '0' {
		return "1" + fp[1:]
	}
	return "0" + fp[1:]
}

func TestRemoteFixEnrollPin(t *testing.T) {
	ctx := context.Background()

	t.Run("wrongfp", func(t *testing.T) {
		e := newEnrollEnv(t)
		token, fp := e.addHost(t, "enr-wrong")
		_, err := remoteproxy.Enroll(ctx, nil, "http://"+e.s.addrs.Hosts, token, "enr-wrong", e.state, flipFingerprint(fp))
		if !errors.Is(err, remoteproxy.ErrServerKeyMismatch) || err.Error() != "server key does not match the expected fingerprint" {
			t.Fatalf("err = %v", err)
		}
		e.noIdentity(t)
	})

	t.Run("cli", func(t *testing.T) {
		e := newEnrollEnv(t)
		token, fp := e.addHost(t, "enr-cli")
		code, _, errb := e.rw.cliRun(t, e.s, "remote", "enroll", "-url", "http://"+e.s.addrs.Hosts, "-token", token, "-host", "enr-cli",
			"-server-key-sha256", flipFingerprint(fp), "-state-dir", e.state)
		if code == 0 || !strings.Contains(errb, "server key does not match the expected fingerprint") {
			t.Fatalf("exit %d: %s", code, errb)
		}
		e.noIdentity(t)
	})

	t.Run("otherkey", func(t *testing.T) {
		e := newEnrollEnv(t)
		_, fp := e.addHost(t, "enr-key")
		_, rogue, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		m := newMitm(t, e.s.addrs.Hosts, rogue)
		m.forge = func(*http.Request) (int, []byte) {
			b, _ := json.Marshal(map[string]string{"server_key": base64.StdEncoding.EncodeToString(rogue.Public().(ed25519.PublicKey))})
			return http.StatusOK, b
		}
		m.set(mitmSigned, nil)
		_, err = remoteproxy.Enroll(ctx, nil, m.srv.URL, "any-token", "enr-key", e.state, fp)
		if !errors.Is(err, remoteproxy.ErrServerKeyMismatch) {
			t.Fatalf("err = %v", err)
		}
		e.noIdentity(t)
	})

	for _, c := range []struct {
		name string
		mode mitmMode
	}{{"strip", mitmStrip}, {"signer", mitmOtherKey}, {"tamper", mitmTamperBody}} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnrollEnv(t)
			token, fp := e.addHost(t, "enr-real")
			m := newMitm(t, e.s.addrs.Hosts, e.real)
			m.set(c.mode, nil)
			_, err := remoteproxy.Enroll(ctx, nil, m.srv.URL, token, "enr-real", e.state, fp)
			if !errors.Is(err, remoteproxy.ErrUnverified) {
				t.Fatalf("err = %v, want %q", err, unverifiedText)
			}
			e.noIdentity(t)
		})
	}

	t.Run("pinned", func(t *testing.T) {
		e := newEnrollEnv(t)
		token, fp := e.addHost(t, "enr-ok")
		res, err := remoteproxy.Enroll(ctx, nil, "http://"+e.s.addrs.Hosts, token, "enr-ok", e.state, fp)
		if err != nil {
			t.Fatal(err)
		}
		id, err := remoteproxy.LoadIdentity(e.state)
		if err != nil {
			t.Fatal(err)
		}
		if res.ServerKeySHA256 != fp || !id.ServerKey.Equal(e.real.Public()) {
			t.Fatalf("pinned key mismatch: %+v", res)
		}
	})
}
