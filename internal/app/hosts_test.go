package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func hostsConfig(dir string) string {
	return strings.Replace(configYAML(dir), "  approval: 127.0.0.1:2\n", "  approval: 127.0.0.1:2\n  hosts: '127.0.0.1:3'\n", 1) +
		"remote_hosts:\n  example-host:\n    scratch_dir: " + filepath.Join(dir, "scratch") + "\n    max_upload_mib: 7\n    max_diff_kib: 9\n    profile: remote\n"
}

func hostCall(t *testing.T, addr string, s *hostauth.Signer, method, path string, body []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+addr+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if s != nil {
		s.Sign(req, body)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestHostlinkDisabledByDefault(t *testing.T) {
	dir := privateDir(t)
	writeFile(t, filepath.Join(dir, "c.yaml"), configYAML(dir))
	addrs, _ := startApp(t, dir, nil)
	if addrs.Hosts != "" {
		t.Fatalf("hosts listener bound: %q", addrs.Hosts)
	}
}

func TestHostlinkEnrollSessionAndRevoke(t *testing.T) {
	dir := privateDir(t)
	writeFile(t, filepath.Join(dir, "c.yaml"), hostsConfig(dir))
	addrs, stop := startApp(t, dir, func(o *Options) { o.Listen.Hosts = "127.0.0.1:0" })
	if h, _, err := net.SplitHostPort(addrs.Hosts); err != nil || h != "127.0.0.1" {
		t.Fatalf("hosts bound to %q", addrs.Hosts)
	}
	client := admin.NewUnixClient(addrs.AdminSocket)
	add, err := client.AddHost("example-host")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enroll, _ := json.Marshal(hostproto.EnrollRequest{Host: "example-host", Token: add.Token, PubKey: base64.StdEncoding.EncodeToString(pub)})
	if code, body := hostCall(t, addrs.Hosts, nil, "POST", hostproto.PathEnroll, enroll); code != http.StatusNoContent {
		t.Fatalf("enroll: %d %s", code, body)
	}
	signer := &hostauth.Signer{Host: "example-host", Key: priv}
	req, _ := json.Marshal(hostproto.SessionRequest{Label: "lab"})
	code, body := hostCall(t, addrs.Hosts, signer, "POST", hostproto.PathSessions, req)
	if code != http.StatusCreated {
		t.Fatalf("session: %d %s", code, body)
	}
	sessions, err := client.Sessions()
	if err != nil || len(sessions) != 1 || sessions[0].Host != "example-host" || sessions[0].Profile != "remote" {
		t.Fatalf("sessions = %+v, %v", sessions, err)
	}
	var sr hostproto.SessionResponse
	if err := json.Unmarshal(body, &sr); err != nil {
		t.Fatal(err)
	}
	call, _ := json.Marshal(hostproto.CallRequest{Session: sr.ID, Tool: "git_push", Args: json.RawMessage(`{}`)})
	if code, body := hostCall(t, addrs.Hosts, signer, "POST", hostproto.PathCalls, call); code != http.StatusAccepted {
		t.Fatalf("call: %d %s", code, body)
	}
	if code, body := hostCall(t, addrs.Hosts, signer, "GET", hostproto.HavePath(strings.Repeat("a", 32), ""), nil); code != http.StatusOK {
		t.Fatalf("have: %d %s", code, body)
	}
	if err := client.RevokeHost("example-host"); err != nil {
		t.Fatal(err)
	}
	if code, _ := hostCall(t, addrs.Hosts, signer, "POST", hostproto.PathSessions, req); code != http.StatusUnauthorized {
		t.Fatalf("revoked host: %d", code)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if c, err := net.DialTimeout("tcp", addrs.Hosts, time.Second); err == nil {
		c.Close()
		t.Fatal("hostlink still accepts connections")
	}
}

func TestScratchConfigFollowsTheCurrentConfig(t *testing.T) {
	dir := privateDir(t)
	cfg := loadCfg(t, hostsConfig(dir)+"")
	c := scratchConfig(cfg, "example-host")
	if c.MaxUploadBytes != 7<<20 || c.MaxDiffBytes != 9<<10 || c.Dir != filepath.Join(dir, "scratch") {
		t.Fatalf("%+v", c)
	}
	d := scratchConfig(cfg, "unlisted")
	if d.MaxUploadBytes != 256<<20 || d.MaxDiffBytes != 4096<<10 || d.Dir != filepath.Join(dir, "state", "scratch") {
		t.Fatalf("%+v", d)
	}
}

func mkdirAll(t *testing.T, p string) string {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRegisterInsideAnyScratchTreeIsRefused(t *testing.T) {
	dir := privateDir(t)
	other := filepath.Join(dir, "rules")
	writeFile(t, filepath.Join(dir, "c.yaml"), hostsConfig(dir)+
		"    scratch_rules:\n      - match: 'example.test/.*'\n        dir: "+other+"\n")
	addrs, _ := startApp(t, dir, func(o *Options) { o.Listen.Hosts = "127.0.0.1:0" })
	client := admin.NewUnixClient(addrs.AdminSocket)
	for name, p := range map[string]string{
		"configured scratch_dir": mkdirAll(t, filepath.Join(dir, "scratch", "example-host", "x")),
		"rule dir":               mkdirAll(t, filepath.Join(other, "example-host")),
		"default scratch":        mkdirAll(t, filepath.Join(dir, "state", "scratch", "example-host")),
		"uploads":                mkdirAll(t, filepath.Join(dir, "state", "hostlink", "uploads")),
		"diffs":                  mkdirAll(t, filepath.Join(dir, "state", "diffs")),
	} {
		if _, err := client.Register(admin.RegisterRequest{Label: "x", PathMap: []session.PathPair{{Container: "/w", Host: p}}}); err == nil {
			t.Errorf("%s: registration inside gatekeeper-owned tree accepted", name)
		}
	}
	ok := mkdirAll(t, filepath.Join(dir, "proj"))
	if _, err := client.Register(admin.RegisterRequest{Label: "x", PathMap: []session.PathPair{{Container: "/w", Host: ok}}}); err != nil {
		t.Fatal(err)
	}
}

func TestScratchGuardFollowsReloads(t *testing.T) {
	dir := privateDir(t)
	p := filepath.Join(dir, "c.yaml")
	writeFile(t, p, hostsConfig(dir))
	cfg, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	a := &app{o: Options{ConfigPath: p}, facts: &resetFacts{}}
	a.cfg.Store(cfg)
	api := a.adminAPI(nil, nil)
	extra := filepath.Join(dir, "later")
	got, err := api.DynamicForbidden()
	if err != nil || slices.Contains(got, extra) {
		t.Fatalf("before reload: %q %v", got, err)
	}
	writeFile(t, p, hostsConfig(dir)+"    scratch_rules:\n      - match: 'x/.*'\n        dir: "+extra+"\n")
	if err := a.reload(); err != nil {
		t.Fatal(err)
	}
	got, err = api.DynamicForbidden()
	if err != nil || !slices.Contains(got, extra) {
		t.Fatalf("after reload: %q %v", got, err)
	}
}

type fakeShutdown struct{ err error }

func (f fakeShutdown) Shutdown(context.Context) error { return f.err }

type fakeDB struct{ closed bool }

func (f *fakeDB) Close() error { f.closed = true; return nil }

func TestHostlinkCloseKeepsTheScratchDBWhileCallsRun(t *testing.T) {
	db := &fakeDB{}
	err := closeHostLink(fakeShutdown{err: context.DeadlineExceeded}, db, time.Millisecond)
	if err == nil || db.closed {
		t.Fatalf("err = %v, closed = %v", err, db.closed)
	}
	db = &fakeDB{}
	if err := closeHostLink(fakeShutdown{}, db, time.Millisecond); err != nil || !db.closed {
		t.Fatalf("err = %v, closed = %v", err, db.closed)
	}
}

func TestHostResourceCapsReachTheLink(t *testing.T) {
	dir := privateDir(t)
	writeFile(t, filepath.Join(dir, "c.yaml"), hostsConfig(dir)+"    session_ttl: 1h\n    max_sessions: 1\n    max_repos: 3\n")
	addrs, _ := startApp(t, dir, func(o *Options) { o.Listen.Hosts = "127.0.0.1:0" })
	client := admin.NewUnixClient(addrs.AdminSocket)
	add, err := client.AddHost("example-host")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	enroll, _ := json.Marshal(hostproto.EnrollRequest{Host: "example-host", Token: add.Token, PubKey: base64.StdEncoding.EncodeToString(pub)})
	if code, body := hostCall(t, addrs.Hosts, nil, "POST", hostproto.PathEnroll, enroll); code != http.StatusNoContent {
		t.Fatalf("enroll: %d %s", code, body)
	}
	signer := &hostauth.Signer{Host: "example-host", Key: priv}
	req, _ := json.Marshal(hostproto.SessionRequest{Label: "lab", ExpiresInSeconds: 48 * 3600})
	code, body := hostCall(t, addrs.Hosts, signer, "POST", hostproto.PathSessions, req)
	if code != http.StatusCreated {
		t.Fatalf("session: %d %s", code, body)
	}
	var sr hostproto.SessionResponse
	if err := json.Unmarshal(body, &sr); err != nil || sr.ExpiresAt == nil || time.Until(*sr.ExpiresAt) > time.Hour+time.Minute {
		t.Fatalf("response %s: %v", body, err)
	}
	if code, _ := hostCall(t, addrs.Hosts, signer, "POST", hostproto.PathSessions, req); code != http.StatusTooManyRequests {
		t.Fatalf("second session: %d", code)
	}
	call, _ := json.Marshal(hostproto.CallRequest{Session: sr.ID, Tool: "git_push", Args: json.RawMessage(`{}`)})
	code, body = hostCall(t, addrs.Hosts, signer, "POST", hostproto.PathCalls, call)
	var cr hostproto.CallResponse
	if err := json.Unmarshal(body, &cr); code != http.StatusAccepted || err != nil || cr.DeadlineSeconds != int((10*time.Minute+2*time.Minute)/time.Second) {
		t.Fatalf("call: %d %s", code, body)
	}
}
