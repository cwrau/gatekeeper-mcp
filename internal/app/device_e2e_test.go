package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/agentid"
	"github.com/cwrau/gatekeeper-mcp/internal/browserrelay"
	"github.com/cwrau/gatekeeper-mcp/internal/devices"
	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
)

const (
	e2eModeEnv = "GK_APP_E2E_MODE"
	e2eIssuer  = "https://issuer.example.com"
	e2eOrigin  = "https://gate.example.com"
	e2eWait    = 30 * time.Second
)

func TestMain(m *testing.M) {
	switch os.Getenv(e2eModeEnv) {
	case "helper":
		os.Exit(browserrelay.RunHelper(browserrelay.HelperEnv{Args: os.Args[1:], Environ: os.Environ(), Stderr: os.Stderr}))
	case "tool":
		os.Exit(e2eTool())
	}
	os.Exit(m.Run())
}

func e2eTool() int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 10
	}
	port := ln.Addr().(*net.TCPAddr).Port
	sb := make([]byte, 8)
	_, _ = rand.Read(sb)
	state := hex.EncodeToString(sb)
	auth := e2eIssuer + "/auth?" + url.Values{
		"client_id": {"kubernetes"}, "response_type": {"code"}, "state": {state},
		"redirect_uri":   {"http://localhost:" + strconv.Itoa(port)},
		"code_challenge": {"challenge"}, "code_challenge_method": {"S256"},
	}.Encode()
	got := make(chan string, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/" || q.Get("state") != state || !q.Has("code") {
			http.Error(w, "state does not match", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("ok"))
		select {
		case got <- q.Get("code"):
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	opener := exec.Command(os.Getenv("BROWSER"), auth)
	opener.Env = append(os.Environ(), e2eModeEnv+"=helper")
	opener.Stderr = os.Stderr
	if err := opener.Run(); err != nil {
		fmt.Println("opener failed:", err)
		return 11
	}
	fmt.Println("waiting")
	select {
	case c := <-got:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		fmt.Println("code=" + c)
		return 0
	case <-time.After(e2eWait):
		return 12
	}
}

type recPush struct {
	mu   sync.Mutex
	sent []devices.PushTarget
	ch   chan struct{}
}

func (p *recPush) Send(_ context.Context, t devices.PushTarget, _ []byte) error {
	p.mu.Lock()
	p.sent = append(p.sent, t)
	p.mu.Unlock()
	select {
	case p.ch <- struct{}{}:
	default:
	}
	return nil
}

type simDevice struct {
	t      *testing.T
	base   string
	name   string
	key    *ecdsa.PrivateKey
	server ed25519.PublicKey
}

func (d *simDevice) request(method, path string, body []byte, sign bool) (int, []byte, *http.Request, string) {
	d.t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, d.base+path, rd)
	if err != nil {
		d.t.Fatal(err)
	}
	req.Host = "gate.example.com"
	req.Header.Set("CF-Connecting-IP", "198.51.100.7")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if sign {
		if err := (devices.Signer{Device: d.name, Key: d.key}).Sign(req, body); err != nil {
			d.t.Fatal(err)
		}
	}
	c := &http.Client{Timeout: 70 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		d.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, req, resp.Header.Get(devices.HeaderRespSig)
}

func (d *simDevice) signed(method, path string, v any) (int, []byte) {
	d.t.Helper()
	var body []byte
	if v != nil {
		var err error
		if body, err = json.Marshal(v); err != nil {
			d.t.Fatal(err)
		}
	}
	status, b, req, sig := d.request(method, path, body, true)
	if sig != "" || status == http.StatusOK {
		if err := devices.VerifyResponse(d.server, req, status, b, sig); err != nil {
			d.t.Fatalf("%s %s: unsigned or forged response (%d %s): %v", method, path, status, b, err)
		}
	}
	return status, b
}

func TestDeviceRelayEndToEnd(t *testing.T) {
	dir := privateDir(t)
	cfg := strings.Replace(relayConfigYAML(dir), "approval:\n  base_url: https://g\n", "approval:\n  client_ip_header: CF-Connecting-IP\nweb:\n  origin: "+e2eOrigin+"\n", 1)
	writeFile(t, filepath.Join(dir, "c.yaml"), cfg)
	writeHelper(t, dir)
	push := &recPush{ch: make(chan struct{}, 8)}
	addrs, _ := startApp(t, dir, func(o *Options) {
		o.BrowserOpen = func(context.Context, []string, string, string) error { return nil }
		o.DevicePush = push
	})
	ac := admin.NewUnixClient(addrs.AdminSocket)
	ua, _ := devicePushKey(t)
	d := enrollSimDevice(t, addrs, ac, "phone", &devices.PushRequest{
		Endpoint: "https://push.example.com/upABC", P256DH: base64.RawURLEncoding.EncodeToString(ua), Auth: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 16)),
	})
	der, _ := x509.MarshalPKIXPublicKey(&d.key.PublicKey)
	list, err := ac.Devices()
	if err != nil || len(list) != 1 || list[0].KeySHA256 != devices.KeyFingerprint(der) || list[0].PushHost != "push.example.com" {
		t.Fatalf("device list %+v %v", list, err)
	}

	status, body := d.signed(http.MethodGet, "/device/v1/queue", nil)
	var q devices.QueueResponse
	if status != http.StatusOK || json.Unmarshal(body, &q) != nil || len(q.BrowserLogins) != 0 {
		t.Fatalf("empty queue: %d %s", status, body)
	}
	polled := make(chan devices.QueueResponse, 1)
	go func() {
		status, body := d.signed(http.MethodGet, "/device/v1/queue?wait=45&seen="+q.Version, nil)
		var out devices.QueueResponse
		if status != http.StatusOK || json.Unmarshal(body, &out) != nil {
			t.Errorf("long poll: %d %s", status, body)
		}
		polled <- out
	}()

	tool := exec.Command(os.Args[0], "-test.run=^$")
	tool.Env = append(os.Environ(), e2eModeEnv+"=tool", agentid.Env+"=1", "BROWSER="+os.Args[0], browserrelay.SocketEnv+"="+filepath.Join(dir, "run", "browser.sock"))
	out, err := tool.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	tool.Stderr = os.Stderr
	if err := tool.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tool.Process.Kill(); _ = tool.Wait() })
	lines := bufio.NewScanner(out)
	if !lines.Scan() || lines.Text() != "waiting" {
		t.Fatalf("tool: %q %v", lines.Text(), lines.Err())
	}

	var it browserrelay.Item
	select {
	case got := <-polled:
		if len(got.BrowserLogins) != 1 {
			t.Fatalf("queue after capture: %+v", got)
		}
		it = got.BrowserLogins[0]
	case <-time.After(e2eWait):
		t.Fatal("the long poll did not wake on the capture")
	}
	if !it.Relay || it.Kind != "browser_login" || it.OriginHost != "issuer.example.com" || it.CallbackPath != "/" || it.State == "" || !strings.HasPrefix(it.LoginURL, e2eIssuer+"/auth?") {
		t.Fatalf("item %+v", it)
	}
	select {
	case <-push.ch:
	case <-time.After(e2eWait):
		t.Fatal("no push wake-up")
	}
	if push.sent[0].Endpoint != "https://push.example.com/upABC" {
		t.Fatalf("pushed to %+v", push.sent)
	}

	cb := "http://localhost:" + strconv.Itoa(it.CallbackPort) + "/?" + url.Values{"code": {"the-code"}, "state": {it.State}}.Encode()
	bad := "http://localhost:" + strconv.Itoa(it.CallbackPort) + "/?" + url.Values{"code": {"x"}, "state": {"forged"}}.Encode()
	if status, body := d.signed(http.MethodPost, "/device/v1/relay/"+it.ID, devices.RelayRequest{CallbackURL: bad}); status != http.StatusUnprocessableEntity {
		t.Fatalf("forged state: %d %s", status, body)
	}
	status, body = d.signed(http.MethodPost, "/device/v1/relay/"+it.ID, devices.RelayRequest{CallbackURL: cb})
	var rr devices.RelayResponse
	if status != http.StatusOK || json.Unmarshal(body, &rr) != nil || rr.Status != http.StatusOK {
		t.Fatalf("relay: %d %s", status, body)
	}
	if !lines.Scan() || lines.Text() != "code=the-code" {
		t.Fatalf("tool got %q", lines.Text())
	}
	if err := tool.Wait(); err != nil {
		t.Fatalf("tool: %v", err)
	}
	if status, _ := d.signed(http.MethodPost, "/device/v1/relay/"+it.ID, devices.RelayRequest{CallbackURL: cb}); status != http.StatusConflict && status != http.StatusNotFound {
		t.Fatalf("second relay: %d", status)
	}

	if err := ac.DeviceRevoke("phone"); err != nil {
		t.Fatal(err)
	}
	if status, _ := d.signed(http.MethodGet, "/device/v1/queue", nil); status != http.StatusUnauthorized {
		t.Fatalf("revoked device: %d", status)
	}
	auditLog, err := os.ReadFile(filepath.Join(dir, "state", "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"tool":"device_enroll"`, `"decision":"relayed"`, `"channel":"device:phone"`, `"tool":"device_revoke"`} {
		if !strings.Contains(string(auditLog), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
	if strings.Contains(string(auditLog), "the-code") || strings.Contains(string(auditLog), it.State) {
		t.Fatal("audit leaks the code or state")
	}
}

func enrollSimDevice(t *testing.T, addrs Addrs, ac *admin.Client, name string, push *devices.PushRequest) *simDevice {
	t.Helper()
	enr, err := ac.DeviceAdd(name)
	if err != nil {
		t.Fatal(err)
	}
	if enr.Origin != e2eOrigin || len(enr.Token) != 64 {
		t.Fatalf("enrollment %+v", enr)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d := &simDevice{t: t, base: "http://" + addrs.Web, name: name, key: key}

	nonce := strings.Repeat("5a", 16)
	status, body, _, sig := d.request(http.MethodGet, "/device/v1/server-key?nonce="+nonce, nil, false)
	var sk hostauth.EnrollResponse
	if status != http.StatusOK || json.Unmarshal(body, &sk) != nil {
		t.Fatalf("server key: %d %s", status, body)
	}
	raw, _ := base64.StdEncoding.DecodeString(sk.ServerKey)
	d.server = ed25519.PublicKey(raw)
	if hostauth.Fingerprint(d.server) != enr.ServerKeySHA256 {
		t.Fatal("server key does not match the scanned fingerprint")
	}
	if err := hostauth.VerifyServerKey(d.server, nonce, body, sig); err != nil {
		t.Fatal(err)
	}

	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	er := devices.EnrollRequest{Name: name, Token: enr.Token, PublicKey: base64.StdEncoding.EncodeToString(der), Push: push}
	if status, body := d.signed(http.MethodPost, "/device/v1/enroll", er); status != http.StatusOK {
		t.Fatalf("enroll: %d %s", status, body)
	}
	return d
}

func TestDeviceLongPollOutlivesTheReadTimeout(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	cfg := strings.Replace(relayConfigYAML(dir), "approval:\n  base_url: https://g\n", "approval:\n  client_ip_header: CF-Connecting-IP\nweb:\n  origin: "+e2eOrigin+"\n", 1)
	writeFile(t, filepath.Join(dir, "c.yaml"), cfg)
	writeHelper(t, dir)
	addrs, _ := startApp(t, dir, func(o *Options) {
		o.BrowserOpen = func(context.Context, []string, string, string) error { return nil }
	})
	d := enrollSimDevice(t, addrs, admin.NewUnixClient(addrs.AdminSocket), "phone", nil)
	_, body := d.signed(http.MethodGet, "/device/v1/queue", nil)
	var q devices.QueueResponse
	if err := json.Unmarshal(body, &q); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	status, body := d.signed(http.MethodGet, "/device/v1/queue?wait=17&seen="+q.Version, nil)
	if status != http.StatusOK || time.Since(start) < 17*time.Second {
		t.Fatalf("long poll past the server read timeout: %d %s after %s", status, body, time.Since(start))
	}
}

func devicePushKey(t *testing.T) ([]byte, error) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := k.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	return ek.PublicKey().Bytes(), nil
}

func TestDeviceRoutesNeedTheOrigin(t *testing.T) {
	dir := privateDir(t)
	writeFile(t, filepath.Join(dir, "c.yaml"), configYAML(dir))
	addrs, _ := startApp(t, dir, nil)
	if _, err := admin.NewUnixClient(addrs.AdminSocket).DeviceAdd("phone"); err == nil || !strings.Contains(err.Error(), "web.origin") {
		t.Fatalf("device add without web.origin: %v", err)
	}
}

func TestAppLoginsNotifyThroughTheDeviceInsteadOfTheNotifyCommand(t *testing.T) {
	dir := privateDir(t)
	cfg := strings.Replace(relayConfigYAML(dir), "approval:\n  base_url: https://g\n", "approval:\n  client_ip_header: CF-Connecting-IP\nweb:\n  origin: "+e2eOrigin+"\n", 1)
	cfg = strings.Replace(cfg, "    - https://issuer.example.com\n", "    - https://issuer.example.com\n    - https://other.example.com\n", 1)
	writeFile(t, filepath.Join(dir, "c.yaml"), cfg)
	writeHelper(t, dir)
	push := &recPush{ch: make(chan struct{}, 8)}
	n := &recNotifier{}
	addrs, _ := startApp(t, dir, func(o *Options) {
		o.BrowserOpen = func(context.Context, []string, string, string) error { return nil }
		o.DevicePush = push
		o.Notifier = n
	})
	sock := filepath.Join(dir, "run", "browser.sock")
	capture := func(u string) {
		t.Helper()
		var stderr bytes.Buffer
		rc := browserrelay.RunHelper(browserrelay.HelperEnv{
			Args: []string{u}, Environ: []string{agentid.Env + "=1", browserrelay.SocketEnv + "=" + sock}, Stderr: &stderr,
			Run: func(string, []string, []string) int { t.Fatal("fallback ran"); return 1 },
		})
		if rc != 0 {
			t.Fatalf("helper rc %d: %s", rc, stderr.String())
		}
	}
	auditHas := func(want string) bool {
		b, err := os.ReadFile(filepath.Join(dir, "state", "audit.jsonl"))
		return err == nil && strings.Contains(string(b), want)
	}

	capture("https://issuer.example.com/device?user_code=ABCD-EFGH")
	if got := n.wait(t, 1); got[0].Action != "device_code" {
		t.Fatalf("without a device: %+v", got)
	}
	if !auditHas(`"notified":"notify_command"`) {
		t.Fatal("audit lacks the notify_command channel")
	}

	ac := admin.NewUnixClient(addrs.AdminSocket)
	ua, _ := devicePushKey(t)
	enrollSimDevice(t, addrs, ac, "phone", &devices.PushRequest{
		Endpoint: "https://push.example.com/upABC", P256DH: base64.RawURLEncoding.EncodeToString(ua), Auth: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 16)),
	})
	for len(push.ch) > 0 {
		<-push.ch
	}
	capture("https://other.example.com/device?user_code=IJKL-MNOP")
	select {
	case <-push.ch:
	case <-time.After(e2eWait):
		t.Fatal("no push wake-up")
	}
	if !auditHas(`"notified":"device"`) {
		t.Fatal("audit lacks the device channel")
	}
	if got := n.wait(t, 1); len(got) != 1 {
		t.Fatal("the notify command ran for a login the app shows")
	}
}
