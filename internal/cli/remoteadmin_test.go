package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func unixClient(sock string) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
}

func TestDefaultRemoteAdminSocket(t *testing.T) {
	get := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if got, ok := defaultRemoteAdminSocket(get(map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"})); !ok || got != "/run/user/1000/gatekeeper-remote/admin.sock" {
		t.Fatalf("%q %v", got, ok)
	}
	for _, v := range []string{"", "relative/dir"} {
		if got, ok := defaultRemoteAdminSocket(get(map[string]string{"XDG_RUNTIME_DIR": v})); ok {
			t.Fatalf("XDG_RUNTIME_DIR %q gave %q", v, got)
		}
	}
}

func TestRemoteServeRefusesARelativeAdminSocket(t *testing.T) {
	e := newRemoteEnv(t)
	if code := e.run("remote", "serve", "-listen", "127.0.0.1:0", "-admin-socket", "admin.sock"); code != ExitUsage {
		t.Fatalf("code %d %s", code, e.stderr.String())
	}
}

func TestRemoteServeServesTheAdminSocket(t *testing.T) {
	m := newFakeMain(t)
	e := enrolled(t, m)
	sock := filepath.Join(e.home, "run", "gatekeeper-remote", "admin.sock")
	ctx, cancel := context.WithCancel(context.Background())
	oldCtx, oldReady := remoteServeContext, remoteServeReady
	remoteServeContext = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	ready := make(chan struct{})
	remoteServeReady = func() { close(ready) }
	t.Cleanup(func() { remoteServeContext, remoteServeReady = oldCtx, oldReady })
	done := make(chan int, 1)
	go func() { done <- e.run("remote", "serve", "-listen", "127.0.0.1:0", "-admin-socket", sock) }()
	select {
	case <-ready:
	case code := <-done:
		t.Fatalf("serve ended early: %d %s", code, e.stderr.String())
	}

	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o600 || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Dir(sock)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir %v %v", fi, err)
	}
	c := unixClient(sock)
	body := `{"label":"aoe:one","path_map":[{"container":"/workspace","host":"` + filepath.Join(e.home, "proj") + `"}]}`
	resp, err := c.Post("http://admin/sessions", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var reg struct{ ID, Token string }
	if resp.StatusCode != http.StatusCreated || json.Unmarshal(raw, &reg) != nil || reg.ID == "" || reg.Token == "" {
		t.Fatalf("register %d %s", resp.StatusCode, raw)
	}
	resp, err = c.Get("http://admin/sessions")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Contains(raw, []byte(reg.ID)) || bytes.Contains(raw, []byte(reg.Token)) {
		t.Fatalf("list %s", raw)
	}
	req, _ := http.NewRequest(http.MethodDelete, "http://admin/sessions/"+reg.ID, nil)
	resp, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete %d", resp.StatusCode)
	}

	cancel()
	if code := <-done; code != ExitOK {
		t.Fatalf("exit %d %s", code, e.stderr.String())
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("the socket stayed: %v", err)
	}
}
