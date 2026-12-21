package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/agentid"
	"github.com/cwrau/gatekeeper-mcp/internal/browserrelay"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
)

func relayConfigYAML(dir string) string {
	return configYAML(dir) + "browser_relay:\n  origins:\n    - https://issuer.example.com\n  local_opener:\n    - my-opener\n  helper: " + filepath.Join(dir, "bin", browserrelay.HelperName) + "\n"
}

func writeHelper(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bin", browserrelay.HelperName), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestBrowserRelayRefusesToStartWithoutHelper(t *testing.T) {
	dir := privateDir(t)
	writeFile(t, filepath.Join(dir, "c.yaml"), relayConfigYAML(dir))
	err := RunWith(context.Background(), Options{ConfigPath: filepath.Join(dir, "c.yaml"), Listen: &Addrs{MCP: "127.0.0.1:0", Web: "127.0.0.1:0"}})
	if err == nil || !strings.Contains(err.Error(), "browser relay helper") {
		t.Fatalf("start without helper: %v", err)
	}
}

func TestBrowserRelayOffByDefaultHasNoSocket(t *testing.T) {
	dir := privateDir(t)
	writeFile(t, filepath.Join(dir, "c.yaml"), configYAML(dir))
	startApp(t, dir, nil)
	if _, err := os.Lstat(filepath.Join(dir, "run", "browser.sock")); !os.IsNotExist(err) {
		t.Fatalf("browser socket exists with the relay off: %v", err)
	}
}

func TestBrowserRelaySocketTakesCaptures(t *testing.T) {
	dir := privateDir(t)
	writeFile(t, filepath.Join(dir, "c.yaml"), relayConfigYAML(dir))
	writeHelper(t, dir)
	opened := make(chan string, 4)
	startApp(t, dir, func(o *Options) {
		o.BrowserOpen = func(_ context.Context, argv []string, u, _ string) error {
			opened <- strings.Join(argv, " ") + " " + u
			return nil
		}
	})
	sock := filepath.Join(dir, "run", "browser.sock")
	var stderr bytes.Buffer
	rc := browserrelay.RunHelper(browserrelay.HelperEnv{
		Args: []string{"https://elsewhere.example.com/login"}, Environ: []string{agentid.Env + "=1", browserrelay.SocketEnv + "=" + sock}, Stderr: &stderr,
		Run: func(string, []string, []string) int { t.Fatal("fallback ran"); return 1 },
	})
	if rc != 0 {
		t.Fatalf("helper rc %d: %s", rc, stderr.String())
	}
	select {
	case got := <-opened:
		if got != "my-opener https://elsewhere.example.com/login" {
			t.Fatalf("opened %q", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("not opened locally")
	}
	audit, err := os.ReadFile(filepath.Join(dir, "state", "audit.jsonl"))
	if err != nil || !strings.Contains(string(audit), `"phase":"browser_capture"`) || strings.Contains(string(audit), "elsewhere.example.com/login") {
		t.Fatalf("audit: %v %s", err, audit)
	}
}

func TestBrowserEnvForStdioUpstreams(t *testing.T) {
	dir := privateDir(t)
	p := filepath.Join(dir, "c.yaml")
	writeFile(t, p, relayConfigYAML(dir))
	cfg, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	env := browserEnv(cfg)
	if len(env) != 4 || !strings.HasPrefix(env[0], "BROWSER=") || !strings.HasSuffix(env[0], "/"+browserrelay.HelperName) || env[3] != browserrelay.SocketEnv+"="+filepath.Join(dir, "run", "browser.sock") {
		t.Fatalf("env %v", env)
	}
	writeFile(t, p, configYAML(dir))
	if cfg, err = policy.Load(p); err != nil || browserEnv(cfg) != nil {
		t.Fatalf("relay off must add no env: %v", err)
	}
}

func TestBrowserRelayRestartOnly(t *testing.T) {
	dir := privateDir(t)
	p := filepath.Join(dir, "c.yaml")
	writeFile(t, p, configYAML(dir))
	off, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, p, relayConfigYAML(dir))
	on, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(restartOnly(off, on), ",")
	if !strings.Contains(got, "browser_relay.origins") || !strings.Contains(got, "browser_relay.socket") {
		t.Fatalf("restart-only %q", got)
	}
}
