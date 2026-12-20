package cli

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/agentid"
)

const routeModeEnv = "GK_CLI_TEST_ROUTE"

func TestMain(m *testing.M) {
	if os.Getenv(routeModeEnv) == "1" {
		os.Exit(Run(os.Args[1:], Env{Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv, Environ: os.Environ}))
	}
	os.Exit(m.Run())
}

func TestSSHUsesTheSocketOnlyForAgentsAndOnlyWhileItAnswers(t *testing.T) {
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh is not installed")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "gk-route-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Mkdir(filepath.Join(dir, "gatekeeper"), 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "gatekeeper", "ssh-agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	config := func(name, program string) string {
		p := filepath.Join(dir, name)
		body := "Match exec \"" + program + " ssh-route 2>/dev/null\"\n    IdentityAgent " + sock + "\nMatch all\n\nHost *\n    User someone\n"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	conf, missing := config("config", exe), config("missing", "/nonexistent/gatekeeper")
	routed := func(conf, agent string) bool {
		t.Helper()
		cmd := exec.Command(ssh, "-G", "-T", "-F", conf, "git.example.com")
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "SHELL=/bin/sh", routeModeEnv + "=1", "XDG_RUNTIME_DIR=" + dir, agentid.Env + "=" + agent}
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil || stderr.String() != "" {
			t.Fatalf("ssh: %v %q", err, stderr.String())
		}
		if !strings.Contains(string(out), "\nuser someone\n") {
			t.Fatalf("the rest of the config is not used: %s", out)
		}
		return strings.Contains(string(out), "identityagent "+sock)
	}
	if !routed(conf, "1") {
		t.Error("an agent is not routed")
	}
	if routed(conf, "0") {
		t.Error("your own ssh is routed")
	}
	if routed(missing, "1") {
		t.Error("routed without gatekeeper installed")
	}
	_ = ln.Close()
	if routed(conf, "1") {
		t.Error("routed while gatekeeper is down")
	}
}

func TestSSHRouteUsage(t *testing.T) {
	h := newHarness()
	if code := h.run("ssh-route", "x"); code != ExitUsage {
		t.Errorf("extra argument: %d", code)
	}
	h = newHarness()
	h.env = nil
	if code := h.run("ssh-route"); code != ExitError || h.stderr.Len() != 0 {
		t.Errorf("no runtime dir: %d %q", code, h.stderr.String())
	}
}
