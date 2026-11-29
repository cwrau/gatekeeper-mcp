package cli

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
)

const fingerprintV = "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b"

func (f *fakeClient) ServerKey() (admin.ServerKeyResponse, error) {
	f.calls = append(f.calls, "server-key")
	return admin.ServerKeyResponse{ServerKeySHA256: fingerprintV}, f.err
}

func TestHostAddPrintsTheServerKeyFingerprint(t *testing.T) {
	h := newHarness()
	if got := h.run("host", "add", "example-host"); got != ExitOK {
		t.Fatalf("exit %d: %s", got, h.stderr.String())
	}
	var out admin.HostAddResponse
	decodeStdout(t, h, &out)
	if out.ServerKeySHA256 != fingerprintV || out.Token != tokenV {
		t.Fatalf("stdout %+v", out)
	}
}

func TestHostServerKeyPrintsOnlyTheFingerprint(t *testing.T) {
	h := newHarness()
	if got := h.run("host", "server-key"); got != ExitOK {
		t.Fatalf("exit %d: %s", got, h.stderr.String())
	}
	raw := h.stdout.String()
	var out admin.ServerKeyResponse
	decodeStdout(t, h, &out)
	if out.ServerKeySHA256 != fingerprintV {
		t.Fatalf("stdout %+v", out)
	}
	if !strings.Contains(raw, "\n  \"server_key_sha256\"") {
		t.Fatalf("not pretty printed: %q", raw)
	}
	if !reflect.DeepEqual(h.client.calls, []string{"server-key"}) {
		t.Fatalf("calls %q", h.client.calls)
	}
}

func TestHostServerKeyRejectsArguments(t *testing.T) {
	h := newHarness()
	if got := h.run("host", "server-key", "extra"); got != ExitUsage {
		t.Fatalf("exit %d", got)
	}
	if len(h.client.calls) != 0 {
		t.Fatalf("calls %q", h.client.calls)
	}
}

func TestRemoteServeVerifyFlags(t *testing.T) {
	m := newFakeMain(t)
	e := enrolled(t, m)
	rel := "relative/path"
	abs := filepath.Join(t.TempDir(), "missing")
	cases := map[string][]string{
		"both given":         {"-verify-gnupghome", t.TempDir(), "-verify-ssh-signers", abs},
		"relative gnupghome": {"-verify-gnupghome", rel},
		"relative signers":   {"-verify-ssh-signers", rel},
		"missing signers":    {"-verify-ssh-signers", abs},
		"missing gnupghome":  {"-verify-gnupghome", abs},
	}
	for name, extra := range cases {
		args := append([]string{"remote", "serve", "-listen", "127.0.0.1:0"}, extra...)
		if code := e.run(args...); code == ExitOK {
			t.Errorf("%s: accepted", name)
		}
	}
}
