package cli

import (
	"errors"
	"reflect"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
)

func (f *fakeClient) PruneHost(name string) (admin.HostPruneResponse, error) {
	f.calls = append(f.calls, "prune-host "+name)
	return admin.HostPruneResponse{Removed: 2, Busy: 1}, f.err
}

func TestHostPrunePrintsTheResult(t *testing.T) {
	h := newHarness()
	if got := h.run("host", "prune", "-socket", "/tmp/x.sock", "example-host"); got != ExitOK {
		t.Fatalf("exit %d: %s", got, h.stderr.String())
	}
	var out struct {
		Name    string `json:"name"`
		Removed int    `json:"removed"`
		Busy    int    `json:"busy"`
	}
	decodeStdout(t, h, &out)
	if out.Name != "example-host" || out.Removed != 2 || out.Busy != 1 {
		t.Fatalf("stdout %+v", out)
	}
	if !reflect.DeepEqual(h.client.calls, []string{"prune-host example-host"}) || h.client.socket != "/tmp/x.sock" {
		t.Fatalf("calls %q socket %q", h.client.calls, h.client.socket)
	}
}

func TestHostPruneUsageAndErrors(t *testing.T) {
	for _, args := range [][]string{{"host", "prune"}, {"host", "prune", "a", "b"}, {"host", "prune", "../x"}} {
		h := newHarness()
		if got := h.run(args...); got != ExitUsage {
			t.Errorf("%v: exit %d", args, got)
		}
	}
	h := newHarness()
	h.client.err = errors.New("boom")
	if got := h.run("host", "prune", "example-host"); got != ExitError || h.stdout.Len() != 0 {
		t.Fatalf("exit %d stdout %q", got, h.stdout.String())
	}
}
