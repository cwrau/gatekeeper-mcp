package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/web"
)

const (
	sessID  = "0123456789abcdef"
	apprID  = "a1b2c3d4e5f6"
	tokenV  = "tok-9f8e7d6c5b4a39281706f5e4d3c2b1a0"
	sockEnv = "/run/user/1000/gk/env.sock"
)

type fakeClient struct {
	socket   string
	calls    []string
	register admin.RegisterRequest
	pending  []admin.PendingView
	actions  []admin.ActionView
	hosts    []admin.HostView
	err      error

	upstreamID   string
	upstreamDefs map[string]json.RawMessage
}

func (f *fakeClient) Register(r admin.RegisterRequest) (admin.RegisterResponse, error) {
	f.calls = append(f.calls, "register")
	f.register = r
	return admin.RegisterResponse{ID: sessID, Token: tokenV}, f.err
}

func (f *fakeClient) Sessions() ([]admin.SessionView, error) {
	f.calls = append(f.calls, "sessions")
	return []admin.SessionView{{ID: sessID, Label: "lab", PathMap: []session.PathPair{{Container: "/w", Host: "/h"}}}}, f.err
}

func (f *fakeClient) Revoke(id string) error {
	f.calls = append(f.calls, "revoke "+id)
	return f.err
}

func (f *fakeClient) SetUpstreams(id string, defs map[string]json.RawMessage) ([]admin.UpstreamView, error) {
	f.calls = append(f.calls, "set-upstreams "+id)
	f.upstreamID, f.upstreamDefs = id, defs
	return []admin.UpstreamView{{Name: "ha", Type: "stdio", Hash: "abcdef012345"}}, f.err
}

func (f *fakeClient) Upstreams(id string) ([]admin.UpstreamView, error) {
	f.calls = append(f.calls, "upstreams "+id)
	return []admin.UpstreamView{{Name: "ha", Type: "stdio", Hash: "abcdef012345"}}, f.err
}

func (f *fakeClient) AddHost(name string) (admin.HostAddResponse, error) {
	f.calls = append(f.calls, "add-host "+name)
	return admin.HostAddResponse{Name: name, Token: tokenV, ServerKeySHA256: fingerprintV}, f.err
}

func (f *fakeClient) Hosts() ([]admin.HostView, error) {
	f.calls = append(f.calls, "hosts")
	return f.hosts, f.err
}

func (f *fakeClient) RevokeHost(name string) error {
	f.calls = append(f.calls, "revoke-host "+name)
	return f.err
}

func (f *fakeClient) SetHostUpstreams(name string, defs map[string]json.RawMessage) ([]admin.UpstreamView, error) {
	f.calls = append(f.calls, "set-host-upstreams "+name)
	f.upstreamID, f.upstreamDefs = name, defs
	return []admin.UpstreamView{{Name: "ha", Type: "stdio", Hash: "abcdef012345"}}, f.err
}

func (f *fakeClient) HostUpstreams(name string) ([]admin.UpstreamView, error) {
	f.calls = append(f.calls, "host-upstreams "+name)
	return []admin.UpstreamView{{Name: "ha", Type: "stdio", Hash: "abcdef012345"}}, f.err
}

func (f *fakeClient) Pending() ([]admin.PendingView, error) {
	f.calls = append(f.calls, "pending")
	return f.pending, f.err
}

func (f *fakeClient) Actions() ([]admin.ActionView, error) {
	f.calls = append(f.calls, "actions")
	return f.actions, f.err
}

type harness struct {
	client         *fakeClient
	stdout, stderr bytes.Buffer
	stdin          string
	tty            bool
	env            map[string]string
	served         []string
	serveErr       error
}

func newHarness() *harness {
	return &harness{client: &fakeClient{}, env: map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"}}
}

func (h *harness) run(args ...string) int {
	return Run(args, Env{
		Stdin: strings.NewReader(h.stdin), Stdout: &h.stdout, Stderr: &h.stderr,
		Getenv:      func(k string) string { return h.env[k] },
		Interactive: func() bool { return h.tty },
		Dial: func(socket string) Client {
			h.client.socket = socket
			return h.client
		},
		Serve: func(cfg string) error {
			h.served = append(h.served, cfg)
			return h.serveErr
		},
	})
}

func decodeStdout(t *testing.T, h *harness, v any) {
	t.Helper()
	dec := json.NewDecoder(&h.stdout)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("stdout is not the expected JSON: %v", err)
	}
}

func TestUsageErrorsExitTwo(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"bogus"},
		{"help"},
		{"session"},
		{"session", "bogus"},
		{"serve", "-config"},
		{"serve", "-config", "c.yaml", "extra"},
		{"serve", "-nope"},
		{"session", "register", "-label", "x"},
		{"session", "register", "-map", "/w=/h"},
		{"session", "register", "-label", "x", "-map", "nomap"},
		{"session", "register", "-label", "x", "-map", "/w=/h", "extra"},
		{"session", "list", "extra"},
		{"session", "revoke"},
		{"session", "revoke", "a", "b"},
		{"session", "revoke", "../x"},
		{"session", "revoke", "ABCDEF"},
		{"session", "revoke", strings.Repeat("a", 65)},
		{"pending", "x"},
		{"host"},
		{"host", "bogus"},
		{"host", "add"},
		{"host", "add", "a", "b"},
		{"host", "add", "Bad_Name"},
		{"host", "list", "extra"},
		{"host", "revoke"},
		{"host", "revoke", "-yes"},
		{"host", "revoke", "a", "b"},
		{"host", "revoke", "../x"},
		{"upstream"},
		{"upstream", "bogus"},
		{"upstream", "set"},
		{"upstream", "set", "a", "b"},
		{"upstream", "set", "../x"},
		{"upstream", "list"},
		{"upstream", "list", "a", "b"},
	} {
		h := newHarness()
		if got := h.run(args...); got != ExitUsage {
			t.Fatalf("%q: exit %d, want %d (stderr %q)", args, got, ExitUsage, h.stderr.String())
		}
		if !strings.Contains(h.stderr.String(), "usage:\n  gatekeeper serve [-config FILE]") {
			t.Fatalf("%q: no usage on stderr: %q", args, h.stderr.String())
		}
		if h.stdout.Len() != 0 || len(h.client.calls) != 0 || len(h.served) != 0 {
			t.Fatalf("%q: did something: stdout %q calls %q served %q", args, h.stdout.String(), h.client.calls, h.served)
		}
	}
}

func TestSocketResolution(t *testing.T) {
	for _, tc := range []struct {
		name, flag string
		env        map[string]string
		want, err  string
	}{
		{"flag wins", "/tmp/f.sock", map[string]string{"GATEKEEPER_SOCKET": sockEnv, "XDG_RUNTIME_DIR": "/run/user/1"}, "/tmp/f.sock", ""},
		{"env next", "", map[string]string{"GATEKEEPER_SOCKET": sockEnv, "XDG_RUNTIME_DIR": "/run/user/1"}, sockEnv, ""},
		{"xdg default", "", map[string]string{"XDG_RUNTIME_DIR": "/run/user/1"}, "/run/user/1/gatekeeper/admin.sock", ""},
		{"cleaned", "/tmp//a/../f.sock", nil, "/tmp/f.sock", ""},
		{"nothing", "", nil, "", "no admin socket"},
		{"relative flag", "f.sock", nil, "", "-socket must be an absolute path"},
		{"relative env", "", map[string]string{"GATEKEEPER_SOCKET": "gk.sock"}, "", "$GATEKEEPER_SOCKET must be an absolute path"},
		{"relative xdg", "", map[string]string{"XDG_RUNTIME_DIR": "run"}, "", "$XDG_RUNTIME_DIR must be an absolute path"},
	} {
		got, err := SocketPath(tc.flag, func(k string) string { return tc.env[k] })
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) || got != "" {
				t.Fatalf("%s: SocketPath = %q, %v; want error %q", tc.name, got, err, tc.err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("%s: SocketPath = %q, %v; want %q", tc.name, got, err, tc.want)
		}
	}
	// The command uses it: no XDG_RUNTIME_DIR and nothing else is an error, not a relative socket.
	h := newHarness()
	h.env = nil
	if got := h.run("pending"); got != ExitError || !strings.Contains(h.stderr.String(), "no admin socket") || h.client.socket != "" {
		t.Fatalf("exit %d, stderr %q, dialed %q", got, h.stderr.String(), h.client.socket)
	}
	h = newHarness()
	if got := h.run("session", "list", "-socket", "/tmp/x.sock"); got != ExitOK || h.client.socket != "/tmp/x.sock" {
		t.Fatalf("exit %d, dialed %q", got, h.client.socket)
	}
}

func TestServe(t *testing.T) {
	h := newHarness()
	if got := h.run("serve", "-config", "/etc/gk.yaml"); got != ExitOK || !reflect.DeepEqual(h.served, []string{"/etc/gk.yaml"}) {
		t.Fatalf("exit %d, served %q", got, h.served)
	}
	h = newHarness()
	h.serveErr = errors.New("listen mcp: address already in use")
	if got := h.run("serve", "-config", "/etc/gk.yaml"); got != ExitError || !strings.Contains(h.stderr.String(), "gatekeeper: listen mcp: address already in use") {
		t.Fatalf("exit %d, stderr %q", got, h.stderr.String())
	}
}

func TestRegisterPrintsTokenOnlyOnStdout(t *testing.T) {
	h := newHarness()
	got := h.run("session", "register", "-label", "my box", "-profile", "strict", "-expires", "24h",
		"-map", "/workspace=/home/me/proj", "-map", "/wt=/home/me/proj-worktrees/a")
	if got != ExitOK {
		t.Fatalf("exit %d, stderr %q", got, h.stderr.String())
	}
	want := admin.RegisterRequest{Label: "my box", Profile: "strict", ExpiresIn: "24h", PathMap: []session.PathPair{
		{Container: "/workspace", Host: "/home/me/proj"}, {Container: "/wt", Host: "/home/me/proj-worktrees/a"},
	}}
	if !reflect.DeepEqual(h.client.register, want) {
		t.Fatalf("request = %+v", h.client.register)
	}
	raw := h.stdout.String()
	if !strings.HasPrefix(raw, "{\n  \"id\": \""+sessID+"\",\n  \"token\": \""+tokenV+"\"\n}\n") {
		t.Fatalf("stdout not pretty JSON: %q", raw)
	}
	var resp admin.RegisterResponse
	decodeStdout(t, h, &resp)
	if resp.Token != tokenV || resp.ID != sessID {
		t.Fatalf("response = %+v", resp)
	}
	if strings.Contains(h.stderr.String(), tokenV) {
		t.Fatalf("token on stderr: %q", h.stderr.String())
	}
	if h.client.socket != "/run/user/1000/gatekeeper/admin.sock" {
		t.Fatalf("socket = %q", h.client.socket)
	}
}

func TestListRevokePendingOutput(t *testing.T) {
	h := newHarness()
	if got := h.run("session", "list"); got != ExitOK {
		t.Fatalf("exit %d", got)
	}
	var sessions []admin.SessionView
	decodeStdout(t, h, &sessions)
	if len(sessions) != 1 || sessions[0].ID != sessID {
		t.Fatalf("sessions = %+v", sessions)
	}

	h = newHarness()
	if got := h.run("session", "revoke", sessID); got != ExitOK || !reflect.DeepEqual(h.client.calls, []string{"revoke " + sessID}) {
		t.Fatalf("exit %d, calls %q", got, h.client.calls)
	}
	var st map[string]string
	decodeStdout(t, h, &st)
	if !reflect.DeepEqual(st, map[string]string{"id": sessID, "status": "revoked"}) {
		t.Fatalf("revoke output = %v", st)
	}

	h = newHarness()
	h.client.pending = []admin.PendingView{{ID: apprID, SessionID: sessID, Tool: "git_push",
		Facts: map[string]string{"branch": "main", "message": strings.Repeat("long fact ", 500)}, ExpiresAt: time.Unix(0, 0).UTC()}}
	if got := h.run("pending"); got != ExitOK {
		t.Fatalf("exit %d", got)
	}
	var pend pendingOutput
	decodeStdout(t, h, &pend)
	if !reflect.DeepEqual(pend.Approvals, h.client.pending) || pend.Actions == nil || len(pend.Actions) != 0 {
		t.Fatalf("pending output lost data (facts must be printed in full): %+v", pend)
	}
}

func TestPendingListsOpenActions(t *testing.T) {
	h := newHarness()
	h.client.actions = []admin.ActionView{{ID: apprID, Kind: "browser_login", Summary: "kubectl-oidc_login needs a browser login at login.example.com",
		CreatedAt: time.Unix(0, 0).UTC(), ExpiresAt: time.Unix(600, 0).UTC(), URL: "https://gate.example.com/act/" + apprID}}
	if got := h.run("pending"); got != ExitOK {
		t.Fatalf("exit %d", got)
	}
	var out pendingOutput
	decodeStdout(t, h, &out)
	if out.Approvals == nil || len(out.Approvals) != 0 || !reflect.DeepEqual(out.Actions, h.client.actions) {
		t.Fatalf("pending output %+v", out)
	}
	if !slices.Equal(h.client.calls, []string{"pending", "actions"}) {
		t.Fatalf("calls %q", h.client.calls)
	}
}

func TestAdminErrorsExitOne(t *testing.T) {
	h := newHarness()
	h.client.err = &admin.Error{Status: 404, Message: "no such session"}
	if got := h.run("session", "revoke", sessID); got != ExitError {
		t.Fatalf("exit %d", got)
	}
	if h.stderr.String() != "gatekeeper: admin API: no such session (HTTP 404)\n" || h.stdout.Len() != 0 {
		t.Fatalf("stderr %q stdout %q", h.stderr.String(), h.stdout.String())
	}
}

func pendingHarness() *harness {
	h := newHarness()
	h.client.pending = []admin.PendingView{
		{ID: "ffffffffffff", Tool: "pr_merge", Facts: map[string]string{"number": "9"}},
		{ID: apprID, SessionID: sessID, Tool: "git_push", Facts: map[string]string{
			"branch": "main", "commit": "1111111111111111111111111111111111111111", "url": "github.com/cwrau/proj",
		}},
	}
	return h
}

func TestOutputEscapesDisguisingRunes(t *testing.T) {
	facts := map[string]string{
		"branch":  "main\u202etxt.exe",
		"message": "a\u200bb\u3164c\x1b[2Jd\U000E0041e\u2028f",
		"plain":   "Grüße 中文 ✓",
	}
	h := newHarness()
	h.client.pending = []admin.PendingView{{ID: apprID, Tool: "git_push", Facts: facts}}
	if got := h.run("pending"); got != ExitOK {
		t.Fatalf("exit %d", got)
	}
	raw := h.stdout.String()
	for _, r := range []string{"\u202e", "\u200b", "\u3164", "\x1b", "\U000E0041", "\u2028"} {
		if strings.Contains(raw, r) {
			t.Fatalf("raw %q in output %q", r, raw)
		}
	}
	for _, esc := range []string{"\\u202e", "\\u200b", "\\u3164", "\\u001b", "\\udb40\\udc41", "\\u2028"} {
		if !strings.Contains(raw, esc) {
			t.Fatalf("missing escape %s in %q", esc, raw)
		}
	}
	if !strings.Contains(raw, "Grüße 中文 ✓") {
		t.Fatalf("printable text was escaped: %q", raw)
	}
	var out pendingOutput
	decodeStdout(t, h, &out)
	back := out.Approvals
	if len(back) != 1 || !reflect.DeepEqual(back[0].Facts, facts) {
		t.Fatalf("escaping changed the data: %+v", back)
	}
}

func TestOutputKeepsHTMLCharacters(t *testing.T) {
	h := newHarness()
	h.client.pending = []admin.PendingView{{ID: apprID, Tool: "pr_create", Facts: map[string]string{"title": "a <b> & c"}}}
	if got := h.run("pending"); got != ExitOK {
		t.Fatalf("exit %d", got)
	}
	if raw := h.stdout.String(); !strings.Contains(raw, `"title": "a <b> & c"`) {
		t.Fatalf("HTML characters escaped: %q", raw)
	}
}

func TestReadAnswerStopsAtTheLine(t *testing.T) {
	r := strings.NewReader("yes\nrest")
	if got, err := readAnswer(r); err != nil || got != "yes" {
		t.Fatalf("readAnswer = %q, %v", got, err)
	}
	if r.Len() != len("rest") {
		t.Fatalf("read past the line: %d bytes left", r.Len())
	}
}

func TestServeDefaultConfigPath(t *testing.T) {
	for _, tc := range []struct {
		env  map[string]string
		want string
		fail bool
	}{
		{map[string]string{"XDG_CONFIG_HOME": "/x/cfg", "HOME": "/h"}, "/x/cfg/gatekeeper/config.yaml", false},
		{map[string]string{"HOME": "/h"}, "/h/.config/gatekeeper/config.yaml", false},
		{map[string]string{"XDG_CONFIG_HOME": "rel"}, "", true},
		{map[string]string{}, "", true},
	} {
		h := newHarness()
		h.env = tc.env
		got := h.run("serve")
		if tc.fail {
			if got != ExitError || len(h.served) != 0 {
				t.Fatalf("%v: exit %d, served %q", tc.env, got, h.served)
			}
			continue
		}
		if got != ExitOK || !reflect.DeepEqual(h.served, []string{tc.want}) {
			t.Fatalf("%v: exit %d, served %q, want %q", tc.env, got, h.served, tc.want)
		}
	}
}

const cliSecret = "CLI-SECRET-VALUE"

func TestUpstreamSetReadsStdinAndAcceptsTheMcpServersWrapper(t *testing.T) {
	h := newHarness()
	h.stdin = `{"mcpServers":{"ha":{"command":"npx","env":{"TOKEN":"` + cliSecret + `"}}}}`
	if got := h.run("upstream", "set", sessID); got != ExitOK {
		t.Fatalf("exit %d, stderr %q", got, h.stderr.String())
	}
	if h.client.upstreamID != sessID || len(h.client.upstreamDefs) != 1 {
		t.Fatalf("client got %q %v", h.client.upstreamID, h.client.upstreamDefs)
	}
	def, ok := h.client.upstreamDefs["ha"]
	if !ok || !strings.Contains(string(def), `"command":"npx"`) {
		t.Fatalf("definition = %s (the mcpServers wrapper must be removed)", def)
	}
	var views []admin.UpstreamView
	decodeStdout(t, h, &views)
	if len(views) != 1 || views[0].Name != "ha" {
		t.Fatalf("views = %+v", views)
	}
	if out := h.stdout.String() + h.stderr.String(); strings.Contains(out, cliSecret) {
		t.Fatalf("a secret reached the CLI output: %q", out)
	}
}

func TestUpstreamSetAcceptsABareMapFromAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "defs.json")
	if err := os.WriteFile(path, []byte(`{"a":{"command":"c"},"b":{"type":"http","url":"https://x.example/mcp"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness()
	if got := h.run("upstream", "set", "-f", path, sessID); got != ExitOK {
		t.Fatalf("exit %d, stderr %q", got, h.stderr.String())
	}
	if len(h.client.upstreamDefs) != 2 || h.client.upstreamDefs["a"] == nil || h.client.upstreamDefs["b"] == nil {
		t.Fatalf("defs = %v", h.client.upstreamDefs)
	}
}

func TestUpstreamSetRejectsInputThatIsNotAnObject(t *testing.T) {
	for _, in := range []string{`[1]`, `"x"`, `{not ` + cliSecret, `{"mcpServers":[1]}`, ``} {
		h := newHarness()
		h.stdin = in
		if got := h.run("upstream", "set", sessID); got != ExitUsage {
			t.Errorf("%q: exit %d, want %d", in, got, ExitUsage)
		}
		if len(h.client.calls) != 0 {
			t.Errorf("%q: the client was called: %v", in, h.client.calls)
		}
		if strings.Contains(h.stdout.String()+h.stderr.String(), cliSecret) {
			t.Errorf("%q: input echoed: %q", in, h.stderr.String())
		}
	}
}

// objectOfSize returns a valid JSON object definition map of exactly n bytes.
func objectOfSize(t *testing.T, n int) string {
	t.Helper()
	const prefix, suffix = `{"a":{"command":"`, `"}}`
	pad := n - len(prefix) - len(suffix)
	if pad < 0 {
		t.Fatalf("size %d too small", n)
	}
	return prefix + strings.Repeat("x", pad) + suffix
}

func TestUpstreamSetInputCap(t *testing.T) {
	over := newHarness()
	over.stdin = objectOfSize(t, maxUpstreamInput+1)
	if got := over.run("upstream", "set", sessID); got != ExitUsage || !strings.Contains(over.stderr.String(), "input is larger than 64 KiB") {
		t.Fatalf("over the cap: exit %d, stderr %q", got, over.stderr.String())
	}
	if len(over.client.calls) != 0 {
		t.Fatalf("the client was called: %v", over.client.calls)
	}
	at := newHarness()
	at.stdin = objectOfSize(t, maxUpstreamInput)
	if got := at.run("upstream", "set", sessID); got != ExitOK {
		t.Fatalf("exactly at the cap: exit %d, stderr %q", got, at.stderr.String())
	}
}

func TestUpstreamSetNullAndEmptyMcpServersAreUsageErrors(t *testing.T) {
	for _, in := range []string{`null`, `{"mcpServers":null}`, `{"mcpServers":[]}`} {
		h := newHarness()
		h.stdin = in
		if got := h.run("upstream", "set", sessID); got != ExitUsage {
			t.Errorf("%q: exit %d, want %d", in, got, ExitUsage)
		}
		if len(h.client.calls) != 0 {
			t.Errorf("%q: the client was called: %v", in, h.client.calls)
		}
	}
}

func TestUpstreamSetEmptyObjectClears(t *testing.T) {
	for _, in := range []string{`{}`, `{"mcpServers":{}}`} {
		h := newHarness()
		h.stdin = in
		if got := h.run("upstream", "set", sessID); got != ExitOK {
			t.Fatalf("%q: exit %d, stderr %q", in, got, h.stderr.String())
		}
		if len(h.client.calls) != 1 || h.client.upstreamDefs == nil || len(h.client.upstreamDefs) != 0 {
			t.Fatalf("%q: calls %v, defs %#v, want one call with an empty non-nil map", in, h.client.calls, h.client.upstreamDefs)
		}
	}
}

func TestUpstreamSetStripsMcpServersOnlyAsTheSoleKey(t *testing.T) {
	h := newHarness()
	h.stdin = `{"mcpServers":{"a":{"command":"c"}},"other":{"command":"d"}}`
	if got := h.run("upstream", "set", sessID); got != ExitOK {
		t.Fatalf("exit %d, stderr %q", got, h.stderr.String())
	}
	// Treated as a bare map; the server then rejects "mcpServers" as a name.
	if len(h.client.upstreamDefs) != 2 || h.client.upstreamDefs["mcpServers"] == nil || h.client.upstreamDefs["other"] == nil {
		t.Fatalf("defs = %v, want the bare two-key map", h.client.upstreamDefs)
	}
}

func TestUpstreamCommandsHonorSocket(t *testing.T) {
	h := newHarness()
	h.stdin = `{}`
	if got := h.run("upstream", "set", "-socket", "/tmp/s1.sock", sessID); got != ExitOK || h.client.socket != "/tmp/s1.sock" {
		t.Fatalf("set: exit %d, dialed %q", got, h.client.socket)
	}
	if got := h.run("upstream", "list", "-socket", "/tmp/s2.sock", sessID); got != ExitOK || h.client.socket != "/tmp/s2.sock" {
		t.Fatalf("list: exit %d, dialed %q", got, h.client.socket)
	}
}

func TestUpstreamSetMissingFileIsAnError(t *testing.T) {
	h := newHarness()
	if got := h.run("upstream", "set", "-f", filepath.Join(t.TempDir(), "nope.json"), sessID); got != ExitError {
		t.Fatalf("exit %d, want %d", got, ExitError)
	}
	if len(h.client.calls) != 0 {
		t.Fatalf("the client was called: %v", h.client.calls)
	}
}

func TestUpstreamList(t *testing.T) {
	h := newHarness()
	if got := h.run("upstream", "list", sessID); got != ExitOK {
		t.Fatalf("exit %d, stderr %q", got, h.stderr.String())
	}
	var views []admin.UpstreamView
	decodeStdout(t, h, &views)
	if len(views) != 1 || views[0].Type != "stdio" || len(h.client.calls) != 1 || h.client.calls[0] != "upstreams "+sessID {
		t.Fatalf("views = %+v, calls = %v", views, h.client.calls)
	}
}

func TestHostAddPrintsTokenOnce(t *testing.T) {
	h := newHarness()
	if got := h.run("host", "add", "example-host"); got != ExitOK {
		t.Fatalf("exit %d: %s", got, h.stderr.String())
	}
	if !strings.Contains(h.stdout.String(), "\n  \"name\"") {
		t.Fatalf("not pretty printed: %q", h.stdout.String())
	}
	var out admin.HostAddResponse
	decodeStdout(t, h, &out)
	if out.Name != "example-host" || out.Token != tokenV {
		t.Fatalf("stdout %+v", out)
	}
	if !reflect.DeepEqual(h.client.calls, []string{"add-host example-host"}) {
		t.Fatalf("calls %q", h.client.calls)
	}
	if strings.Contains(h.stderr.String(), tokenV) {
		t.Fatal("token on stderr")
	}
}

func TestHostAddSocketFlagAndError(t *testing.T) {
	h := newHarness()
	h.client.err = errors.New("boom")
	if got := h.run("host", "add", "-socket", "/tmp/x.sock", "example-host"); got != ExitError {
		t.Fatalf("exit %d", got)
	}
	if h.client.socket != "/tmp/x.sock" || h.stdout.Len() != 0 {
		t.Fatalf("socket %q stdout %q", h.client.socket, h.stdout.String())
	}
}

func TestHostList(t *testing.T) {
	h := newHarness()
	h.client.hosts = []admin.HostView{{Name: "example-host", Enabled: true, Enrolled: true}}
	if got := h.run("host", "list"); got != ExitOK {
		t.Fatalf("exit %d: %s", got, h.stderr.String())
	}
	var out []admin.HostView
	decodeStdout(t, h, &out)
	if len(out) != 1 || out[0].Name != "example-host" || !out[0].Enrolled {
		t.Fatalf("stdout %+v", out)
	}
}

func TestHostRevokePromptFlow(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  []string
		tty   bool
		stdin string
		exit  int
		calls []string
		err   string
	}{
		{"yes on tty", []string{"host", "revoke", "example-host"}, true, "y\n", ExitOK, []string{"hosts", "revoke-host example-host"}, ""},
		{"declined", []string{"host", "revoke", "example-host"}, true, "n\n", ExitError, []string{"hosts"}, "aborted, host example-host not revoked"},
		{"empty answer", []string{"host", "revoke", "example-host"}, true, "\n", ExitError, []string{"hosts"}, "aborted"},
		{"no tty", []string{"host", "revoke", "example-host"}, false, "y\n", ExitError, []string{"hosts"}, "refusing to revoke without a terminal"},
		{"-yes no tty", []string{"host", "revoke", "-yes", "example-host"}, false, "", ExitOK, []string{"hosts", "revoke-host example-host"}, ""},
		{"name then -yes", []string{"host", "revoke", "example-host", "-yes"}, false, "", ExitOK, []string{"hosts", "revoke-host example-host"}, ""},
		{"unknown host", []string{"host", "revoke", "-yes", "nope"}, true, "y\n", ExitError, []string{"hosts"}, "no host nope"},
	} {
		h := newHarness()
		h.client.hosts = []admin.HostView{{Name: "example-host", Enabled: true}, {Name: "other-host", Enabled: true}}
		h.tty, h.stdin = tc.tty, tc.stdin
		got := h.run(tc.args...)
		if got != tc.exit || !reflect.DeepEqual(h.client.calls, tc.calls) {
			t.Fatalf("%s: exit %d calls %q, want %d %q (stderr %q)", tc.name, got, h.client.calls, tc.exit, tc.calls, h.stderr.String())
		}
		errOut := h.stderr.String()
		if tc.err != "" && !strings.Contains(errOut, tc.err) {
			t.Fatalf("%s: stderr %q lacks %q", tc.name, errOut, tc.err)
		}
		if tc.name == "unknown host" {
			continue
		}
		if !strings.Contains(errOut, `"name": "example-host"`) || strings.Contains(errOut, "other-host") {
			t.Fatalf("%s: stderr shows the wrong host: %q", tc.name, errOut)
		}
		if prompted, want := strings.Contains(errOut, "? [y/N] "), tc.tty && !strings.Contains(strings.Join(tc.args, " "), "-yes"); prompted != want {
			t.Fatalf("%s: prompted=%v, want %v", tc.name, prompted, want)
		}
		if tc.exit == ExitOK {
			var st map[string]string
			decodeStdout(t, h, &st)
			if !reflect.DeepEqual(st, map[string]string{"name": "example-host", "status": "revoked"}) {
				t.Fatalf("%s: stdout %v", tc.name, st)
			}
		} else if h.stdout.Len() != 0 {
			t.Fatalf("%s: stdout %q on failure", tc.name, h.stdout.String())
		}
	}
}

func TestHostUpstreamsSetReadsStdinAndAcceptsTheMcpServersWrapper(t *testing.T) {
	h := newHarness()
	h.stdin = `{"mcpServers":{"ha":{"command":"npx","env":{"TOKEN":"` + cliSecret + `"}}}}`
	if got := h.run("host", "upstreams", "set", "example-host"); got != ExitOK {
		t.Fatalf("exit %d, stderr %q", got, h.stderr.String())
	}
	if h.client.upstreamID != "example-host" || len(h.client.upstreamDefs) != 1 || h.client.calls[0] != "set-host-upstreams example-host" {
		t.Fatalf("client got %q %v %v", h.client.upstreamID, h.client.upstreamDefs, h.client.calls)
	}
	if def := h.client.upstreamDefs["ha"]; !strings.Contains(string(def), `"command":"npx"`) {
		t.Fatalf("definition = %s", def)
	}
	var views []admin.UpstreamView
	decodeStdout(t, h, &views)
	if len(views) != 1 || views[0].Name != "ha" {
		t.Fatalf("views = %+v", views)
	}
	if out := h.stdout.String() + h.stderr.String(); strings.Contains(out, cliSecret) {
		t.Fatalf("a secret reached the CLI output: %q", out)
	}
}

func TestHostUpstreamsSetFromFileAndEmptyClears(t *testing.T) {
	path := filepath.Join(t.TempDir(), "defs.json")
	if err := os.WriteFile(path, []byte(`{"a":{"command":"c"},"b":{"type":"http","url":"https://x.example/mcp"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness()
	if got := h.run("host", "upstreams", "set", "-f", path, "example-host"); got != ExitOK {
		t.Fatalf("exit %d, stderr %q", got, h.stderr.String())
	}
	if len(h.client.upstreamDefs) != 2 {
		t.Fatalf("defs = %v", h.client.upstreamDefs)
	}
	cleared := newHarness()
	cleared.stdin = `{}`
	if got := cleared.run("host", "upstreams", "set", "example-host"); got != ExitOK || cleared.client.upstreamDefs == nil || len(cleared.client.upstreamDefs) != 0 {
		t.Fatalf("exit %d defs %#v", got, cleared.client.upstreamDefs)
	}
}

func TestHostUpstreamsSetRejectsBadInputWithoutCallingTheClient(t *testing.T) {
	over := objectOfSize(t, maxUpstreamInput+1)
	for name, in := range map[string]string{
		"array":         `[1]`,
		"string":        `"x"`,
		"broken":        `{not ` + cliSecret,
		"null":          `null`,
		"wrapper null":  `{"mcpServers":null}`,
		"wrapper array": `{"mcpServers":[1]}`,
		"empty":         ``,
		"over the cap":  over,
	} {
		h := newHarness()
		h.stdin = in
		if got := h.run("host", "upstreams", "set", "example-host"); got != ExitUsage {
			t.Errorf("%s: exit %d, want %d", name, got, ExitUsage)
		}
		if len(h.client.calls) != 0 {
			t.Errorf("%s: the client was called: %v", name, h.client.calls)
		}
		if strings.Contains(h.stdout.String()+h.stderr.String(), cliSecret) {
			t.Errorf("%s: input echoed", name)
		}
	}
}

func TestHostUpstreamsUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"host", "upstreams"},
		{"host", "upstreams", "bogus"},
		{"host", "upstreams", "set"},
		{"host", "upstreams", "set", "Bad_Name"},
		{"host", "upstreams", "set", "a", "b"},
		{"host", "upstreams", "list"},
		{"host", "upstreams", "list", "../x"},
		{"host", "upstreams", "list", "a", "b"},
	} {
		h := newHarness()
		h.stdin = `{}`
		if got := h.run(args...); got != ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, got, ExitUsage)
		}
		if len(h.client.calls) != 0 {
			t.Errorf("%v: the client was called", args)
		}
	}
}

func TestHostUpstreamsListAndSocket(t *testing.T) {
	h := newHarness()
	if got := h.run("host", "upstreams", "list", "-socket", "/tmp/s.sock", "example-host"); got != ExitOK || h.client.socket != "/tmp/s.sock" {
		t.Fatalf("exit %d, dialed %q, stderr %q", got, h.client.socket, h.stderr.String())
	}
	var views []admin.UpstreamView
	decodeStdout(t, h, &views)
	if len(views) != 1 || len(h.client.calls) != 1 || h.client.calls[0] != "host-upstreams example-host" {
		t.Fatalf("views %+v calls %v", views, h.client.calls)
	}
	h.stdin = `{}`
	if got := h.run("host", "upstreams", "set", "-socket", "/tmp/s2.sock", "example-host"); got != ExitOK || h.client.socket != "/tmp/s2.sock" {
		t.Fatalf("set: exit %d, dialed %q", got, h.client.socket)
	}
}

func TestHostUpstreamsClientErrorIsExitError(t *testing.T) {
	h := newHarness()
	h.client.err = errors.New("boom")
	h.stdin = `{}`
	if got := h.run("host", "upstreams", "set", "example-host"); got != ExitError {
		t.Fatalf("set: exit %d", got)
	}
	if got := h.run("host", "upstreams", "list", "example-host"); got != ExitError {
		t.Fatalf("list: exit %d", got)
	}
}

func (f *fakeClient) WebEnroll(name string) (admin.WebEnrollResponse, error) {
	f.calls = append(f.calls, "web-enroll "+name)
	return admin.WebEnrollResponse{Name: name, URL: "https://gate.example.com/enroll/" + strings.Repeat("ab", 32), ExpiresAt: time.Unix(1700000000, 0).UTC()}, f.err
}

func (f *fakeClient) WebCredentials() ([]web.CredentialView, error) {
	f.calls = append(f.calls, "web-list")
	return []web.CredentialView{{Name: "yubikey", CredentialID: "0102", BackupEligible: true}}, f.err
}

func (f *fakeClient) WebRevoke(name string) error {
	f.calls = append(f.calls, "web-revoke "+name)
	return f.err
}

func TestApproveAndDenyAreGone(t *testing.T) {
	for _, args := range [][]string{{"approve", apprID}, {"deny", apprID}, {"approve", "-yes", apprID}, {"deny", "-yes", apprID}} {
		h := pendingHarness()
		h.tty, h.stdin = true, "y\n"
		if got := h.run(args...); got != ExitUsage || !strings.Contains(h.stderr.String(), "unknown command") {
			t.Fatalf("%q: exit %d stderr %q", args, got, h.stderr.String())
		}
		if len(h.client.calls) != 0 {
			t.Fatalf("%q: called %q", args, h.client.calls)
		}
	}
	if strings.Contains(usageText, "approve") || strings.Contains(usageText, "gatekeeper deny") {
		t.Fatalf("usage still offers deciding: %s", usageText)
	}
}

func TestWebEnrollNeedsATerminal(t *testing.T) {
	h := newHarness()
	if got := h.run("web", "enroll", "yubikey"); got != ExitError || !strings.Contains(h.stderr.String(), "terminal") || len(h.client.calls) != 0 {
		t.Fatalf("exit %d calls %q stderr %q", got, h.client.calls, h.stderr.String())
	}
	h = newHarness()
	h.tty = true
	if got := h.run("web", "enroll", "-yes", "yubikey"); got != ExitUsage {
		t.Fatalf("-yes accepted: %d", got)
	}
	h = newHarness()
	h.tty = true
	if got := h.run("web", "enroll", "yubikey"); got != ExitOK || !reflect.DeepEqual(h.client.calls, []string{"web-enroll yubikey"}) {
		t.Fatalf("exit %d calls %q stderr %q", got, h.client.calls, h.stderr.String())
	}
	var out admin.WebEnrollResponse
	decodeStdout(t, h, &out)
	if out.Name != "yubikey" || !strings.HasPrefix(out.URL, "https://gate.example.com/enroll/") {
		t.Fatalf("stdout %+v", out)
	}
}

func TestWebListAndRevoke(t *testing.T) {
	h := newHarness()
	if got := h.run("web", "list"); got != ExitOK || !strings.Contains(h.stdout.String(), `"backup_eligible": true`) {
		t.Fatalf("list: %d %q", got, h.stdout.String())
	}
	h = newHarness()
	if got := h.run("web", "revoke", "yubikey"); got != ExitError || len(h.client.calls) != 0 {
		t.Fatalf("revoke without terminal: %d %q", got, h.client.calls)
	}
	h = newHarness()
	h.tty, h.stdin = true, "y\n"
	if got := h.run("web", "revoke", "yubikey"); got != ExitOK || !reflect.DeepEqual(h.client.calls, []string{"web-list", "web-revoke yubikey"}) {
		t.Fatalf("revoke: %d %q %q", got, h.client.calls, h.stderr.String())
	}
	h = newHarness()
	h.tty, h.stdin = true, "n\n"
	if got := h.run("web", "revoke", "yubikey"); got != ExitError || !reflect.DeepEqual(h.client.calls, []string{"web-list"}) {
		t.Fatalf("declined revoke: %d %q", got, h.client.calls)
	}
	h = newHarness()
	h.tty, h.stdin = true, "y\n"
	if got := h.run("web", "revoke", "nope"); got != ExitError || !strings.Contains(h.stderr.String(), "no passkey nope") {
		t.Fatalf("unknown: %d %q", got, h.stderr.String())
	}
	for _, args := range [][]string{{"web"}, {"web", "bogus"}, {"web", "enroll"}, {"web", "enroll", "Bad"}, {"web", "enroll", "a", "b"}, {"web", "list", "x"}, {"web", "revoke"}, {"web", "revoke", "../x"}} {
		h := newHarness()
		h.tty = true
		if got := h.run(args...); got != ExitUsage || len(h.client.calls) != 0 {
			t.Errorf("%q: %d %q", args, got, h.client.calls)
		}
	}
}

func TestRegisterSandboxedFlag(t *testing.T) {
	for _, c := range []struct {
		args []string
		want *bool
	}{
		{nil, nil},
		{[]string{"-sandboxed=false"}, new(false)},
		{[]string{"-sandboxed=true"}, new(true)},
		{[]string{"-sandboxed"}, new(true)},
	} {
		h := newHarness()
		args := append([]string{"session", "register", "-label", "l", "-map", "/w=/h"}, c.args...)
		if got := h.run(args...); got != ExitOK {
			t.Fatalf("%v: exit %d, stderr %q", c.args, got, h.stderr.String())
		}
		if !reflect.DeepEqual(h.client.register.Sandboxed, c.want) {
			t.Fatalf("%v: sandboxed = %v", c.args, h.client.register.Sandboxed)
		}
	}
}
