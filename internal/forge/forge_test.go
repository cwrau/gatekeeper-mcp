package forge

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

type call struct {
	name string
	args []string
}

type fakeRunner struct {
	t         *testing.T
	mu        sync.Mutex
	calls     []call
	responses map[string]string
	errs      map[string]error
}

func newFake(t *testing.T, responses map[string]string) *fakeRunner {
	t.Helper()
	return &fakeRunner{t: t, responses: responses, errs: map[string]error{}}
}

// Output picks the response whose key is the longest substring of the joined
// args and fails the test on a call nothing matches.
func (f *fakeRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call{name, slices.Clone(args)})
	joined := name + " " + strings.Join(args, " ")
	bestLen := -1
	var out string
	var err error
	for k, v := range f.responses {
		if strings.Contains(joined, k) && len(k) > bestLen {
			bestLen, out, err = len(k), v, nil
		}
	}
	for k, e := range f.errs {
		if strings.Contains(joined, k) && len(k) >= bestLen {
			bestLen, out, err = len(k), "", e
		}
	}
	if bestLen < 0 {
		f.t.Errorf("unexpected call: %s", joined)
		return nil, errors.New("unexpected call: " + joined)
	}
	return []byte(out), err
}

func (f *fakeRunner) argv(i int) []string {
	f.t.Helper()
	if i < 0 {
		i += len(f.calls)
	}
	if i < 0 || i >= len(f.calls) {
		f.t.Fatalf("call %d does not exist (%d calls)", i, len(f.calls))
	}
	return append([]string{f.calls[i].name}, f.calls[i].args...)
}

func assertArgv(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("argv mismatch\n got: %q\nwant: %q", got, want)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var hostile = map[string]string{
	"dash":        "-x",
	"double dash": "--web",
	"dash only":   "-",
	"newlines":    "line1\nline2\r\nline3",
	"quotes":      "a\"b'c`d",
	"equals":      "--title=evil",
	"spaces":      "a b  c",
	"unicode":     "ünï😀 日本",
	"empty":       "",
	"long":        strings.Repeat("x", 16<<10),
}

func TestCheckFourEyes(t *testing.T) {
	ok := Review{Author: "alice", Self: "me", HeadSHA: "h", Approvers: []string{"bob"}}
	if err := CheckFourEyes(ok); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Review){
		"no approvers":           func(r *Review) { r.Approvers = nil },
		"problem":                func(r *Review) { r.Problem = "cannot verify" },
		"empty head":             func(r *Review) { r.HeadSHA = "" },
		"empty author":           func(r *Review) { r.Author = "" },
		"empty self":             func(r *Review) { r.Self = "" },
		"only author approves":   func(r *Review) { r.Approvers = []string{"alice"} },
		"author case differs":    func(r *Review) { r.Approvers = []string{"ALICE"} },
		"only self approves":     func(r *Review) { r.Approvers = []string{"Me"} },
		"only empty login":       func(r *Review) { r.Approvers = []string{""} },
		"author, self and empty": func(r *Review) { r.Approvers = []string{"alice", "me", ""} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := ok
			r.Approvers = slices.Clone(ok.Approvers)
			mutate(&r)
			if err := CheckFourEyes(r); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	err := CheckFourEyes(Review{Problem: "cannot verify", Author: "alice", Self: "me", HeadSHA: "h", Approvers: []string{"bob"}})
	if err == nil || !strings.Contains(err.Error(), "cannot verify") {
		t.Fatalf("problem ignored: %v", err)
	}
	r := ok
	r.Approvers = []string{"alice", "bob"}
	if err := CheckFourEyes(r); err != nil {
		t.Fatalf("valid second approver rejected: %v", err)
	}
}

func TestDecodeJSON(t *testing.T) {
	type doc struct {
		State string `json:"state"`
		Items []struct {
			K string `json:"k"`
		} `json:"items"`
	}
	good := []string{
		`{"state":"OPEN"}`,
		`{}`,
		`{"items":[],"state":"x"}`,
		`{"items":[{},{}],"state":"x"}`,
		`{"state":"OPEN","items":[{"k":"a"},{"k":"b"}]}`,
		`{"items":[{"k":"a"},{"k":"a"}],"state":"x"}`,
		` {"state":"OPEN"}` + "\n",
	}
	for _, in := range good {
		var d doc
		if err := decodeJSON([]byte(in), &d); err != nil {
			t.Errorf("%q: %v", in, err)
		}
	}
	bad := map[string]string{
		"empty":             ``,
		"garbled":           `{"state":`,
		"truncated array":   `{"items":[{"k":"a"},`,
		"trailing value":    `{"state":"OPEN"}{"state":"OPEN"}`,
		"trailing garbage":  `{"state":"OPEN"} x`,
		"duplicate":         `{"state":"MERGED","state":"OPEN"}`,
		"duplicate case":    `{"state":"MERGED","State":"OPEN"}`,
		"nested duplicate":  `{"items":[{"k":"a","k":"b"}]}`,
		"duplicate after":   `{"items":[{"k":"a"}],"state":"a","state":"b"}`,
		"not an object":     `[]`,
		"null is not typed": `nul`,
		"long s variant":    `{"state":"MERGED","\u017ftate":"OPEN"}`,
		"kelvin variant":    `{"k":"a","\u212a":"b"}`,
		"kelvin upper":      `{"K":"a","\u212a":"b"}`,
		"nested long s":     `{"items":[{"k":"a","\u212a":"b"}]}`,
	}
	for name, in := range bad {
		t.Run(name, func(t *testing.T) {
			var d doc
			if err := decodeJSON([]byte(in), &d); err == nil {
				t.Fatalf("%q accepted", in)
			}
		})
	}
}

// --- OSRunner ---

func isolatedTmp(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	return tmp
}

func assertNoScratchLeft(t *testing.T, tmp string) {
	t.Helper()
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("scratch dirs left behind: %v", entries)
	}
}

// installFake puts an executable shell script called name first on PATH and
// returns a path prefix the script can use via $FAKE_REC for recording.
func installFake(t *testing.T, name, script string) string {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	rec := filepath.Join(t.TempDir(), "rec")
	t.Setenv("FAKE_REC", rec)
	return rec
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestOSRunnerEnvironmentAndCwd(t *testing.T) {
	tmp := isolatedTmp(t)
	t.Setenv("GH_PROMPT_DISABLED", "0")
	t.Setenv("NO_COLOR", "")
	rec := installFake(t, "gh", `printf '%s\n' "$@" > "$FAKE_REC.argv"
pwd -P > "$FAKE_REC.cwd"
printf '%s' "$(ls -A)" > "$FAKE_REC.ls"
env > "$FAKE_REC.env"
echo out
`)
	args := []string{"pr", "view", "--title=a b", "--x=y=z", "-"}
	out, err := OSRunner{}.Output(context.Background(), "gh", args...)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "out\n" {
		t.Fatalf("out = %q", out)
	}
	assertArgv(t, strings.Split(strings.TrimSuffix(readFile(t, rec+".argv"), "\n"), "\n"), args)
	cwd := strings.TrimSpace(readFile(t, rec+".cwd"))
	realTmp, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(cwd) != realTmp {
		t.Fatalf("cwd %q is not a fresh dir directly in %q", cwd, realTmp)
	}
	if _, err := os.Stat(cwd); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("scratch dir not removed: %v", err)
	}
	if ls := readFile(t, rec+".ls"); ls != "" {
		t.Fatalf("cwd not empty: %q", ls)
	}
	assertNoScratchLeft(t, tmp)
	env := map[string]string{}
	for l := range strings.SplitSeq(readFile(t, rec+".env"), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			env[k] = v
		}
	}
	for _, kv := range runnerEnv {
		k, v, _ := strings.Cut(kv, "=")
		if env[k] != v {
			t.Errorf("env %s = %q, want %q", k, env[k], v)
		}
	}
	if env["HOME"] != os.Getenv("HOME") || env["PATH"] == "" {
		t.Errorf("host environment not passed through: HOME=%q", env["HOME"])
	}
}

func TestOSRunnerStdinIsEmpty(t *testing.T) {
	tmp := isolatedTmp(t)
	rec := installFake(t, "glab", `cat > "$FAKE_REC.stdin"
echo done
`)
	if _, err := (OSRunner{}).Output(context.Background(), "glab", "x"); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, rec+".stdin"); got != "" {
		t.Fatalf("stdin = %q, want EOF", got)
	}
	assertNoScratchLeft(t, tmp)
}

func TestOSRunnerStdoutCap(t *testing.T) {
	tmp := isolatedTmp(t)
	installFake(t, "gh", `if [ "$FAKE_N" = infinite ]; then exec yes; fi
exec head -c "$FAKE_N" /dev/zero
`)
	t.Run("exactly at cap", func(t *testing.T) {
		t.Setenv("FAKE_N", strconv.Itoa(8<<20))
		out, err := OSRunner{}.Output(context.Background(), "gh")
		if err != nil || len(out) != 8<<20 {
			t.Fatalf("len=%d err=%v", len(out), err)
		}
	})
	t.Run("one over cap", func(t *testing.T) {
		t.Setenv("FAKE_N", strconv.Itoa(8<<20+1))
		out, err := OSRunner{}.Output(context.Background(), "gh")
		if err == nil || !strings.Contains(err.Error(), "output exceeds") || out != nil {
			t.Fatalf("len=%d err=%v", len(out), err)
		}
	})
	t.Run("endless output is killed", func(t *testing.T) {
		t.Setenv("FAKE_N", "infinite")
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		start := time.Now()
		_, err := OSRunner{}.Output(ctx, "gh")
		if err == nil || !strings.Contains(err.Error(), "output exceeds") {
			t.Fatalf("err=%v", err)
		}
		if time.Since(start) > 10*time.Second {
			t.Fatalf("took %v", time.Since(start))
		}
	})
	assertNoScratchLeft(t, tmp)
}

func TestOSRunnerStderrScrubbedAndTruncated(t *testing.T) {
	tmp := isolatedTmp(t)
	t.Setenv("HOME", "/home/someone")
	installFake(t, "gh", `case "$FAKE_MODE" in
home) printf 'open /home/someone/.config/gh/hosts.yml: denied\n' >&2; pwd -P >&2 ;;
long) head -c 1048576 /dev/zero | tr '\0' x >&2 ;;
ctrl) printf 'a\033[31mred\033[0m\001b\n' >&2 ;;
utf8) printf '\377\376ok' >&2 ;;
esac
exit 3
`)
	run := func(mode string) error {
		t.Setenv("FAKE_MODE", mode)
		out, err := OSRunner{}.Output(context.Background(), "gh")
		if err == nil || out != nil {
			t.Fatalf("mode %s: out=%q err=%v", mode, out, err)
		}
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 3 {
			t.Fatalf("mode %s: exit error lost: %v", mode, err)
		}
		return err
	}
	err := run("home")
	if !strings.Contains(err.Error(), "~/.config/gh/hosts.yml") || strings.Contains(err.Error(), "/home/someone") {
		t.Fatalf("home not scrubbed: %v", err)
	}
	if !strings.Contains(err.Error(), "<tmp>") || strings.Contains(err.Error(), tmp) {
		t.Fatalf("scratch path leaked: %v", err)
	}
	err = run("long")
	prefix := "gh: exit status 3: "
	msg, ok := strings.CutPrefix(err.Error(), prefix)
	if !ok || utf8.RuneCountInString(msg) != 500 {
		t.Fatalf("message len = %d (ok=%v)", utf8.RuneCountInString(msg), ok)
	}
	err = run("ctrl")
	if strings.ContainsAny(err.Error(), "\x1b\x01") {
		t.Fatalf("control characters kept: %q", err)
	}
	err = run("utf8")
	if !utf8.ValidString(err.Error()) {
		t.Fatalf("invalid UTF-8 kept: %q", err)
	}
	assertNoScratchLeft(t, tmp)
}

func TestScrubKeepsHomeIntactWhenUnsafe(t *testing.T) {
	t.Setenv("HOME", "/")
	if got := scrub("/etc/passwd", "/scratch"); got != "/etc/passwd" {
		t.Fatalf("got %q", got)
	}
	t.Setenv("HOME", "")
	if got := scrub("x/y", "/scratch"); got != "x/y" {
		t.Fatalf("got %q", got)
	}
}

func processAlive(pid int) bool {
	if err := syscall.Kill(pid, 0); err != nil {
		return false
	}
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	// state is the field after the parenthesised command name
	rest := stat[strings.LastIndexByte(string(stat), ')')+2:]
	return len(rest) > 0 && rest[0] != 'Z'
}

func TestOSRunnerTimeoutKillsWholeProcessGroup(t *testing.T) {
	tmp := isolatedTmp(t)
	rec := installFake(t, "gh", `sleep 60 &
echo $! > "$FAKE_REC.pid"
wait
`)
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := OSRunner{}.Output(ctx, "gh")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("hung for %v", time.Since(start))
	}
	pid, convErr := strconv.Atoi(strings.TrimSpace(readFile(t, rec+".pid")))
	if convErr != nil {
		t.Fatal(convErr)
	}
	deadline := time.Now().Add(3 * time.Second)
	for processAlive(pid) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("grandchild %d survived", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
	assertNoScratchLeft(t, tmp)
}

func TestOSRunnerCancel(t *testing.T) {
	tmp := isolatedTmp(t)
	installFake(t, "gh", "exec sleep 60\n")
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	if _, err := (OSRunner{}).Output(ctx, "gh"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if _, err := (OSRunner{}).Output(ctx, "gh"); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-cancelled: err = %v", err)
	}
	assertNoScratchLeft(t, tmp)
}

func TestOSRunnerMissingBinary(t *testing.T) {
	tmp := isolatedTmp(t)
	t.Setenv("PATH", t.TempDir())
	_, err := OSRunner{}.Output(context.Background(), "gh", "pr")
	if !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	assertNoScratchLeft(t, tmp)
}

func TestOSRunnerReportsScratchRemovalFailure(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("chmod based test needs a non-root user")
	}
	tmp := isolatedTmp(t)
	t.Cleanup(func() {
		subs, err := filepath.Glob(filepath.Join(tmp, "*", "sub"))
		if err != nil {
			t.Error(err)
		}
		for _, s := range subs {
			if err := os.Chmod(s, 0o700); err != nil {
				t.Error(err)
			}
		}
	})
	installFake(t, "gh", `mkdir sub && touch sub/f && chmod 500 sub
echo out
`)
	out, err := OSRunner{}.Output(context.Background(), "gh")
	if err == nil || !strings.Contains(err.Error(), "remove scratch dir") || out != nil {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

func TestDecodeJSONFoldsKeysLikeEncodingJSON(t *testing.T) {
	type doc struct {
		State string `json:"state"`
	}
	// Premise: encoding/json really merges these keys, last one wins.
	var d doc
	if err := json.Unmarshal([]byte(`{"state":"MERGED","\u017ftate":"OPEN"}`), &d); err != nil || d.State != "OPEN" {
		t.Fatalf("premise broken: %+v %v", d, err)
	}
	for _, in := range []string{`{"state":"MERGED","\u017ftate":"OPEN"}`, `{"\u017ftate":"OPEN","STATE":"MERGED"}`} {
		var d doc
		if err := decodeJSON([]byte(in), &d); err == nil {
			t.Errorf("%s accepted as %+v", in, d)
		}
	}
	for _, in := range []string{`{"state":"a","stat":"b"}`, `{"state":"a","states":"b"}`, `{"k":"a","l":"b"}`, `{"\u017ftate":"a","other":"b"}`, `{"a":{"k":1},"b":{"k":2}}`} {
		var d doc
		if err := decodeJSON([]byte(in), &d); err != nil {
			t.Errorf("%s rejected: %v", in, err)
		}
	}
	if got, want := foldKey("\u017ftate"), foldKey("STATE"); got != want {
		t.Errorf("fold(%q) = %q, want %q", "\u017ftate", got, want)
	}
}

func TestOSRunnerStderrCapAppliesBeforeScrubbing(t *testing.T) {
	tmp := isolatedTmp(t)
	t.Setenv("HOME", "/home/someone")
	// Control characters are dropped by scrub, so only the raw stderr cap
	// decides whether the trailing marker can reach the 500-char message.
	installFake(t, "gh", `printf 'open /home/someone/x: ' >&2
head -c "$FAKE_N" /dev/zero | tr '\0' '\001' >&2
printf ENDMARKER >&2
exit 1
`)
	run := func(n int) string {
		t.Setenv("FAKE_N", strconv.Itoa(n))
		_, err := OSRunner{}.Output(context.Background(), "gh")
		if err == nil {
			t.Fatal("no error")
		}
		return err.Error()
	}
	if msg := run(1000); !strings.Contains(msg, "ENDMARKER") {
		t.Fatalf("control experiment: marker missing for small stderr: %q", msg)
	}
	msg := run(70 << 10)
	if strings.Contains(msg, "ENDMARKER") {
		t.Fatalf("marker beyond the 64 KiB stderr cap reached the error: %q", msg)
	}
	if !strings.Contains(msg, "~/x") || strings.Contains(msg, "/home/someone") {
		t.Fatalf("not home-scrubbed: %q", msg)
	}
	if len(msg) > len("gh: exit status 1: ")+500 {
		t.Fatalf("error not bounded: %d bytes", len(msg))
	}
	assertNoScratchLeft(t, tmp)
}

func TestScrubConfigDirsAndUnsafeHome(t *testing.T) {
	t.Setenv("HOME", "/home/someone")
	t.Setenv("XDG_CONFIG_HOME", "/home/someone/.cfg")
	t.Setenv("GH_CONFIG_DIR", "/srv/ghcfg")
	t.Setenv("GLAB_CONFIG_DIR", "/srv/glabcfg")
	got := scrub("a /home/someone/.cfg/gh b /srv/ghcfg/hosts.yml c /srv/glabcfg/x d /home/someone/y", "/scratch")
	if want := "a <config>/gh b <config>/hosts.yml c <config>/x d ~/y"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	t.Setenv("XDG_CONFIG_HOME", "/")
	t.Setenv("GH_CONFIG_DIR", "")
	if got := scrub("/etc/x /srv/ghcfg/y", "/scratch"); got != "/etc/x /srv/ghcfg/y" {
		t.Fatalf("unsafe config dirs replaced: %q", got)
	}
	for _, v := range []string{"HOME", "XDG_CONFIG_HOME", "GH_CONFIG_DIR", "GLAB_CONFIG_DIR"} {
		t.Setenv(v, "x")
		if err := os.Unsetenv(v); err != nil {
			t.Fatal(err)
		}
	}
	if got := scrub("/home/someone/y", "/scratch"); got != "/home/someone/y" {
		t.Fatalf("with everything unset got %q", got)
	}
}

// badRepos are hand-built Infos that remote.Parse would never produce.
var badRepos = []remote.Info{
	{Host: "GitHub.com", Path: "o/r"},
	{Host: "github.com", Path: "O/R"},
	{Host: "gitlab.example.com", Path: "a/b:c"},
	{Host: "gitlab.example.com", Path: "a/../b"},
	{Host: "gitlab.example.com", Path: "a//b"},
	{Host: "gitlab.example.com", Path: "a/b.git"},
	{Host: "gitlab.example.com", Path: "single"},
	{Host: "gitlab.example.com", Path: "a/b c"},
	{Host: "gitlab.example.com", Path: "a/b\nc"},
	{Host: "gitlab.example.com/x", Path: "a/b"},
	{Host: "a b", Path: "a/b"},
	{Host: "user@gitlab.example.com", Path: "a/b"},
	{Host: "-evil", Path: "a/b"},
	{Host: "gitlab.example.com:0", Path: "a/b"},
	{Host: "gitlab.example.com:443", Path: "a/b"},
	{Host: "gitlab.example.com:abc", Path: "a/b"},
}
