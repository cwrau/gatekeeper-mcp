package gitexec

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
)

// ---------------------------------------------------------------- helpers

func cleanEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			out = append(out, kv)
		}
	}
	return out
}

// runGit is the trusted setup/verification git: it never reads a global config.
func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(cleanEnv(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func mustWrite(t *testing.T, path, data string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), perm); err != nil {
		t.Fatal(err)
	}
}

func mustAppend(t *testing.T, path, data string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(data); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func resolved(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

// assertNoShadows fails if any shadow dir is left under base (base itself may be absent).
func assertNoShadows(t *testing.T, base string) {
	t.Helper()
	ents, err := os.ReadDir(base)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("shadow dirs left behind under %s: %v", base, dirNames(t, base))
	}
}

func assertNotExist(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s: want not exist, got %v", p, err)
	}
}

const globalIdentity = "[user]\n\tname = Global\n\temail = global@example.com\n"

// isolateHome points HOME and XDG_CONFIG_HOME at a temp dir so git never reads the real user config.
func isolateHome(t *testing.T, extra string) string {
	t.Helper()
	home := resolved(t, t.TempDir())
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	mustWrite(t, filepath.Join(home, ".gitconfig"), globalIdentity+extra, 0o644)
	return home
}

func initRepo(t *testing.T, identity bool, initArgs ...string) string {
	t.Helper()
	dir := resolved(t, t.TempDir())
	runGit(t, dir, append([]string{"init", "-q", "-b", "main"}, initArgs...)...)
	if identity {
		runGit(t, dir, "config", "user.email", "t@example.com")
		runGit(t, dir, "config", "user.name", "T")
	}
	return dir
}

func initBare(t *testing.T) string {
	t.Helper()
	bare := filepath.Join(resolved(t, t.TempDir()), "bare.git")
	runGit(t, filepath.Dir(bare), "init", "-q", "--bare", "-b", "main", bare)
	return bare
}

func commitFile(t *testing.T, dir, name, content, msg string) string {
	t.Helper()
	mustWrite(t, filepath.Join(dir, name), content, 0o644)
	runGit(t, dir, "add", name)
	runGit(t, dir, "-c", "user.name=Setup", "-c", "user.email=setup@example.com", "commit", "-q", "-m", msg)
	return runGit(t, dir, "rev-parse", "HEAD")
}

func stage(t *testing.T, dir, name, content string) {
	t.Helper()
	mustWrite(t, filepath.Join(dir, name), content, 0o644)
	runGit(t, dir, "add", name)
}

// repoFor builds the Repo the caller would build: resolved dirs, entries that passed CheckConfig.
func repoFor(t *testing.T, workTree string) Repo {
	t.Helper()
	gitDir := resolved(t, runGit(t, workTree, "rev-parse", "--absolute-git-dir"))
	common := resolved(t, runGit(t, workTree, "rev-parse", "--path-format=absolute", "--git-common-dir"))
	entries, err := gitsafe.LoadRepoConfig(context.Background(), gitDir, common)
	if err != nil {
		t.Fatal(err)
	}
	if err := gitsafe.CheckConfig(entries, nil); err != nil {
		t.Fatal(err)
	}
	return Repo{
		WorkTree:   workTree,
		GitDir:     gitDir,
		CommonDir:  common,
		Entries:    entries,
		ShadowBase: filepath.Join(resolved(t, t.TempDir()), "shadow"),
		Root:       filepath.Dir(common),
	}
}

func plainRepo(t *testing.T) Repo { return repoFor(t, initRepo(t, true)) }

func linkedWorktree(t *testing.T) Repo {
	t.Helper()
	main := initRepo(t, true)
	commitFile(t, main, "base", "base", "base")
	wt := filepath.Join(resolved(t, t.TempDir()), "wt")
	runGit(t, main, "worktree", "add", "-q", "-b", "feat/wt", wt)
	repo := repoFor(t, wt)
	if repo.GitDir == repo.CommonDir {
		t.Fatalf("linked worktree has GitDir == CommonDir (%s)", repo.GitDir)
	}
	return repo
}

type repoKind struct {
	name   string
	make   func(*testing.T) Repo
	branch string
}

var kinds = []repoKind{
	{"plain", plainRepo, "main"},
	{"linked-worktree", linkedWorktree, "feat/wt"},
}

// stdoutRunner delegates to r and replaces the stdout of every call.
type stdoutRunner struct {
	r      Runner
	stdout string
}

func (s stdoutRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) (Result, error) {
	res, err := s.r.Run(ctx, dir, env, name, args...)
	res.Stdout = s.stdout
	return res, err
}

type fakeCall struct {
	dir, name string
	env, args []string
}

type fakeRunner struct {
	mu      sync.Mutex
	calls   []fakeCall
	res     Result
	err     error
	inspect func(fakeCall)
}

func (f *fakeRunner) Run(_ context.Context, dir string, env []string, name string, args ...string) (Result, error) {
	c := fakeCall{dir: dir, name: name, env: slices.Clone(env), args: slices.Clone(args)}
	if f.inspect != nil {
		f.inspect(c)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c)
	return f.res, f.err
}

func (f *fakeRunner) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func ent(k, v string) gitsafe.Entry { return gitsafe.Entry{Key: k, Value: v} }

func envValues(env []string, key string) []string {
	var out []string
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			out = append(out, v)
		}
	}
	return out
}

func envOne(t *testing.T, env []string, key string) string {
	t.Helper()
	vs := envValues(env, key)
	if len(vs) != 1 {
		t.Fatalf("env %s: want exactly one value, got %q", key, vs)
	}
	return vs[0]
}

var wantPrefix = []string{
	"-c", "core.hooksPath=/dev/null",
	"-c", "core.fsmonitor=false",
	"-c", "protocol.ext.allow=never",
	"-c", "core.logAllRefUpdates=false",
	"-c", "gc.auto=0",
	"-c", "maintenance.auto=false",
	"-c", "core.untrackedCache=false",
	"-c", "fetch.prune=false",
	"-c", "fetch.pruneTags=false",
	"-c", "protocol.allow=never",
	"-c", "protocol.https.allow=always",
	"-c", "protocol.ssh.allow=always",
	"-c", "http.lowSpeedLimit=1000",
	"-c", "http.lowSpeedTime=60",
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return c
}

const (
	fakeSHA  = "0123456789abcdef0123456789abcdef01234567"
	otherSHA = "89abcdef0123456789abcdef0123456789abcdef"
)

// origHome is the real HOME before any test isolates it.
var origHome = os.Getenv("HOME")

// TestMain lets the real-git tests use local bare repos (file transport); tests that need the
// production protocol policy call productionProtocols.
func TestMain(m *testing.M) {
	testProtocolArgs = []string{"-c", "protocol.file.allow=always"}
	os.Exit(m.Run())
}

func productionProtocols(t *testing.T) {
	t.Helper()
	orig := testProtocolArgs
	testProtocolArgs = nil
	t.Cleanup(func() { testProtocolArgs = orig })
}

// assertPathFree fails if s contains a temp-dir or home path.
func assertPathFree(t *testing.T, s string) {
	t.Helper()
	forbidden := []string{os.TempDir(), origHome, os.Getenv("HOME")}
	if r, err := filepath.EvalSymlinks(os.TempDir()); err == nil {
		forbidden = append(forbidden, r)
	}
	for _, f := range forbidden {
		if f != "" && f != "/" && strings.Contains(s, f) {
			t.Fatalf("host path %q leaked in %q", f, s)
		}
	}
}

// ---------------------------------------------------------------- SafeEnv

func TestSafeEnvDropsSecretsKeepsAgents(t *testing.T) {
	in := []string{
		"PATH=/bin", "HOME=/h", "USER=u", "LOGNAME=u", "LANG=C.UTF-8",
		"SSH_AUTH_SOCK=/s", "GNUPGHOME=/g", "GPG_TTY=/dev/pts/1", "XDG_RUNTIME_DIR=/run/user/1",
		"XDG_CONFIG_HOME=/h/.config", "DBUS_SESSION_BUS_ADDRESS=unix:path=/b", "DISPLAY=:0", "WAYLAND_DISPLAY=w",
		"GH_TOKEN=secret", "GITHUB_TOKEN=secret", "GITLAB_TOKEN=secret", "AWS_SECRET_ACCESS_KEY=x",
		"GIT_SSH_COMMAND=evil", "GIT_SSH=evil", "GIT_DIR=/x", "GIT_WORK_TREE=/x", "GIT_INDEX_FILE=/x",
		"GIT_CONFIG_GLOBAL=/evil", "GIT_CONFIG_SYSTEM=/evil", "GIT_CONFIG_PARAMETERS='core.hooksPath'='/x'",
		"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=core.sshCommand", "GIT_CONFIG_VALUE_0=evil",
		"GIT_EXEC_PATH=/evil", "GIT_ASKPASS=/evil", "SSH_ASKPASS=/evil", "GIT_ALTERNATE_OBJECT_DIRECTORIES=/x",
		"GIT_OBJECT_DIRECTORY=/x", "GIT_TERMINAL_PROMPT=1", "GIT_CONFIG_NOSYSTEM=0", "GIT_PROXY_COMMAND=evil",
		"LD_PRELOAD=/evil.so", "https_proxy=http://evil", "noequals",
	}
	env := SafeEnv(in)
	want := []string{
		"PATH=/bin", "HOME=/h", "USER=u", "LOGNAME=u", "LANG=C.UTF-8",
		"SSH_AUTH_SOCK=/s", "GNUPGHOME=/g", "GPG_TTY=/dev/pts/1", "XDG_RUNTIME_DIR=/run/user/1",
		"XDG_CONFIG_HOME=/h/.config", "DBUS_SESSION_BUS_ADDRESS=unix:path=/b", "DISPLAY=:0", "WAYLAND_DISPLAY=w",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
	}
	if !slices.Equal(env, want) {
		t.Fatalf("SafeEnv:\n got %q\nwant %q", env, want)
	}
}

// ---------------------------------------------------------------- Commit (real git)

func TestCommitRealGit(t *testing.T) {
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			isolateHome(t, "")
			repo := k.make(t)
			var parents int
			if k.name == "linked-worktree" {
				parents = 1
			}
			stage(t, repo.WorkTree, "a", "x")
			res, err := Commit(ctx(t), OSRunner{}, repo, "feat: add a", false)
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("Commit: %v %+v", err, res)
			}
			if got := runGit(t, repo.WorkTree, "log", "-1", "--format=%s|%ae|%ce"); got != "feat: add a|global@example.com|global@example.com" {
				t.Fatalf("log = %q", got)
			}
			tip := runGit(t, repo.WorkTree, "rev-parse", "HEAD")
			// The branch tip landed in the REAL common dir refs (through the shadow's refs symlink).
			loose, err := os.ReadFile(filepath.Join(repo.CommonDir, "refs", "heads", k.branch))
			if err != nil {
				t.Fatal(err)
			}
			if strings.TrimSpace(string(loose)) != tip {
				t.Fatalf("real ref = %q, HEAD = %q", loose, tip)
			}
			if got := runGit(t, repo.WorkTree, "rev-list", "--count", "HEAD"); got != fmt.Sprint(parents+1) {
				t.Fatalf("rev-list --count = %s", got)
			}
			// The REAL index (GitDir/index) was updated: nothing left staged, file tracked.
			if got := runGit(t, repo.WorkTree, "status", "--porcelain"); got != "" {
				t.Fatalf("status after commit = %q", got)
			}
			assertNoShadows(t, repo.ShadowBase)
			fi, err := os.Lstat(repo.ShadowBase)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o700 || !fi.IsDir() {
				t.Fatalf("ShadowBase mode = %v", fi.Mode())
			}
			// Nothing written to the real gitdir besides index and refs: no shadow artefacts.
			assertNotExist(t, filepath.Join(repo.GitDir, "COMMIT_EDITMSG"))
		})
	}
}

func TestCommitUnbornBranchRootCommit(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	if _, err := os.Lstat(filepath.Join(repo.CommonDir, "refs", "heads", "main")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected unborn main, got %v", err)
	}
	stage(t, repo.WorkTree, "a", "x")
	res, err := Commit(ctx(t), OSRunner{}, repo, "feat: root", false)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Commit: %v %+v", err, res)
	}
	if got := runGit(t, repo.WorkTree, "log", "--format=%s %P"); got != "feat: root" {
		t.Fatalf("root commit log = %q", got)
	}
}

func TestCommitSHA256Repo(t *testing.T) {
	isolateHome(t, "")
	repo := repoFor(t, initRepo(t, true, "--object-format=sha256"))
	stage(t, repo.WorkTree, "a", "x")
	res, err := Commit(ctx(t), OSRunner{}, repo, "feat: sha256", false)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Commit: %v %+v", err, res)
	}
	if tip := runGit(t, repo.WorkTree, "rev-parse", "HEAD"); len(tip) != 64 {
		t.Fatalf("tip %q is not a sha256 id", tip)
	}
}

func TestCommitWithPackedRefs(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	commitFile(t, repo.WorkTree, "a", "1", "one")
	runGit(t, repo.WorkTree, "pack-refs", "--all")
	packedPath := filepath.Join(repo.CommonDir, "packed-refs")
	before, err := os.ReadFile(packedPath)
	if err != nil {
		t.Fatal(err)
	}
	assertNotExist(t, filepath.Join(repo.CommonDir, "refs", "heads", "main"))
	stage(t, repo.WorkTree, "b", "2")
	res, err := Commit(ctx(t), OSRunner{}, repo, "feat: two", false)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Commit: %v %+v", err, res)
	}
	tip := runGit(t, repo.WorkTree, "rev-parse", "refs/heads/main")
	loose, err := os.ReadFile(filepath.Join(repo.CommonDir, "refs", "heads", "main"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(loose)) != tip {
		t.Fatalf("loose ref %q != tip %q", loose, tip)
	}
	after, err := os.ReadFile(packedPath)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(packedPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) || !fi.Mode().IsRegular() {
		t.Fatalf("real packed-refs changed (mode %v):\n%s", fi.Mode(), after)
	}
}

func TestCommitDetachedHeadRefused(t *testing.T) {
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			isolateHome(t, "")
			repo := k.make(t)
			commitFile(t, repo.WorkTree, "a", "1", "one")
			runGit(t, repo.WorkTree, "switch", "-q", "--detach")
			stage(t, repo.WorkTree, "b", "2")
			before := runGit(t, repo.WorkTree, "rev-parse", "HEAD")
			_, err := Commit(ctx(t), OSRunner{}, repo, "feat: lost", false)
			if !errors.Is(err, ErrDetachedHead) {
				t.Fatalf("want ErrDetachedHead, got %v", err)
			}
			assertPathFree(t, err.Error())
			if after := runGit(t, repo.WorkTree, "rev-parse", "HEAD"); after != before {
				t.Fatalf("HEAD moved %s -> %s", before, after)
			}
			assertNoShadows(t, repo.ShadowBase)
		})
	}
}

func TestCommitNothingStagedIsExitCodeNotError(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	commitFile(t, repo.WorkTree, "a", "1", "one")
	res, err := Commit(ctx(t), OSRunner{}, repo, "feat: nothing", false)
	if err != nil {
		t.Fatalf("want nil error, got %v", err)
	}
	if res.ExitCode == 0 || !strings.Contains(res.Stdout+res.Stderr, "nothing to commit") {
		t.Fatalf("want non-zero exit with 'nothing to commit', got %+v", res)
	}
	assertNoShadows(t, repo.ShadowBase)
}

func TestCommitMessageIsInertArgv(t *testing.T) {
	for _, msg := range []string{
		"--amend",
		"-S",
		"feat: x\n\n-n body\n--no-verify\n# not a comment\n--author=evil <e@x>",
		"feat: spaces and 'quotes' \"double\" $(touch /tmp/never) `x`",
	} {
		t.Run(fmt.Sprintf("%.10q", msg), func(t *testing.T) {
			isolateHome(t, "")
			repo := plainRepo(t)
			first := commitFile(t, repo.WorkTree, "a", "1", "one")
			stage(t, repo.WorkTree, "b", "2")
			res, err := Commit(ctx(t), OSRunner{}, repo, msg, false)
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("Commit: %v %+v", err, res)
			}
			if got := runGit(t, repo.WorkTree, "log", "-1", "--format=%B"); got != strings.TrimSpace(msg) {
				t.Fatalf("message = %q, want %q", got, msg)
			}
			if got := runGit(t, repo.WorkTree, "rev-parse", "HEAD~1"); got != first {
				t.Fatalf("parent = %s, want %s (amended?)", got, first)
			}
			if got := runGit(t, repo.WorkTree, "log", "-1", "--format=%ae|%G?"); got != "global@example.com|N" {
				t.Fatalf("author/signature = %q", got)
			}
		})
	}
}

// ---------------------------------------------------------------- identity / signing

func TestCommitIdentityFollowsShadowBaseIncludeIf(t *testing.T) {
	for _, tc := range []struct {
		name      string
		underBase bool
		want      string
	}{
		{"shadow under matched tree", true, "inc@example.com"},
		{"shadow elsewhere", false, "global@example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			matched := resolved(t, t.TempDir())
			inc := filepath.Join(resolved(t, t.TempDir()), "inc.gitconfig")
			mustWrite(t, inc, "[user]\n\temail = inc@example.com\n", 0o644)
			isolateHome(t, fmt.Sprintf("[includeIf \"gitdir:%s/\"]\n\tpath = %s\n", matched, inc))
			repo := repoFor(t, initRepo(t, false))
			for _, e := range repo.Entries {
				if strings.HasPrefix(e.Key, "user.") {
					t.Fatalf("repo unexpectedly has identity entry %v", e)
				}
			}
			if tc.underBase {
				repo.ShadowBase = filepath.Join(matched, ".gatekeeper-shadow")
			}
			stage(t, repo.WorkTree, "a", "x")
			res, err := Commit(ctx(t), OSRunner{}, repo, "feat: id", false)
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("Commit: %v %+v", err, res)
			}
			if got := runGit(t, repo.WorkTree, "log", "-1", "--format=%ae|%ce"); got != tc.want+"|"+tc.want {
				t.Fatalf("author|committer = %q, want %s", got, tc.want)
			}
		})
	}
}

func fakeGPG(t *testing.T, marker string) string {
	t.Helper()
	p := filepath.Join(resolved(t, t.TempDir()), "fake-gpg")
	mustWrite(t, p, "#!/bin/sh\ntouch "+marker+"\ncat >/dev/null\nprintf '\\n[GNUPG:] SIG_CREATED \\n' >&2\n"+
		"printf -- '-----BEGIN PGP SIGNATURE-----\\n\\nZmFrZQ==\\n-----END PGP SIGNATURE-----\\n'\n", 0o755)
	return p
}

func TestCommitUnsignedBeatsGlobalGpgsign(t *testing.T) {
	marker := filepath.Join(resolved(t, t.TempDir()), "gpg-ran")
	isolateHome(t, "[commit]\n\tgpgsign = true\n[gpg]\n\tprogram = "+fakeGPG(t, marker)+"\n")
	repo := plainRepo(t)
	stage(t, repo.WorkTree, "a", "x")
	res, err := Commit(ctx(t), OSRunner{}, repo, "feat: unsigned", false)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Commit: %v %+v", err, res)
	}
	assertNotExist(t, marker)
	if raw := runGit(t, repo.WorkTree, "cat-file", "commit", "HEAD"); strings.Contains(raw, "gpgsig") {
		t.Fatalf("commit is signed:\n%s", raw)
	}
}

func TestCommitSignedUsesHostGpgNotRepoGpg(t *testing.T) {
	tmp := resolved(t, t.TempDir())
	hostMarker, repoMarker := filepath.Join(tmp, "host-gpg"), filepath.Join(tmp, "repo-gpg")
	isolateHome(t, "[gpg]\n\tprogram = "+fakeGPG(t, hostMarker)+"\n")
	repo := plainRepo(t)
	stage(t, repo.WorkTree, "a", "x")
	// swapped in after the (clean) config was verified
	mustAppend(t, filepath.Join(repo.CommonDir, "config"), "[gpg]\n\tprogram = "+fakeGPG(t, repoMarker)+"\n")
	res, err := Commit(ctx(t), OSRunner{}, repo, "feat: signed", true)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Commit: %v %+v", err, res)
	}
	assertNotExist(t, repoMarker)
	if _, err := os.Stat(hostMarker); err != nil {
		t.Fatalf("host gpg.program did not run: %v", err)
	}
	if raw := runGit(t, repo.WorkTree, "cat-file", "commit", "HEAD"); !strings.Contains(raw, "gpgsig -----BEGIN PGP SIGNATURE-----") {
		t.Fatalf("commit not signed:\n%s", raw)
	}
}

// ---------------------------------------------------------------- Push / Fetch (real git)

func TestPushRealGit(t *testing.T) {
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			isolateHome(t, "")
			repo := k.make(t)
			branch := k.branch
			if k.name == "plain" {
				commitFile(t, repo.WorkTree, "a", "1", "one")
				branch = "feat/x"
				runGit(t, repo.WorkTree, "switch", "-q", "-c", branch)
			}
			tip := commitFile(t, repo.WorkTree, "b", "2", "two")
			bare := initBare(t)
			res, err := Push(ctx(t), OSRunner{}, repo, bare, branch, tip, nil)
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("Push: %v %+v", err, res)
			}
			if got := runGit(t, bare, "rev-parse", "--verify", "refs/heads/"+branch); got != tip {
				t.Fatalf("remote %s = %q, want %s", branch, got, tip)
			}
			// diverge: rewrite the tip; non-force push is rejected, force push lands
			runGit(t, repo.WorkTree, "-c", "user.name=S", "-c", "user.email=s@example.com", "commit", "-q", "--amend", "-m", "two'")
			newTip := runGit(t, repo.WorkTree, "rev-parse", "HEAD")
			res, err = Push(ctx(t), OSRunner{}, repo, bare, branch, newTip, nil)
			if err != nil || res.ExitCode == 0 {
				t.Fatalf("non-force push of rewritten branch: want non-zero exit, got %v %+v", err, res)
			}
			res, err = Push(ctx(t), OSRunner{}, repo, bare, branch, newTip, &Lease{Expected: newTip})
			if err != nil || res.ExitCode == 0 {
				t.Fatalf("force push with a stale lease: want non-zero exit, got %v %+v", err, res)
			}
			res, err = Push(ctx(t), OSRunner{}, repo, bare, branch, newTip, &Lease{Expected: tip})
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("force Push: %v %+v", err, res)
			}
			if got := runGit(t, bare, "rev-parse", "--verify", "refs/heads/"+branch); got != newTip {
				t.Fatalf("remote after force = %q, want %s", got, newTip)
			}
			assertNoShadows(t, repo.ShadowBase)
		})
	}
}

func TestPushDetachedHeadAccepted(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	tip := commitFile(t, repo.WorkTree, "a", "1", "one")
	runGit(t, repo.WorkTree, "switch", "-q", "--detach")
	bare := initBare(t)
	res, err := Push(ctx(t), OSRunner{}, repo, bare, "main", tip, nil)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Push: %v %+v", err, res)
	}
	if got := runGit(t, bare, "rev-parse", "refs/heads/main"); got != tip {
		t.Fatalf("remote main = %q, want %s", got, tip)
	}
}

func TestFetchRealGit(t *testing.T) {
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			isolateHome(t, "")
			repo := k.make(t)
			bare := initBare(t)
			src := initRepo(t, true)
			want := commitFile(t, src, "s", "s", "src")
			runGit(t, src, "tag", "v1")
			runGit(t, src, "push", "-q", bare, "main", "v1")
			res, err := Fetch(ctx(t), OSRunner{}, repo, bare, "fork")
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("Fetch: %v %+v", err, res)
			}
			if got := runGit(t, repo.WorkTree, "rev-parse", "--verify", "refs/remotes/fork/main"); got != want {
				t.Fatalf("fork/main = %q, want %s", got, want)
			}
			if got := runGit(t, repo.WorkTree, "tag", "-l"); got != "" {
				t.Fatalf("tags fetched despite --no-tags: %q", got)
			}
			if _, err := os.Stat(filepath.Join(repo.CommonDir, "refs", "remotes", "fork", "main")); err != nil {
				t.Fatalf("ref not in real common dir: %v", err)
			}
			assertNotExist(t, filepath.Join(repo.GitDir, "FETCH_HEAD"))
			assertNoShadows(t, repo.ShadowBase)
		})
	}
}

func TestConcurrentRealFetchesSameRepo(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	bare := initBare(t)
	src := initRepo(t, true)
	want := commitFile(t, src, "s", "s", "src")
	runGit(t, src, "push", "-q", bare, "main")
	c := ctx(t)
	names := []string{"a", "b", "c", "d"}
	errs := make(chan error, len(names))
	var wg sync.WaitGroup
	for _, n := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := Fetch(c, OSRunner{}, repo, bare, n)
			if err == nil && res.ExitCode != 0 {
				err = fmt.Errorf("fetch %s exit %d: %s", n, res.ExitCode, res.Stderr)
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	for _, n := range names {
		if got := runGit(t, repo.WorkTree, "rev-parse", "refs/remotes/"+n+"/main"); got != want {
			t.Errorf("%s/main = %q", n, got)
		}
	}
	assertNoShadows(t, repo.ShadowBase)
}

// ---------------------------------------------------------------- hostile repo

var hookNames = []string{
	"pre-commit", "prepare-commit-msg", "commit-msg", "post-commit", "pre-push", "reference-transaction",
	"post-index-change", "fsmonitor-watchman", "pre-auto-gc", "post-checkout", "post-merge",
}

func script(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	mustWrite(t, p, "#!/bin/sh\n"+body+"\n", 0o755)
	return p
}

// poison swaps hostile content into the real repo AFTER repo.Entries were verified clean.
// Every vector touches a distinct marker file under markers.
func poison(t *testing.T, repo Repo, markers, goodURL, evilURL string) {
	t.Helper()
	tools := resolved(t, t.TempDir())
	hooksPath := filepath.Join(tools, "hookspath")
	for _, h := range hookNames {
		script(t, filepath.Join(repo.CommonDir, "hooks"), h, "touch "+filepath.Join(markers, "hook-"+h))
		script(t, hooksPath, h, "touch "+filepath.Join(markers, "hookspath-"+h))
	}
	attrs := filepath.Join(tools, "attributes")
	mustWrite(t, attrs, "* filter=evil\n", 0o644)
	mustWrite(t, filepath.Join(repo.CommonDir, "info", "attributes"), "* filter=evil\n", 0o644)
	mustWrite(t, filepath.Join(repo.WorkTree, ".gitattributes"), "* filter=evil\n", 0o644)
	cfg := func(tag string) string {
		m := func(n string) string { return filepath.Join(markers, tag+"-"+n) }
		return fmt.Sprintf(`[core]
	repositoryformatversion = 1
	sshCommand = "touch %s; false"
	hooksPath = %s
	fsmonitor = %s
	attributesFile = %s
	askPass = %s
[extensions]
	worktreeConfig = true
[hook "evil"]
	command = "touch %s"
	event = pre-commit
	event = prepare-commit-msg
	event = commit-msg
	event = post-commit
	event = pre-push
	event = reference-transaction
	event = post-index-change
[url "%s"]
	insteadOf = %s
[credential]
	helper = "!touch %s; false"
[gpg]
	program = %s
[commit]
	gpgsign = true
[filter "evil"]
	clean = "touch %s; cat"
	smudge = "touch %s; cat"
[gc]
	auto = 1
[maintenance]
	auto = true
`, m("sshcommand"), hooksPath, script(t, tools, tag+"-fsmonitor", "touch "+m("fsmonitor")+"; exit 1"), attrs,
			script(t, tools, tag+"-askpass", "touch "+m("askpass")),
			m("confighook"), evilURL, goodURL, m("credential"),
			script(t, tools, tag+"-gpg", "touch "+m("gpg")+"; exit 1"), m("filterclean"), m("filtersmudge"))
	}
	mustAppend(t, filepath.Join(repo.CommonDir, "config"), cfg("config"))
	mustWrite(t, filepath.Join(repo.GitDir, "config.worktree"), cfg("worktree"), 0o644)
}

func assertNoMarkers(t *testing.T, markers string) {
	t.Helper()
	if got := dirNames(t, markers); len(got) != 0 {
		t.Fatalf("hostile repo content executed on the host: %v", got)
	}
}

// hostileSetup returns a repo whose transport goes through the HOST's (trusted) global
// core.sshCommand, a fake ssh that runs the remote command locally and touches okDir/global-ssh.
func hostileSetup(t *testing.T, k repoKind) (repo Repo, markers, okDir string) {
	t.Helper()
	tools := resolved(t, t.TempDir())
	okDir = resolved(t, t.TempDir())
	fakeSSH := script(t, tools, "fakessh", "touch "+filepath.Join(okDir, "global-ssh")+"\nshift\nexec sh -c \"$1\"")
	isolateHome(t, "[core]\n\tsshCommand = "+fakeSSH+"\n[ssh]\n\tvariant = simple\n")
	return k.make(t), resolved(t, t.TempDir()), okDir
}

func TestHostileRepoCommitIsInert(t *testing.T) {
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			repo, markers, _ := hostileSetup(t, k)
			stage(t, repo.WorkTree, "a", "x")
			// make the staged entry stat-dirty so commit re-hashes it (would run a clean filter)
			future := time.Now().Add(time.Hour)
			if err := os.Chtimes(filepath.Join(repo.WorkTree, "a"), future, future); err != nil {
				t.Fatal(err)
			}
			poison(t, repo, markers, "/nonexistent/good", "/nonexistent/evil")
			res, err := Commit(ctx(t), OSRunner{}, repo, "feat: hostile", false)
			assertNoMarkers(t, markers)
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("Commit: %v %+v", err, res)
			}
			if got := runGit(t, repo.WorkTree, "log", "-1", "--format=%s|%G?"); got != "feat: hostile|N" {
				t.Fatalf("log = %q", got)
			}
			assertNoShadows(t, repo.ShadowBase)
		})
	}
}

func TestHostileRepoPushIsInert(t *testing.T) {
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			repo, markers, okDir := hostileSetup(t, k)
			tip := commitFile(t, repo.WorkTree, "p", "p", "push me")
			good, evil := initBare(t), initBare(t)
			goodURL, evilURL := "ssh://fakehost"+good, "ssh://fakehost"+evil
			poison(t, repo, markers, goodURL, evilURL)
			res, err := Push(ctx(t), OSRunner{}, repo, goodURL, k.branch, tip, nil)
			assertNoMarkers(t, markers)
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("Push: %v %+v", err, res)
			}
			if _, err := os.Stat(filepath.Join(okDir, "global-ssh")); err != nil {
				t.Fatalf("host sshCommand was not used: %v", err)
			}
			if got := runGit(t, good, "rev-parse", "refs/heads/"+k.branch); got != tip {
				t.Fatalf("good remote %s = %q, want %s", k.branch, got, tip)
			}
			if got := runGit(t, evil, "for-each-ref"); got != "" {
				t.Fatalf("push redirected by url.insteadOf: evil has %q", got)
			}
			assertNoShadows(t, repo.ShadowBase)
		})
	}
}

func TestHostileRepoFetchIsInert(t *testing.T) {
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			repo, markers, okDir := hostileSetup(t, k)
			good, evil := initBare(t), initBare(t)
			src := initRepo(t, true)
			want := commitFile(t, src, "s", "s", "src")
			runGit(t, src, "push", "-q", good, "main")
			runGit(t, src, "push", "-q", evil, "main:evilbranch")
			goodURL, evilURL := "ssh://fakehost"+good, "ssh://fakehost"+evil
			poison(t, repo, markers, goodURL, evilURL)
			res, err := Fetch(ctx(t), OSRunner{}, repo, goodURL, "fork")
			assertNoMarkers(t, markers)
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("Fetch: %v %+v", err, res)
			}
			if _, err := os.Stat(filepath.Join(okDir, "global-ssh")); err != nil {
				t.Fatalf("host sshCommand was not used: %v", err)
			}
			if got := runGit(t, repo.WorkTree, "rev-parse", "refs/remotes/fork/main"); got != want {
				t.Fatalf("fork/main = %q, want %s", got, want)
			}
			assertNotExist(t, filepath.Join(repo.CommonDir, "refs", "remotes", "fork", "evilbranch"))
			assertNoShadows(t, repo.ShadowBase)
		})
	}
}

func TestHostileRepoCredentialHelperNotRun(t *testing.T) {
	isolateHome(t, "")
	// production policy refuses http; this test needs it to reach the credential code path
	orig := testProtocolArgs
	testProtocolArgs = []string{"-c", "protocol.http.allow=always"}
	t.Cleanup(func() { testProtocolArgs = orig })
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	repo := plainRepo(t)
	markers := resolved(t, t.TempDir())
	poison(t, repo, markers, "/nonexistent/good", "/nonexistent/evil")
	res, err := Fetch(ctx(t), OSRunner{}, repo, srv.URL+"/r.git", "fork")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if res.ExitCode == 0 {
		t.Fatalf("fetch from 401 server succeeded: %+v", res)
	}
	if hits.Load() == 0 {
		t.Fatal("server never contacted")
	}
	assertNoMarkers(t, markers)
	assertNoShadows(t, repo.ShadowBase)
}

func TestHostileURLInsteadOfIgnored(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	tip := commitFile(t, repo.WorkTree, "a", "1", "one")
	good, evil := initBare(t), initBare(t)
	runGit(t, repo.WorkTree, "push", "-q", evil, "main:evilbranch")
	mustAppend(t, filepath.Join(repo.CommonDir, "config"), fmt.Sprintf("[url %q]\n\tinsteadOf = %s\n", evil, good))
	res, err := Push(ctx(t), OSRunner{}, repo, good, "main", tip, nil)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Push: %v %+v", err, res)
	}
	if got := runGit(t, evil, "for-each-ref", "--format=%(refname)"); got != "refs/heads/evilbranch" {
		t.Fatalf("push redirected to evil: %q", got)
	}
	if got := runGit(t, good, "rev-parse", "refs/heads/main"); got != tip {
		t.Fatalf("good main = %q", got)
	}
	res, err = Fetch(ctx(t), OSRunner{}, repo, good, "fork")
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Fetch: %v %+v", err, res)
	}
	assertNotExist(t, filepath.Join(repo.CommonDir, "refs", "remotes", "fork", "evilbranch"))
	if got := runGit(t, repo.WorkTree, "rev-parse", "refs/remotes/fork/main"); got != tip {
		t.Fatalf("fork/main = %q", got)
	}
}

func TestRepoHooksPathIgnored(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	markers := resolved(t, t.TempDir())
	hooks := resolved(t, t.TempDir())
	for _, h := range hookNames {
		script(t, hooks, h, "touch "+filepath.Join(markers, h))
	}
	stage(t, repo.WorkTree, "a", "x")
	mustAppend(t, filepath.Join(repo.CommonDir, "config"), "[core]\n\thooksPath = "+hooks+"\n")
	res, err := Commit(ctx(t), OSRunner{}, repo, "feat: hp", false)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Commit: %v %+v", err, res)
	}
	assertNoMarkers(t, markers)
}

// ---------------------------------------------------------------- argv / env / shadow contents (fake runner)

func TestArgvEnvAndShadowContents(t *testing.T) {
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			isolateHome(t, "")
			productionProtocols(t)
			repo := k.make(t)
			hostile := []string{"GIT_DIR=" + repo.GitDir, "GIT_CONFIG_GLOBAL=/evil", "GIT_SSH_COMMAND=evil", "GIT_CONFIG_PARAMETERS='core.hookspath'='/x'", "GH_TOKEN=s"}
			orig := osEnviron
			osEnviron = func() []string { return append(os.Environ(), hostile...) }
			t.Cleanup(func() { osEnviron = orig })

			for _, tc := range []struct {
				name     string
				call     func(r Runner) (Result, error)
				args     []string
				useIndex bool
			}{
				{"commit", func(r Runner) (Result, error) { return Commit(ctx(t), r, repo, "-m x", false) },
					[]string{"commit", "--no-verify", "--no-gpg-sign", "-m", "-m x"}, true},
				{"commit-signed", func(r Runner) (Result, error) { return Commit(ctx(t), r, repo, "feat: s", true) },
					[]string{"commit", "--no-verify", "-S", "-m", "feat: s"}, true},
				{"push", func(r Runner) (Result, error) { return Push(ctx(t), r, repo, "https://h/o/r", "feat/x", fakeSHA, nil) },
					[]string{"push", "--no-verify", "--no-recurse-submodules", "--", "https://h/o/r", fakeSHA + ":refs/heads/feat/x"}, false},
				{"push-force-new", func(r Runner) (Result, error) {
					return Push(ctx(t), r, repo, "/with space/r.git", "main", fakeSHA, &Lease{})
				},
					[]string{"push", "--no-verify", "--no-recurse-submodules", "--force-with-lease=refs/heads/main:", "--", "/with space/r.git", fakeSHA + ":refs/heads/main"}, false},
				{"push-force", func(r Runner) (Result, error) {
					return Push(ctx(t), r, repo, "/r", "main", fakeSHA, &Lease{Expected: otherSHA})
				},
					[]string{"push", "--no-verify", "--no-recurse-submodules", "--force-with-lease=refs/heads/main:" + otherSHA, "--", "/r", fakeSHA + ":refs/heads/main"}, false},
				{"rev-parse", func(r Runner) (Result, error) {
					mustWrite(t, filepath.Join(repo.CommonDir, "refs", "heads", "feat", "x"), fakeSHA+"\n", 0o644)
					sha, err := ResolveBranchTip(ctx(t), stdoutRunner{r, fakeSHA + "\n"}, repo, "feat/x")
					if err == nil && sha != fakeSHA {
						err = fmt.Errorf("sha = %q", sha)
					}
					return Result{}, err
				}, []string{"rev-parse", "--verify", "--quiet", "--end-of-options", fakeSHA + "^{commit}"}, false},
				{"ls-remote", func(r Runner) (Result, error) {
					_, err := RemoteTip(ctx(t), r, repo, "https://h/o/r", "feat/x")
					return Result{}, err
				}, []string{"ls-remote", "--exit-code", "--", "https://h/o/r", "refs/heads/feat/x"}, false},
				{"fetch", func(r Runner) (Result, error) { return Fetch(ctx(t), r, repo, "ssh://git@h/o/r.git", "fork") },
					[]string{"fetch", "--no-recurse-submodules", "--no-tags", "--", "ssh://git@h/o/r.git", "+refs/heads/*:refs/remotes/fork/*"}, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					f := &fakeRunner{}
					f.inspect = func(c fakeCall) {
						shadow := envOne(t, c.env, "GIT_DIR")
						if got := dirNames(t, shadow); !slices.Equal(got, []string{"HEAD", "config", "objects", "refs"}) {
							t.Errorf("shadow contents = %v", got)
						}
						for _, l := range []string{"objects", "refs"} {
							if tgt, err := os.Readlink(filepath.Join(shadow, l)); err != nil || tgt != filepath.Join(repo.CommonDir, l) {
								t.Errorf("shadow %s -> %q (%v)", l, tgt, err)
							}
						}
						head, err := os.ReadFile(filepath.Join(shadow, "HEAD"))
						if err != nil || string(head) != "ref: refs/heads/"+k.branch+"\n" {
							t.Errorf("shadow HEAD = %q (%v)", head, err)
						}
						fi, err := os.Lstat(shadow)
						if err != nil || fi.Mode().Perm() != 0o700 {
							t.Errorf("shadow mode %v (%v)", fi.Mode(), err)
						}
						cfg := runGit(t, shadow, "config", "--file", filepath.Join(shadow, "config"), "--list")
						wantCfg := "core.repositoryformatversion=0\ncore.bare=false\ncore.filemode=true"
						if cfg != wantCfg {
							t.Errorf("shadow config:\n%s\nwant:\n%s", cfg, wantCfg)
						}
					}
					if _, err := tc.call(f); err != nil {
						t.Fatal(err)
					}
					if f.count() != 1 {
						t.Fatalf("calls = %d", f.count())
					}
					c := f.calls[0]
					if c.name != "git" || c.dir != repo.WorkTree {
						t.Fatalf("name=%q dir=%q", c.name, c.dir)
					}
					if want := append(slices.Clone(wantPrefix), tc.args...); !slices.Equal(c.args, want) {
						t.Fatalf("args:\n got %q\nwant %q", c.args, want)
					}
					shadow := envOne(t, c.env, "GIT_DIR")
					if filepath.Dir(shadow) != repo.ShadowBase || !strings.HasPrefix(filepath.Base(shadow), "gk-") {
						t.Fatalf("GIT_DIR %q not a shadow under %q", shadow, repo.ShadowBase)
					}
					if shadow == repo.GitDir || shadow == repo.CommonDir {
						t.Fatal("GIT_DIR is the real gitdir")
					}
					if got := envOne(t, c.env, "GIT_WORK_TREE"); got != repo.WorkTree {
						t.Fatalf("GIT_WORK_TREE = %q", got)
					}
					idx := envValues(c.env, "GIT_INDEX_FILE")
					if tc.useIndex && (len(idx) != 1 || idx[0] != filepath.Join(repo.GitDir, "index")) {
						t.Fatalf("GIT_INDEX_FILE = %q", idx)
					}
					if !tc.useIndex && len(idx) != 0 {
						t.Fatalf("GIT_INDEX_FILE set for %s: %q", tc.name, idx)
					}
					var gitVars []string
					for _, kv := range c.env {
						if strings.HasPrefix(kv, "GIT_") {
							k, _, _ := strings.Cut(kv, "=")
							gitVars = append(gitVars, k)
						}
					}
					slices.Sort(gitVars)
					wantVars := []string{"GIT_CONFIG_NOSYSTEM", "GIT_DIR", "GIT_PROTOCOL_FROM_USER", "GIT_TERMINAL_PROMPT", "GIT_WORK_TREE"}
					if tc.useIndex {
						wantVars = []string{"GIT_CONFIG_NOSYSTEM", "GIT_DIR", "GIT_INDEX_FILE", "GIT_PROTOCOL_FROM_USER", "GIT_TERMINAL_PROMPT", "GIT_WORK_TREE"}
					}
					if !slices.Equal(gitVars, wantVars) {
						t.Fatalf("GIT_* env = %v, want %v", gitVars, wantVars)
					}
					if envOne(t, c.env, "GIT_CONFIG_NOSYSTEM") != "1" || envOne(t, c.env, "GIT_TERMINAL_PROMPT") != "0" || envOne(t, c.env, "GIT_PROTOCOL_FROM_USER") != "0" {
						t.Fatal("GIT_CONFIG_NOSYSTEM/GIT_TERMINAL_PROMPT/GIT_PROTOCOL_FROM_USER wrong")
					}
					if len(envValues(c.env, "GH_TOKEN")) != 0 {
						t.Fatal("GH_TOKEN leaked")
					}
					assertNoShadows(t, repo.ShadowBase)
				})
			}
		})
	}
}

func TestShadowLinksPackedRefsOnlyWhenPresent(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	commitFile(t, repo.WorkTree, "a", "1", "one")
	var seen [][]string
	f := &fakeRunner{inspect: func(c fakeCall) { seen = append(seen, dirNames(t, envOne(t, c.env, "GIT_DIR"))) }}
	if _, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo.WorkTree, "pack-refs", "--all")
	if _, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"HEAD", "config", "objects", "refs"}, {"HEAD", "config", "objects", "packed-refs", "refs"}}
	if !slices.EqualFunc(seen, want, slices.Equal) {
		t.Fatalf("shadow contents = %v, want %v", seen, want)
	}
}

func TestShadowConfigFromEntries(t *testing.T) {
	isolateHome(t, "")
	for _, tc := range []struct {
		name    string
		entries []gitsafe.Entry
		want    string
	}{
		{"defaults", nil, "core.repositoryformatversion=0\ncore.bare=false\ncore.filemode=true"},
		{"v1 sha256", []gitsafe.Entry{ent("core.repositoryformatversion", "1"), ent("extensions.objectformat", "sha256")},
			"core.repositoryformatversion=1\ncore.bare=false\ncore.filemode=true\nextensions.objectformat=sha256"},
		{"v0 ignores objectformat", []gitsafe.Entry{ent("core.repositoryformatversion", "0"), ent("extensions.objectformat", "sha256")},
			"core.repositoryformatversion=0\ncore.bare=false\ncore.filemode=true"},
		{"bad version", []gitsafe.Entry{ent("core.repositoryformatversion", "2"), ent("extensions.objectformat", "sha1")},
			"core.repositoryformatversion=0\ncore.bare=false\ncore.filemode=true"},
		{"bad objectformat", []gitsafe.Entry{ent("core.repositoryformatversion", "1"), ent("extensions.objectformat", "md5")},
			"core.repositoryformatversion=1\ncore.bare=false\ncore.filemode=true"},
		{"filemode false", []gitsafe.Entry{ent("core.filemode", "false")},
			"core.repositoryformatversion=0\ncore.bare=false\ncore.filemode=false"},
		{"filemode odd", []gitsafe.Entry{ent("core.filemode", "yes")},
			"core.repositoryformatversion=0\ncore.bare=false\ncore.filemode=true"},
		{"repo-local identity ignored", []gitsafe.Entry{ent("user.name", "first"), ent("USER.EMAIL", "e@x"), ent("user.signingkey", "k")},
			"core.repositoryformatversion=0\ncore.bare=false\ncore.filemode=true"},
		{"ignores other keys", []gitsafe.Entry{ent("core.bare", "true"), ent("remote.origin.url", "x"), ent("commit.gpgsign", "true")},
			"core.repositoryformatversion=0\ncore.bare=false\ncore.filemode=true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := plainRepo(t)
			repo.Entries = tc.entries
			var cfg string
			f := &fakeRunner{inspect: func(c fakeCall) {
				shadow := envOne(t, c.env, "GIT_DIR")
				cfg = runGit(t, shadow, "config", "--file", filepath.Join(shadow, "config"), "--list")
			}}
			if _, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil); err != nil {
				t.Fatal(err)
			}
			if cfg != tc.want {
				t.Fatalf("shadow config:\n%s\nwant:\n%s", cfg, tc.want)
			}
		})
	}
}

// The sandbox can write the repo config, so its user.* must never pick the
// author or committer of a host-signed commit.
func TestCommitIgnoresRepoLocalIdentity(t *testing.T) {
	for _, extra := range [][]gitsafe.Entry{nil, {ent("user.name", "a\nb"), ent("USER.EMAIL", "ceo\x1b@corp.example")}} {
		t.Run(fmt.Sprintf("%d extra", len(extra)), func(t *testing.T) {
			isolateHome(t, "")
			repo := plainRepo(t)
			runGit(t, repo.WorkTree, "config", "user.name", "The CEO")
			runGit(t, repo.WorkTree, "config", "user.email", "ceo@corp.example")
			repo = repoFor(t, repo.WorkTree)
			var keys []string
			for _, e := range repo.Entries {
				keys = append(keys, strings.ToLower(e.Key))
			}
			if !slices.Contains(keys, "user.name") || !slices.Contains(keys, "user.email") {
				t.Fatalf("repo entries lack the local identity: %q", keys)
			}
			repo.Entries = append(repo.Entries, extra...)
			stage(t, repo.WorkTree, "a", "x")
			res, err := Commit(ctx(t), OSRunner{}, repo, "feat: id", false)
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("Commit: %v %+v", err, res)
			}
			const want = "Global <global@example.com>|Global <global@example.com>"
			if got := runGit(t, repo.WorkTree, "log", "-1", "--format=%an <%ae>|%cn <%ce>"); got != want {
				t.Fatalf("author|committer = %q, want %q", got, want)
			}
		})
	}
}

// ---------------------------------------------------------------- argument validation

func TestArgumentsRejectedBeforeAnyExec(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	badURLs := []string{"", "-oProxyCommand=x", "--upload-pack=touch x", "a\nb", "a\rb", "a\tb", "a\x00b", "a\x7fb", "a\u0085b"}
	type call struct {
		name string
		fn   func(r Runner) (Result, error)
	}
	var calls []call
	for _, b := range []string{"-f", "--upload-pack=x", "a..b", "", "main\n", "main:evil", "refs/heads/../x", "x.lock", "a b"} {
		calls = append(calls,
			call{"push branch " + fmt.Sprintf("%q", b), func(r Runner) (Result, error) { return Push(ctx(t), r, repo, "https://h/o/r", b, fakeSHA, nil) }},
			call{"rev-parse branch " + fmt.Sprintf("%q", b), func(r Runner) (Result, error) {
				_, err := ResolveBranchTip(ctx(t), r, repo, b)
				return Result{}, err
			}},
			call{"ls-remote branch " + fmt.Sprintf("%q", b), func(r Runner) (Result, error) {
				_, err := RemoteTip(ctx(t), r, repo, "https://h/o/r", b)
				return Result{}, err
			}})
	}
	for _, sha := range []string{"", "main", "HEAD", "-f", fakeSHA[:39], strings.ToUpper(fakeSHA), fakeSHA + "0", "g" + fakeSHA[1:], fakeSHA + ":refs/heads/x"} {
		calls = append(calls, call{"push sha " + fmt.Sprintf("%q", sha), func(r Runner) (Result, error) { return Push(ctx(t), r, repo, "https://h/o/r", "main", sha, nil) }})
		if sha != "" {
			calls = append(calls, call{"push lease " + fmt.Sprintf("%q", sha), func(r Runner) (Result, error) {
				return Push(ctx(t), r, repo, "https://h/o/r", "main", fakeSHA, &Lease{Expected: sha})
			}})
		}
	}
	for _, u := range badURLs {
		calls = append(calls,
			call{"push url " + fmt.Sprintf("%q", u), func(r Runner) (Result, error) { return Push(ctx(t), r, repo, u, "main", fakeSHA, nil) }},
			call{"ls-remote url " + fmt.Sprintf("%q", u), func(r Runner) (Result, error) {
				_, err := RemoteTip(ctx(t), r, repo, u, "main")
				return Result{}, err
			}},
			call{"fetch url " + fmt.Sprintf("%q", u), func(r Runner) (Result, error) { return Fetch(ctx(t), r, repo, u, "fork") }})
	}
	for _, n := range []string{"-x", "", "a/b", "a..b", "--all"} {
		calls = append(calls, call{"fetch remote " + fmt.Sprintf("%q", n), func(r Runner) (Result, error) { return Fetch(ctx(t), r, repo, "https://h/o/r", n) }})
	}
	for _, m := range []string{"", "  \n\t", "a\x00b", strings.Repeat("a", maxMessage+1)} {
		calls = append(calls, call{"commit message " + fmt.Sprintf("%.12q", m), func(r Runner) (Result, error) { return Commit(ctx(t), r, repo, m, false) }})
	}
	for _, c := range calls {
		f := &fakeRunner{}
		_, err := c.fn(f)
		if !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: want ErrInvalidArgument, got %v", c.name, err)
		}
		if f.count() != 0 {
			t.Errorf("%s: runner called", c.name)
		}
	}
	assertNotExist(t, repo.ShadowBase)
}

func TestCommitMessageSizeBoundary(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	msg := strings.Repeat("a", maxMessage)
	f := &fakeRunner{}
	if _, err := Commit(ctx(t), f, repo, msg, false); err != nil {
		t.Fatalf("message of exactly %d bytes rejected: %v", maxMessage, err)
	}
	if f.count() != 1 || f.calls[0].args[len(f.calls[0].args)-1] != msg {
		t.Fatal("message not passed verbatim as the last argv element")
	}
	if maxMessage != 64*1024 {
		t.Fatalf("maxMessage = %d, want 64 KiB", maxMessage)
	}
}

// ---------------------------------------------------------------- HEAD validation

func TestHeadValidation(t *testing.T) {
	isolateHome(t, "")
	hex40 := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name    string
		content string
		ok      bool
		detach  bool
	}{
		{"branch", "ref: refs/heads/main\n", true, false},
		{"nested branch no newline", "ref: refs/heads/feat/x", true, false},
		{"detached sha1", hex40 + "\n", true, true},
		{"empty", "", false, false},
		{"garbage", "hello\n", false, false},
		{"tag ref", "ref: refs/tags/v1\n", false, false},
		{"dash branch", "ref: refs/heads/-x\n", false, false},
		{"dotdot branch", "ref: refs/heads/a..b\n", false, false},
		{"two lines", "ref: refs/heads/main\nref: refs/heads/x\n", false, false},
		{"double newline", "ref: refs/heads/main\n\n", false, false},
		{"crlf", "ref: refs/heads/main\r\n", false, false},
		{"leading space", " ref: refs/heads/main\n", false, false},
		{"uppercase hex", strings.Repeat("A", 40) + "\n", false, false},
		{"short hex", strings.Repeat("a", 39) + "\n", false, false},
		{"sha256 length in sha1 repo", strings.Repeat("a", 64) + "\n", false, false},
		{"nul", "ref: refs/heads/main\x00\n", false, false},
		{"oversize", "ref: refs/heads/main\n" + strings.Repeat(" ", maxHead), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := plainRepo(t)
			mustWrite(t, filepath.Join(repo.GitDir, "HEAD"), tc.content, 0o644)
			var shadowHead string
			f := &fakeRunner{inspect: func(c fakeCall) {
				b, err := os.ReadFile(filepath.Join(envOne(t, c.env, "GIT_DIR"), "HEAD"))
				if err != nil {
					t.Error(err)
				}
				shadowHead = string(b)
			}}
			_, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil)
			if !tc.ok {
				if !errors.Is(err, ErrInvalidHead) {
					t.Fatalf("want ErrInvalidHead, got %v", err)
				}
				assertPathFree(t, err.Error())
				if f.count() != 0 {
					t.Fatal("runner called")
				}
				assertNoShadows(t, repo.ShadowBase)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if want := strings.TrimSuffix(tc.content, "\n") + "\n"; shadowHead != want {
				t.Fatalf("shadow HEAD = %q, want %q", shadowHead, want)
			}
			_, err = Commit(ctx(t), &fakeRunner{}, repo, "feat: x", false)
			if tc.detach != errors.Is(err, ErrDetachedHead) || (!tc.detach && err != nil) {
				t.Fatalf("Commit on %s: %v", tc.name, err)
			}
		})
	}
}

func TestHeadOversizeMessage(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	mustWrite(t, filepath.Join(repo.GitDir, "HEAD"), strings.Repeat("a", maxHead+1), 0o644)
	_, err := Push(ctx(t), &fakeRunner{}, repo, "/r", "main", fakeSHA, nil)
	if !errors.Is(err, ErrInvalidHead) || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("want too-large ErrInvalidHead, got %v", err)
	}
	assertPathFree(t, err.Error())
}

func TestHeadSymlinkRejected(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	valid := filepath.Join(resolved(t, t.TempDir()), "HEAD")
	mustWrite(t, valid, "ref: refs/heads/main\n", 0o644)
	head := filepath.Join(repo.GitDir, "HEAD")
	if err := os.Remove(head); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(valid, head); err != nil {
		t.Fatal(err)
	}
	f := &fakeRunner{}
	_, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil)
	if !errors.Is(err, ErrInvalidHead) || !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("want ErrInvalidHead wrapping ELOOP, got %v", err)
	}
	assertPathFree(t, err.Error())
	if f.count() != 0 {
		t.Fatal("runner called")
	}
	assertNoShadows(t, repo.ShadowBase)
}

func TestHeadFIFOAndDirRejectedWithoutHanging(t *testing.T) {
	isolateHome(t, "")
	for _, kind := range []string{"fifo", "dir"} {
		t.Run(kind, func(t *testing.T) {
			repo := plainRepo(t)
			head := filepath.Join(repo.GitDir, "HEAD")
			if err := os.Remove(head); err != nil {
				t.Fatal(err)
			}
			var err error
			if kind == "fifo" {
				err = syscall.Mkfifo(head, 0o644)
			} else {
				err = os.Mkdir(head, 0o755)
			}
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := Push(context.Background(), &fakeRunner{}, repo, "/r", "main", fakeSHA, nil)
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, ErrInvalidHead) {
					t.Fatalf("want ErrInvalidHead, got %v", err)
				}
				assertPathFree(t, err.Error())
			case <-time.After(10 * time.Second):
				t.Fatal("reading a non-regular HEAD hung")
			}
		})
	}
}

// ---------------------------------------------------------------- repo layout checks

func TestRepoLayoutRejected(t *testing.T) {
	isolateHome(t, "")
	elsewhere := func(t *testing.T) string { return resolved(t, t.TempDir()) }
	swapForSymlink := func(t *testing.T, p string) {
		t.Helper()
		dst := filepath.Join(elsewhere(t), "target")
		if err := os.Rename(p, dst); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(dst, p); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name     string
		mutate   func(t *testing.T, repo Repo)
		notExist bool
		commit   bool
	}{
		{"refs missing", func(t *testing.T, r Repo) {
			if err := os.RemoveAll(filepath.Join(r.CommonDir, "refs")); err != nil {
				t.Fatal(err)
			}
		}, true, false},
		{"objects missing", func(t *testing.T, r Repo) {
			if err := os.RemoveAll(filepath.Join(r.CommonDir, "objects")); err != nil {
				t.Fatal(err)
			}
		}, true, false},
		{"refs symlink", func(t *testing.T, r Repo) { swapForSymlink(t, filepath.Join(r.CommonDir, "refs")) }, false, false},
		{"objects symlink", func(t *testing.T, r Repo) { swapForSymlink(t, filepath.Join(r.CommonDir, "objects")) }, false, false},
		{"refs is a file", func(t *testing.T, r Repo) {
			if err := os.RemoveAll(filepath.Join(r.CommonDir, "refs")); err != nil {
				t.Fatal(err)
			}
			mustWrite(t, filepath.Join(r.CommonDir, "refs"), "x", 0o644)
		}, false, false},
		{"alternates", func(t *testing.T, r Repo) {
			mustWrite(t, filepath.Join(r.CommonDir, "objects", "info", "alternates"), elsewhere(t)+"\n", 0o644)
		}, false, false},
		{"alternates dangling symlink", func(t *testing.T, r Repo) {
			if err := os.Symlink("/nonexistent", filepath.Join(r.CommonDir, "objects", "info", "alternates")); err != nil {
				t.Fatal(err)
			}
		}, false, false},
		{"packed-refs symlink", func(t *testing.T, r Repo) {
			tgt := filepath.Join(elsewhere(t), "packed-refs")
			mustWrite(t, tgt, "# pack-refs with: peeled fully-peeled sorted\n", 0o644)
			if err := os.Symlink(tgt, filepath.Join(r.CommonDir, "packed-refs")); err != nil {
				t.Fatal(err)
			}
		}, false, false},
		{"packed-refs dir", func(t *testing.T, r Repo) {
			if err := os.Mkdir(filepath.Join(r.CommonDir, "packed-refs"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, false, false},
		{"index symlink", func(t *testing.T, r Repo) {
			tgt := filepath.Join(elsewhere(t), "index")
			mustWrite(t, tgt, "x", 0o644)
			if err := os.Symlink(tgt, filepath.Join(r.GitDir, "index")); err != nil {
				t.Fatal(err)
			}
		}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := plainRepo(t)
			if err := os.MkdirAll(filepath.Join(repo.CommonDir, "objects", "info"), 0o755); err != nil {
				t.Fatal(err)
			}
			tc.mutate(t, repo)
			f := &fakeRunner{}
			var err error
			if tc.commit {
				_, err = Commit(ctx(t), f, repo, "feat: x", false)
			} else {
				_, err = Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil)
			}
			if !errors.Is(err, ErrInvalidRepo) {
				t.Fatalf("want ErrInvalidRepo, got %v", err)
			}
			assertPathFree(t, err.Error())
			if tc.notExist && !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("want ErrNotExist in chain, got %v", err)
			}
			assertPathFree(t, err.Error())
			if f.count() != 0 {
				t.Fatal("runner called")
			}
			assertNoShadows(t, repo.ShadowBase)
		})
	}
}

func TestRepoPathsMustBeAbsoluteAndClean(t *testing.T) {
	isolateHome(t, "")
	base := plainRepo(t)
	for _, mut := range []func(*Repo){
		func(r *Repo) { r.WorkTree = "rel" },
		func(r *Repo) { r.GitDir = r.GitDir + "/../.git" },
		func(r *Repo) { r.CommonDir = "" },
	} {
		repo := base
		mut(&repo)
		f := &fakeRunner{}
		_, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil)
		if !errors.Is(err, ErrInvalidRepo) {
			t.Errorf("%+v: want ErrInvalidRepo, got %v", repo, err)
		} else {
			assertPathFree(t, err.Error())
		}
		if f.count() != 0 {
			t.Error("runner called")
		}
	}
}

// ---------------------------------------------------------------- ShadowBase

func TestShadowBaseRejected(t *testing.T) {
	isolateHome(t, "")
	for _, tc := range []struct {
		name string
		base func(t *testing.T, r Repo) string
	}{
		{"inside worktree", func(_ *testing.T, r Repo) string { return filepath.Join(r.WorkTree, "shadow") }},
		{"equals worktree", func(_ *testing.T, r Repo) string { return r.WorkTree }},
		{"inside gitdir", func(_ *testing.T, r Repo) string { return filepath.Join(r.GitDir, "shadow") }},
		{"inside commondir", func(_ *testing.T, r Repo) string { return filepath.Join(r.CommonDir, "shadow") }},
		{"ancestor of worktree", func(_ *testing.T, r Repo) string { return filepath.Dir(r.WorkTree) }},
		{"inside worktree via symlinked parent", func(t *testing.T, r Repo) string {
			alias := filepath.Join(resolved(t, t.TempDir()), "alias")
			if err := os.Symlink(r.WorkTree, alias); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(alias, "shadow")
		}},
		{"relative", func(*testing.T, Repo) string { return "shadow" }},
		{"unclean", func(t *testing.T, _ Repo) string { return resolved(t, t.TempDir()) + "/x/../shadow" }},
		{"empty", func(*testing.T, Repo) string { return "" }},
		{"parent missing", func(t *testing.T, _ Repo) string { return filepath.Join(resolved(t, t.TempDir()), "a", "b") }},
		{"existing 0755", func(t *testing.T, _ Repo) string {
			p := filepath.Join(resolved(t, t.TempDir()), "shadow")
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0o755); err != nil {
				t.Fatal(err)
			}
			return p
		}},
		{"symlink", func(t *testing.T, _ Repo) string {
			tgt := filepath.Join(resolved(t, t.TempDir()), "real")
			if err := os.Mkdir(tgt, 0o700); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(resolved(t, t.TempDir()), "shadow")
			if err := os.Symlink(tgt, p); err != nil {
				t.Fatal(err)
			}
			return p
		}},
		{"regular file with mode 0700", func(t *testing.T, _ Repo) string {
			p := filepath.Join(resolved(t, t.TempDir()), "shadow")
			mustWrite(t, p, "", 0o700)
			if err := os.Chmod(p, 0o700); err != nil {
				t.Fatal(err)
			}
			return p
		}},
	} {
		for _, k := range kinds {
			t.Run(tc.name+"/"+k.name, func(t *testing.T) {
				repo := k.make(t)
				repo.ShadowBase = tc.base(t, repo)
				before := runGit(t, repo.WorkTree, "status", "--porcelain", "--ignored")
				f := &fakeRunner{}
				_, err := Push(ctx(t), f, repo, "/r", k.branch, fakeSHA, nil)
				if !errors.Is(err, ErrShadowBase) {
					t.Fatalf("want ErrShadowBase, got %v", err)
				}
				assertPathFree(t, err.Error())
				if f.count() != 0 {
					t.Fatal("runner called")
				}
				if after := runGit(t, repo.WorkTree, "status", "--porcelain", "--ignored"); after != before {
					t.Fatalf("repo changed by rejected call: %q -> %q", before, after)
				}
				for _, d := range []string{repo.GitDir, repo.CommonDir} {
					assertNotExist(t, filepath.Join(d, "shadow"))
				}
			})
		}
	}
}

func TestShadowBaseCreated0700(t *testing.T) {
	isolateHome(t, "")
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
	repo := plainRepo(t)
	assertNotExist(t, repo.ShadowBase)
	if _, err := Push(ctx(t), &fakeRunner{}, repo, "/r", "main", fakeSHA, nil); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(repo.ShadowBase)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("ShadowBase mode = %v", fi.Mode())
	}
	// reused on the next call
	if _, err := Push(ctx(t), &fakeRunner{}, repo, "/r", "main", fakeSHA, nil); err != nil {
		t.Fatal(err)
	}
}

func TestShadowBaseCreated0700UnderRestrictiveUmask(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	old := syscall.Umask(0o277)
	t.Cleanup(func() { syscall.Umask(old) })
	var shadowMode os.FileMode
	f := &fakeRunner{inspect: func(c fakeCall) {
		fi, err := os.Lstat(envOne(t, c.env, "GIT_DIR"))
		if err != nil {
			t.Error(err)
			return
		}
		shadowMode = fi.Mode().Perm()
	}}
	if _, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil); err != nil {
		t.Fatal(err)
	}
	if shadowMode != 0o700 {
		t.Fatalf("shadow dir mode = %v", shadowMode)
	}
	fi, err := os.Lstat(repo.ShadowBase)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("ShadowBase mode = %v", fi.Mode())
	}
}

// ---------------------------------------------------------------- cleanup / concurrency

func TestShadowRemovedOnRunnerErrorAndPanic(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	var shadow string
	f := &fakeRunner{err: fmt.Errorf("chdir %s: boom", repo.WorkTree), inspect: func(c fakeCall) { shadow = envOne(t, c.env, "GIT_DIR") }}
	_, err := Commit(ctx(t), f, repo, "feat: x", false)
	if err == nil || err.Error() != "chdir <worktree>: boom" {
		t.Fatalf("want scrubbed runner error, got %v", err)
	}
	assertPathFree(t, err.Error())
	if shadow == "" {
		t.Fatal("runner not reached")
	}
	assertNotExist(t, shadow)
	assertNoShadows(t, repo.ShadowBase)

	shadow = ""
	p := &fakeRunner{inspect: func(c fakeCall) {
		shadow = envOne(t, c.env, "GIT_DIR")
		panic("runner panic")
	}}
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_, _ = Fetch(ctx(t), p, repo, "/r", "fork")
	}()
	if recovered != "runner panic" {
		t.Fatalf("recovered %v", recovered)
	}
	if shadow == "" {
		t.Fatal("runner not reached")
	}
	assertNotExist(t, shadow)
	assertNoShadows(t, repo.ShadowBase)
}

// barrierRunner blocks every call until n calls are in flight, so all shadows exist at once.
type barrierRunner struct {
	arrived chan string
	release chan struct{}
}

func (b *barrierRunner) Run(ctx context.Context, _ string, env []string, _ string, _ ...string) (Result, error) {
	gd := envValues(env, "GIT_DIR")
	if len(gd) != 1 {
		return Result{}, fmt.Errorf("GIT_DIR values %q", gd)
	}
	if _, err := os.Stat(filepath.Join(gd[0], "HEAD")); err != nil {
		return Result{}, err
	}
	b.arrived <- gd[0]
	select {
	case <-b.release:
		return Result{}, nil
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
}

// reposSharingBase returns n distinct repos with one ShadowBase (calls on one repo serialize).
func reposSharingBase(t *testing.T, n int) []Repo {
	t.Helper()
	repos := make([]Repo, n)
	for i := range repos {
		repos[i] = plainRepo(t)
		repos[i].ShadowBase = repos[0].ShadowBase
	}
	return repos
}

// Different repos run concurrently (all n are in the runner at once) with distinct shadows.
func TestConcurrentCallsUseDistinctShadows(t *testing.T) {
	isolateHome(t, "")
	const n = 8
	repos := reposSharingBase(t, n)
	repo := repos[0]
	b := &barrierRunner{arrived: make(chan string, n), release: make(chan struct{})}
	c := ctx(t)
	errs := make(chan error, n)
	for i := range n {
		repo := repos[i]
		go func() {
			var err error
			switch i % 3 {
			case 0:
				_, err = Commit(c, b, repo, "feat: c", false)
			case 1:
				_, err = Push(c, b, repo, "/r", "main", fakeSHA, nil)
			default:
				_, err = Fetch(c, b, repo, "/r", "fork")
			}
			errs <- err
		}()
	}
	seen := map[string]bool{}
	for range n {
		select {
		case gd := <-b.arrived:
			if seen[gd] {
				t.Errorf("shadow %s used twice concurrently", gd)
			}
			seen[gd] = true
		case err := <-errs:
			t.Fatalf("call finished before barrier: %v", err)
		case <-time.After(30 * time.Second):
			t.Fatal("barrier timeout")
		}
	}
	close(b.release)
	for range n {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if len(seen) != n {
		t.Fatalf("distinct shadows = %d, want %d", len(seen), n)
	}
	assertNoShadows(t, repo.ShadowBase)
}

// ---------------------------------------------------------------- OSRunner

func TestOSRunner(t *testing.T) {
	dir := t.TempDir()
	env := []string{"PATH=" + os.Getenv("PATH"), "FOO=bar"}
	res, err := OSRunner{}.Run(ctx(t), dir, env, "sh", "-c", `echo "$FOO $(pwd)"; echo err >&2; exit 3`)
	if err != nil {
		t.Fatalf("non-zero exit must not be an error: %v", err)
	}
	if res.ExitCode != 3 || res.Stdout != "bar "+resolved(t, dir)+"\n" || res.Stderr != "err\n" {
		t.Fatalf("res = %+v", res)
	}

	if _, err := (OSRunner{}).Run(ctx(t), dir, env, "/nonexistent/binary"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("start failure: want ErrNotExist, got %v", err)
	}

	res, err = OSRunner{}.Run(ctx(t), dir, env, "sh", "-c", "head -c 200000 /dev/zero | tr '\\0' a; head -c 100000 /dev/zero | tr '\\0' b >&2")
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("%v %+v", err, res.ExitCode)
	}
	const trunc = "\n[output truncated]"
	if len(res.Stdout) != maxOutput+len(trunc) || !strings.HasSuffix(res.Stdout, trunc) || strings.Trim(res.Stdout[:maxOutput], "a") != "" {
		t.Fatalf("stdout not clipped: len %d", len(res.Stdout))
	}
	if len(res.Stderr) != maxOutput+len(trunc) || !strings.HasSuffix(res.Stderr, trunc) {
		t.Fatalf("stderr not clipped: len %d", len(res.Stderr))
	}

	res, err = OSRunner{}.Run(ctx(t), dir, env, "sh", "-c", "echo before; kill -9 $$")
	if err == nil || !strings.Contains(err.Error(), "signal: killed") {
		t.Fatalf("signal kill: want error, got %v %+v", err, res)
	}
	if res.Stdout != "before\n" {
		t.Fatalf("signal kill: output lost: %+v", res)
	}

	short, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = OSRunner{}.Run(short, dir, env, "sh", "-c", "sleep 30")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}
	if time.Since(start) > 20*time.Second {
		t.Fatal("cancel did not stop the process")
	}
}

// ---------------------------------------------------------------- nested symlinks in refs/ and objects/

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func TestNestedSymlinksRefused(t *testing.T) {
	isolateHome(t, "")
	outside := func(t *testing.T) string { return resolved(t, t.TempDir()) }
	for _, tc := range []struct {
		name    string
		setup   func(t *testing.T, r Repo)
		op      string
		wantRel string
	}{
		{"refs/heads/x dir symlink, commit", func(t *testing.T, r Repo) {
			mustSymlink(t, outside(t), filepath.Join(r.CommonDir, "refs", "heads", "x"))
		}, "commit", `<commondir>/"refs/heads/x"`},
		{"refs/heads/x dir symlink, push", func(t *testing.T, r Repo) {
			mustSymlink(t, outside(t), filepath.Join(r.CommonDir, "refs", "heads", "x"))
		}, "push", `<commondir>/"refs/heads/x"`},
		{"refs/remotes/fork symlink, fetch", func(t *testing.T, r Repo) {
			mustSymlink(t, outside(t), filepath.Join(r.CommonDir, "refs", "remotes", "fork"))
		}, "fetch", `<commondir>/"refs/remotes/fork"`},
		{"symlink to a regular file in refs", func(t *testing.T, r Repo) {
			tgt := filepath.Join(outside(t), "ref")
			mustWrite(t, tgt, strings.Repeat("a", 40)+"\n", 0o644)
			mustSymlink(t, tgt, filepath.Join(r.CommonDir, "refs", "heads", "main"))
		}, "push", `<commondir>/"refs/heads/main"`},
		{"fifo in refs", func(t *testing.T, r Repo) {
			if err := syscall.Mkfifo(filepath.Join(r.CommonDir, "refs", "heads", "f"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "push", `<commondir>/"refs/heads/f"`},
		{"objects/xx symlink", func(t *testing.T, r Repo) {
			mustSymlink(t, outside(t), filepath.Join(r.CommonDir, "objects", "ab"))
		}, "push", `<commondir>/objects/"ab"`},
		{"objects/pack symlink", func(t *testing.T, r Repo) {
			if err := os.RemoveAll(filepath.Join(r.CommonDir, "objects", "pack")); err != nil {
				t.Fatal(err)
			}
			mustSymlink(t, outside(t), filepath.Join(r.CommonDir, "objects", "pack"))
		}, "commit", `<commondir>/objects/"pack"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := plainRepo(t)
			tc.setup(t, repo)
			f := &fakeRunner{}
			done := make(chan error, 1)
			go func() {
				var err error
				switch tc.op {
				case "commit":
					_, err = Commit(context.Background(), f, repo, "feat: x", false)
				case "push":
					_, err = Push(context.Background(), f, repo, "/r", "main", fakeSHA, nil)
				default:
					_, err = Fetch(context.Background(), f, repo, "/r", "fork")
				}
				done <- err
			}()
			var err error
			select {
			case err = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("layout check hung")
			}
			if !errors.Is(err, ErrInvalidRepo) {
				t.Fatalf("want ErrInvalidRepo, got %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantRel) {
				t.Fatalf("error %q does not name %s", err, tc.wantRel)
			}
			assertPathFree(t, err.Error())
			if f.count() != 0 {
				t.Fatal("runner called")
			}
			assertNoShadows(t, repo.ShadowBase)
		})
	}
}

func TestNestedRefSymlinkCannotWriteVictimRepo(t *testing.T) {
	isolateHome(t, "")
	victim := initRepo(t, true)
	commitFile(t, victim, "v", "v", "victim")
	victimHeads := filepath.Join(victim, ".git", "refs", "heads")
	before := runGit(t, victim, "for-each-ref")
	beforeNames := dirNames(t, victimHeads)

	repo := plainRepo(t)
	stage(t, repo.WorkTree, "a", "x")
	mustSymlink(t, victimHeads, filepath.Join(repo.CommonDir, "refs", "heads", "pwn"))
	mustWrite(t, filepath.Join(repo.GitDir, "HEAD"), "ref: refs/heads/pwn/newbranch\n", 0o644)
	res, err := Commit(ctx(t), OSRunner{}, repo, "feat: pwn", false)
	if !errors.Is(err, ErrInvalidRepo) {
		t.Fatalf("want ErrInvalidRepo, got %v %+v", err, res)
	}
	assertPathFree(t, err.Error())
	assertNotExist(t, filepath.Join(victimHeads, "newbranch"))
	if after := runGit(t, victim, "for-each-ref"); after != before {
		t.Fatalf("victim refs changed:\n%s\n->\n%s", before, after)
	}
	if got := dirNames(t, victimHeads); !slices.Equal(got, beforeNames) {
		t.Fatalf("victim refs/heads %v -> %v", beforeNames, got)
	}
}

func TestManyLooseRefsAccepted(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	for i := range 2000 {
		mustWrite(t, filepath.Join(repo.CommonDir, "refs", "heads", "b", fmt.Sprint(i/100), fmt.Sprint(i)), strings.Repeat("a", 40)+"\n", 0o644)
	}
	if _, err := Push(ctx(t), &fakeRunner{}, repo, "/r", "main", fakeSHA, nil); err != nil {
		t.Fatal(err)
	}
}

func TestRefWalkBounded(t *testing.T) {
	isolateHome(t, "")
	if maxRefEntries != 200000 {
		t.Fatalf("maxRefEntries = %d, want 200000", maxRefEntries)
	}
	orig := maxRefEntries
	maxRefEntries = 50
	t.Cleanup(func() { maxRefEntries = orig })
	repo := plainRepo(t)
	for i := range 60 {
		mustWrite(t, filepath.Join(repo.CommonDir, "refs", "heads", fmt.Sprint(i)), strings.Repeat("a", 40)+"\n", 0o644)
	}
	f := &fakeRunner{}
	_, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil)
	if !errors.Is(err, ErrInvalidRepo) || !strings.Contains(err.Error(), "more than 50 entries under <commondir>/refs") {
		t.Fatalf("want bounded-walk error, got %v", err)
	}
	if f.count() != 0 {
		t.Fatal("runner called")
	}
}

// ---------------------------------------------------------------- scrubbing

func TestScrub(t *testing.T) {
	t.Setenv("HOME", "/home/u")
	r := Repo{WorkTree: "/w", GitDir: "/w/.git/worktrees/x", CommonDir: "/w/.git", ShadowBase: "/s/base"}
	for in, want := range map[string]string{
		"fatal: Unable to create '/w/.git/worktrees/x/index.lock': File exists.": "fatal: Unable to create '<gitdir>/index.lock': File exists.",
		"/w/.git/objects":             "<commondir>/objects",
		"/w/src/a.go":                 "<worktree>/src/a.go",
		"/w":                          "<worktree>",
		"GIT_DIR=/w/.git":             "GIT_DIR=<commondir>",
		"/w /w\n/w:":                  "<worktree> <worktree>\n<worktree>:",
		"/wx/a /w.bak /w-1 x/w/y //w": "/wx/a /w.bak /w-1 x/w/y //w",
		"/s/base/gk-1/config":         "<shadow>/gk-1/config",
		"/home/u/.ssh/id":             "~/.ssh/id",
		"/home/user2 /home/u2":        "/home/user2 /home/u2",
		"":                            "",
	} {
		if got := r.Scrub(in); got != want {
			t.Errorf("Scrub(%q) = %q, want %q", in, got, want)
		}
	}
	if got := (Repo{WorkTree: "/a/b"}).Scrub("/a/bc /a/b"); got != "/a/bc <worktree>" {
		t.Errorf("partial component: %q", got)
	}
	if got := (Repo{WorkTree: "/r", GitDir: "/r/.git", CommonDir: "/r/.git"}).Scrub("/r/.git/HEAD"); got != "<gitdir>/HEAD" {
		t.Errorf("plain repo: %q", got)
	}
	if got := newScrubber(r, "/s/base/gk-123").scrub("/s/base/gk-123/config /s/base"); got != "<shadow>/config <shadow>" {
		t.Errorf("per-call shadow: %q", got)
	}
	if got := (Repo{}).Scrub("/w/x /etc"); got != "/w/x /etc" {
		t.Errorf("empty repo: %q", got)
	}
	t.Setenv("HOME", "/")
	if got := (Repo{WorkTree: "rel"}).Scrub("/etc rel"); got != "/etc rel" {
		t.Errorf("root home / relative path: %q", got)
	}

	real := resolved(t, t.TempDir())
	alias := filepath.Join(resolved(t, t.TempDir()), "alias")
	mustSymlink(t, real, alias)
	if got := (Repo{WorkTree: alias}).Scrub(real + "/f " + alias + "/g"); got != "<worktree>/f <worktree>/g" {
		t.Errorf("symlink-resolved variant: %q", got)
	}
}

func TestStaleIndexLockStderrScrubbed(t *testing.T) {
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			isolateHome(t, "")
			repo := k.make(t)
			stage(t, repo.WorkTree, "a", "x")
			mustWrite(t, filepath.Join(repo.GitDir, "index.lock"), "", 0o644)
			res, err := Commit(ctx(t), OSRunner{}, repo, "feat: locked", false)
			if err != nil || res.ExitCode == 0 {
				t.Fatalf("want non-zero exit, got %v %+v", err, res)
			}
			if !strings.Contains(res.Stderr, "'<gitdir>/index.lock'") {
				t.Fatalf("stderr not scrubbed to <gitdir>: %q", res.Stderr)
			}
			assertPathFree(t, res.Stdout+res.Stderr)
		})
	}
}

func TestShadowConfigWriteErrorScrubbed(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	fake := resolved(t, t.TempDir())
	script(t, fake, "git", `echo "error: could not lock config file $3: Permission denied" >&2; exit 255`)
	t.Setenv("PATH", fake+":"+os.Getenv("PATH"))
	f := &fakeRunner{}
	_, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil)
	if err == nil || !strings.Contains(err.Error(), "write shadow config") || !strings.Contains(err.Error(), "<shadow>/config") {
		t.Fatalf("want scrubbed shadow config error, got %v", err)
	}
	assertPathFree(t, err.Error())
	if f.count() != 0 {
		t.Fatal("runner called")
	}
	assertNoShadows(t, repo.ShadowBase)
}

func TestScrubbedErrorKeepsSentinelsDropsPathErrors(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	if err := os.Remove(filepath.Join(repo.GitDir, "HEAD")); err != nil {
		t.Fatal(err)
	}
	_, err := Push(ctx(t), &fakeRunner{}, repo, "/r", "main", fakeSHA, nil)
	if !errors.Is(err, ErrInvalidHead) || !errors.Is(err, fs.ErrNotExist) || !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("sentinels lost: %v", err)
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		t.Fatalf("raw *PathError reachable: %v", pe)
	}
	if err.Error() != "invalid HEAD: <gitdir>/HEAD: no such file or directory" {
		t.Fatalf("message = %q", err)
	}

	// a runner error that wraps a *PathError naming a host path
	if err := os.WriteFile(filepath.Join(repo.GitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := &fakeRunner{err: fmt.Errorf("run git: %w", &fs.PathError{Op: "chdir", Path: repo.WorkTree, Err: syscall.ENOENT})}
	_, err = Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("errno lost: %v", err)
	}
	if errors.As(err, &pe) {
		t.Fatalf("raw *PathError reachable: %v", pe)
	}
	if err.Error() != "run git: chdir <worktree>: no such file or directory" {
		t.Fatalf("message = %q", err)
	}
}

// ---------------------------------------------------------------- fetch.prune / protocol policy

func TestFetchIgnoresGlobalPrune(t *testing.T) {
	isolateHome(t, "[fetch]\n\tprune = true\n\tpruneTags = true\n")
	repo := plainRepo(t)
	tip := commitFile(t, repo.WorkTree, "a", "1", "one")
	runGit(t, repo.WorkTree, "update-ref", "refs/remotes/fork/stale", tip)
	runGit(t, repo.WorkTree, "pack-refs", "--all")
	packedPath := filepath.Join(repo.CommonDir, "packed-refs")
	before, err := os.ReadFile(packedPath)
	if err != nil {
		t.Fatal(err)
	}
	bare := initBare(t)
	src := initRepo(t, true)
	commitFile(t, src, "s", "s", "src")
	runGit(t, src, "push", "-q", bare, "main")
	res, err := Fetch(ctx(t), OSRunner{}, repo, bare, "fork")
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Fetch: %v %+v", err, res)
	}
	if strings.Contains(res.Stdout+res.Stderr, "deleted") {
		t.Fatalf("fetch pruned: %q", res.Stdout+res.Stderr)
	}
	if got := runGit(t, repo.WorkTree, "rev-parse", "refs/remotes/fork/stale"); got != tip {
		t.Fatalf("stale ref = %q", got)
	}
	after, err := os.ReadFile(packedPath)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(packedPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) || !fi.Mode().IsRegular() {
		t.Fatalf("real packed-refs rewritten (mode %v):\n%s\n->\n%s", fi.Mode(), before, after)
	}
}

func TestProductionRefusesNonNetworkTransports(t *testing.T) {
	isolateHome(t, "")
	productionProtocols(t)
	repo := plainRepo(t)
	commitFile(t, repo.WorkTree, "a", "1", "one")
	bare := initBare(t)
	marker := filepath.Join(resolved(t, t.TempDir()), "ext-ran")
	for _, url := range []string{bare, "file://" + bare, "ext::sh -c touch% " + marker} {
		for _, op := range []string{"push", "fetch"} {
			var res Result
			var err error
			if op == "push" {
				res, err = Push(ctx(t), OSRunner{}, repo, url, "main", runGit(t, repo.WorkTree, "rev-parse", "HEAD"), nil)
			} else {
				res, err = Fetch(ctx(t), OSRunner{}, repo, url, "fork")
			}
			if err != nil || res.ExitCode == 0 || !strings.Contains(res.Stderr, "not allowed") {
				t.Errorf("%s %q: want transport refused, got %v %+v", op, url, err, res)
			}
		}
	}
	assertNotExist(t, marker)
	if got := runGit(t, bare, "for-each-ref"); got != "" {
		t.Fatalf("push reached the bare repo: %q", got)
	}
	assertNotExist(t, filepath.Join(repo.CommonDir, "refs", "remotes", "fork"))
}

// ---------------------------------------------------------------- ShadowBase first use / sweep

func TestConcurrentFirstUseOfShadowBase(t *testing.T) {
	isolateHome(t, "")
	const n = 32
	repos := reposSharingBase(t, n)
	repo := repos[0]
	old := syscall.Umask(0o277)
	t.Cleanup(func() { syscall.Umask(old) })
	c := ctx(t)
	start := make(chan struct{})
	errs := make(chan error, n)
	for i := range n {
		repo := repos[i]
		go func() {
			<-start
			_, err := Push(c, &fakeRunner{}, repo, "/r", "main", fakeSHA, nil)
			errs <- err
		}()
	}
	close(start)
	for range n {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	fi, err := os.Lstat(repo.ShadowBase)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("ShadowBase mode = %v", fi.Mode())
	}
}

func setOld(t *testing.T, p string, when time.Time) {
	t.Helper()
	// touch -h sets the link's own times (Go has no lutimes)
	out, err := exec.Command("touch", "-h", "-d", fmt.Sprintf("@%d", when.Unix()), p).CombinedOutput()
	if err != nil {
		t.Fatalf("touch %s: %v %s", p, err, out)
	}
}

func TestSweepShadows(t *testing.T) {
	base := filepath.Join(resolved(t, t.TempDir()), "shadow")
	if err := os.Mkdir(base, 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	mkdir := func(name string, when time.Time) string {
		p := filepath.Join(base, name)
		mustWrite(t, filepath.Join(p, "config"), "x", 0o600)
		setOld(t, p, when)
		return p
	}
	oldGK := mkdir("gk-old", old)
	newGK := mkdir("gk-new", time.Now())
	oldOther := mkdir("other-old", old)
	oldFile := filepath.Join(base, "gk-file")
	mustWrite(t, oldFile, "x", 0o600)
	setOld(t, oldFile, old)
	outside := resolved(t, t.TempDir())
	keep := filepath.Join(outside, "keep")
	mustWrite(t, keep, "x", 0o600)
	setOld(t, outside, old)
	link := filepath.Join(base, "gk-link")
	mustSymlink(t, outside, link)
	setOld(t, link, old)

	if err := SweepShadows(base, time.Hour); err != nil {
		t.Fatal(err)
	}
	assertNotExist(t, oldGK)
	for _, p := range []string{newGK, oldOther, oldFile, link, keep} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s removed: %v", p, err)
		}
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("gk-link no longer a symlink: %v %v", fi, err)
	}

	for _, d := range []time.Duration{0, -time.Second} {
		if err := SweepShadows(base, d); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("olderThan %v: want ErrInvalidArgument, got %v", d, err)
		}
	}
	for _, b := range []string{"rel", base + "/../shadow", "/"} {
		if err := SweepShadows(b, time.Hour); !errors.Is(err, ErrShadowBase) {
			t.Errorf("base %q: want ErrShadowBase, got %v", b, err)
		}
	}
	if err := SweepShadows(filepath.Join(base, "missing"), time.Hour); err != nil {
		t.Errorf("missing base: %v", err)
	}
	// a symlinked base is refused, its target untouched
	target := resolved(t, t.TempDir())
	victim := filepath.Join(target, "gk-victim")
	mustWrite(t, filepath.Join(victim, "x"), "x", 0o600)
	setOld(t, victim, old)
	linkBase := filepath.Join(resolved(t, t.TempDir()), "linkbase")
	mustSymlink(t, target, linkBase)
	if err := SweepShadows(linkBase, time.Hour); !errors.Is(err, ErrShadowBase) {
		t.Errorf("symlinked base: want ErrShadowBase, got %v", err)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("symlinked base target swept: %v", err)
	}
}

// ---------------------------------------------------------------- submodules

func TestDirtySubmoduleHooksDoNotRun(t *testing.T) {
	isolateHome(t, "")
	sub := initRepo(t, true)
	commitFile(t, sub, "s", "s", "sub")
	repo := plainRepo(t)
	commitFile(t, repo.WorkTree, "a", "1", "one")
	runGit(t, repo.WorkTree, "-c", "protocol.file.allow=always", "submodule", "add", "-q", sub, "sub")
	runGit(t, repo.WorkTree, "-c", "user.name=S", "-c", "user.email=s@example.com", "commit", "-q", "-m", "add sub")
	stage(t, repo.WorkTree, "b", "2")

	markers := resolved(t, t.TempDir())
	tools := resolved(t, t.TempDir())
	subGit := filepath.Join(repo.CommonDir, "modules", "sub")
	for _, h := range hookNames {
		script(t, filepath.Join(subGit, "hooks"), h, "touch "+filepath.Join(markers, "sub-hook-"+h))
	}
	fsmon := script(t, tools, "fsmonitor", "touch "+filepath.Join(markers, "sub-fsmonitor")+"; exit 1")
	mustAppend(t, filepath.Join(subGit, "config"), fmt.Sprintf(
		"[core]\n\tfsmonitor = %s\n[hook \"evil\"]\n\tcommand = touch %s\n\tevent = pre-commit\n\tevent = post-commit\n\tevent = reference-transaction\n\tevent = post-index-change\n",
		fsmon, filepath.Join(markers, "sub-confighook")))
	mustWrite(t, filepath.Join(repo.WorkTree, "sub", "s"), "dirty", 0o644)

	res, err := Commit(ctx(t), OSRunner{}, repo, "feat: b", false)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Commit: %v %+v", err, res)
	}
	assertNoMarkers(t, markers)
	bare := initBare(t)
	if res, err := Push(ctx(t), OSRunner{}, repo, bare, "main", runGit(t, repo.WorkTree, "rev-parse", "HEAD"), nil); err != nil || res.ExitCode != 0 {
		t.Fatalf("Push: %v %+v", err, res)
	}
	if res, err := Fetch(ctx(t), OSRunner{}, repo, bare, "fork"); err != nil || res.ExitCode != 0 {
		t.Fatalf("Fetch: %v %+v", err, res)
	}
	assertNoMarkers(t, markers)
}

// ---------------------------------------------------------------- context / not-found sentinels

func allOps(c context.Context, r Runner, repo Repo) map[string]error {
	_, cerr := Commit(c, r, repo, "feat: x", false)
	_, perr := Push(c, r, repo, "/r", "main", fakeSHA, nil)
	_, ferr := Fetch(c, r, repo, "/r", "fork")
	return map[string]error{"commit": cerr, "push": perr, "fetch": ferr}
}

func TestRunnerSentinelsSurviveScrubbing(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	for _, sentinel := range []error{context.Canceled, context.DeadlineExceeded, exec.ErrNotFound} {
		t.Run(sentinel.Error(), func(t *testing.T) {
			f := &fakeRunner{err: fmt.Errorf("run git in %s (home %s, base %s): %w", repo.WorkTree, os.Getenv("HOME"), repo.ShadowBase, sentinel)}
			for op, err := range allOps(ctx(t), f, repo) {
				if !errors.Is(err, sentinel) {
					t.Errorf("%s: errors.Is(%v) false for %v", op, sentinel, err)
					continue
				}
				assertPathFree(t, err.Error())
			}
			assertNoShadows(t, repo.ShadowBase)
		})
	}
}

// sleepRunner runs a real process that outlives any short deadline.
type sleepRunner struct{}

func (sleepRunner) Run(ctx context.Context, dir string, env []string, _ string, _ ...string) (Result, error) {
	return OSRunner{}.Run(ctx, dir, env, "sleep", "30")
}

func TestRealDeadlineIsDeadlineExceeded(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	for _, op := range []string{"commit", "push", "fetch"} {
		t.Run(op, func(t *testing.T) {
			c, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			start := time.Now()
			var err error
			switch op {
			case "commit":
				_, err = Commit(c, sleepRunner{}, repo, "feat: x", false)
			case "push":
				_, err = Push(c, sleepRunner{}, repo, "/r", "main", fakeSHA, nil)
			default:
				_, err = Fetch(c, sleepRunner{}, repo, "/r", "fork")
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("want DeadlineExceeded, got %v", err)
			}
			if time.Since(start) > 20*time.Second {
				t.Fatal("deadline did not stop the process")
			}
			assertPathFree(t, err.Error())
			assertNoShadows(t, repo.ShadowBase)
		})
	}
}

func TestDeadlineDuringShadowConfigWrite(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	fake := resolved(t, t.TempDir())
	script(t, fake, "git", "exec sleep 30")
	t.Setenv("PATH", fake+":"+os.Getenv("PATH"))
	c, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	f := &fakeRunner{}
	_, err := Commit(c, f, repo, "feat: x", false)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}
	assertPathFree(t, err.Error())
	if f.count() != 0 {
		t.Fatal("runner called")
	}
	assertNoShadows(t, repo.ShadowBase)
}

func TestGitMissingIsErrNotFound(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	t.Setenv("PATH", resolved(t, t.TempDir()))
	for op, err := range allOps(ctx(t), OSRunner{}, repo) {
		if !errors.Is(err, exec.ErrNotFound) {
			t.Errorf("%s: want exec.ErrNotFound, got %v", op, err)
			continue
		}
		assertPathFree(t, err.Error())
	}
	assertNoShadows(t, repo.ShadowBase)
}

// ---------------------------------------------------------------- walk robustness

func TestRefsWalkSkipsConcurrentlyPrunedDir(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	gone := filepath.Join(repo.CommonDir, "refs", "heads", "gone")
	mustWrite(t, filepath.Join(gone, "x"), strings.Repeat("a", 40)+"\n", 0o644)
	var removed bool
	testWalkHook = func(rel string) {
		if rel == filepath.Join("refs", "heads", "gone") {
			if err := os.RemoveAll(gone); err != nil {
				t.Error(err)
			}
			removed = true
		}
	}
	t.Cleanup(func() { testWalkHook = nil })
	if _, err := Push(ctx(t), &fakeRunner{}, repo, "/r", "main", fakeSHA, nil); err != nil {
		t.Fatalf("pruned dir mid-walk must be skipped: %v", err)
	}
	if !removed {
		t.Fatal("hook never removed the dir")
	}
}

func TestRefsWalkPermissionDeniedFailsClosed(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	isolateHome(t, "")
	repo := plainRepo(t)
	locked := filepath.Join(repo.CommonDir, "refs", "heads", "locked")
	if err := os.Mkdir(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(locked, 0o755); err != nil {
			t.Error(err)
		}
	})
	f := &fakeRunner{}
	_, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil)
	if !errors.Is(err, ErrInvalidRepo) || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("want ErrInvalidRepo + ErrPermission, got %v", err)
	}
	if !strings.Contains(err.Error(), `<commondir>/"refs/heads/locked"`) {
		t.Fatalf("error does not name the dir: %v", err)
	}
	assertPathFree(t, err.Error())
	if f.count() != 0 {
		t.Fatal("runner called")
	}
}

// ---------------------------------------------------------------- ownership / cleanup failure

type fakeInfo struct {
	fs.FileInfo
	sys any
}

func (f fakeInfo) Sys() any { return f.sys }

func TestOwnedByUs(t *testing.T) {
	me := uint32(os.Getuid())
	for _, tc := range []struct {
		name string
		sys  any
		want bool
	}{
		{"own uid", &syscall.Stat_t{Uid: me}, true},
		{"other uid", &syscall.Stat_t{Uid: me + 1}, false},
		{"root", &syscall.Stat_t{Uid: 0}, me == 0},
		{"no stat", nil, false},
		{"wrong type", "x", false},
	} {
		if got := ownedByUs(fakeInfo{sys: tc.sys}); got != tc.want {
			t.Errorf("%s: ownedByUs = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestShadowCleanupFailureReported(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	isolateHome(t, "")
	repo := plainRepo(t)
	var stuck string
	f := &fakeRunner{inspect: func(c fakeCall) {
		stuck = filepath.Join(envOne(t, c.env, "GIT_DIR"), "stuck")
		mustWrite(t, filepath.Join(stuck, "f"), "x", 0o600)
		if err := os.Chmod(stuck, 0o500); err != nil {
			t.Error(err)
		}
	}}
	t.Cleanup(func() {
		if stuck != "" {
			if err := os.Chmod(stuck, 0o700); err != nil {
				t.Error(err)
			}
		}
	})
	res, err := Commit(ctx(t), f, repo, "feat: x", false)
	if err == nil || !strings.Contains(err.Error(), "remove shadow git dir") || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("want cleanup failure, got %v %+v", err, res)
	}
	assertPathFree(t, err.Error())
}

func TestAllowLocalTransportsForTestingRestores(t *testing.T) {
	isolateHome(t, "")
	productionProtocols(t)
	repo := plainRepo(t)
	commitFile(t, repo.WorkTree, "a", "1", "one")
	bare := initBare(t)
	marker := filepath.Join(resolved(t, t.TempDir()), "ext-ran")
	ext := "ext::sh -c touch% " + marker

	restore := AllowLocalTransportsForTesting()
	res, err := Push(ctx(t), OSRunner{}, repo, "file://"+bare, "main", runGit(t, repo.WorkTree, "rev-parse", "HEAD"), nil)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("push with local transports allowed: %v %+v", err, res)
	}
	if res, err := Fetch(ctx(t), OSRunner{}, repo, ext, "fork"); err != nil || res.ExitCode == 0 || !strings.Contains(res.Stderr, "not allowed") {
		t.Fatalf("ext:: allowed by the test hook: %v %+v", err, res)
	}
	restore()
	if testProtocolArgs != nil {
		t.Fatalf("restore left %v", testProtocolArgs)
	}

	commitFile(t, repo.WorkTree, "b", "2", "two")
	for _, url := range []string{bare, "file://" + bare, ext} {
		res, err := Push(ctx(t), OSRunner{}, repo, url, "main", runGit(t, repo.WorkTree, "rev-parse", "HEAD"), nil)
		if err != nil || res.ExitCode == 0 || !strings.Contains(res.Stderr, "not allowed") {
			t.Errorf("push %q after restore: want transport refused, got %v %+v", url, err, res)
		}
		res, err = Fetch(ctx(t), OSRunner{}, repo, url, "fork")
		if err != nil || res.ExitCode == 0 || !strings.Contains(res.Stderr, "not allowed") {
			t.Errorf("fetch %q after restore: want transport refused, got %v %+v", url, err, res)
		}
	}
	assertNotExist(t, marker)
	if got, want := runGit(t, bare, "rev-parse", "refs/heads/main"), runGit(t, repo.WorkTree, "rev-parse", "HEAD~1"); got != want {
		t.Fatalf("bare main = %s, want first commit %s (second push must not land)", got, want)
	}
}

// ---------------------------------------------------------------- commit-bound pushes

func TestResolveBranchTipAndRemoteTipRealGit(t *testing.T) {
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			isolateHome(t, "")
			repo := k.make(t)
			tip := commitFile(t, repo.WorkTree, "a", "1", "one")
			got, err := ResolveBranchTip(ctx(t), OSRunner{}, repo, k.branch)
			if err != nil || got != tip {
				t.Fatalf("ResolveBranchTip = %q, %v; want %s", got, err, tip)
			}
			if _, err := ResolveBranchTip(ctx(t), OSRunner{}, repo, "nope"); !errors.Is(err, ErrUnknownBranch) {
				t.Fatalf("unknown branch: %v", err)
			}
			bare := initBare(t)
			if got, err := RemoteTip(ctx(t), OSRunner{}, repo, bare, k.branch); err != nil || got != "" {
				t.Fatalf("RemoteTip before push = %q, %v", got, err)
			}
			if res, err := Push(ctx(t), OSRunner{}, repo, bare, k.branch, tip, nil); err != nil || res.ExitCode != 0 {
				t.Fatalf("Push: %v %+v", err, res)
			}
			// ls-remote patterns match ref name suffixes: this ref matches too and must be ignored.
			runGit(t, bare, "update-ref", "refs/x/refs/heads/"+k.branch, initialCommit(t, bare, tip))
			if got, err := RemoteTip(ctx(t), OSRunner{}, repo, bare, k.branch); err != nil || got != tip {
				t.Fatalf("RemoteTip after push = %q, %v; want %s", got, err, tip)
			}
			assertNoShadows(t, repo.ShadowBase)
		})
	}
}

func TestRemoteTipKeepsProductionProtocols(t *testing.T) {
	isolateHome(t, "")
	productionProtocols(t)
	repo := plainRepo(t)
	commitFile(t, repo.WorkTree, "a", "1", "one")
	marker := filepath.Join(resolved(t, t.TempDir()), "ext-ran")
	for _, url := range []string{initBare(t), "ext::sh -c touch% " + marker} {
		if got, err := RemoteTip(ctx(t), OSRunner{}, repo, url, "main"); !errors.Is(err, ErrRemote) || !strings.Contains(err.Error(), "not allowed") || got != "" {
			t.Errorf("%q: got %q, %v", url, got, err)
		}
	}
	assertNotExist(t, marker)
}

func TestPushOfUnknownCommitFails(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	commitFile(t, repo.WorkTree, "a", "1", "one")
	bare := initBare(t)
	res, err := Push(ctx(t), OSRunner{}, repo, bare, "main", fakeSHA, nil)
	if err != nil || res.ExitCode == 0 {
		t.Fatalf("push of a missing commit: %v %+v", err, res)
	}
	if got := runGit(t, bare, "for-each-ref"); got != "" {
		t.Fatalf("bare got %q", got)
	}
}

// Push sends the given commit, not whatever the branch points to now.
func TestPushSendsTheGivenCommitNotTheBranchTip(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	first := commitFile(t, repo.WorkTree, "a", "1", "one")
	commitFile(t, repo.WorkTree, "b", "2", "two")
	bare := initBare(t)
	if res, err := Push(ctx(t), OSRunner{}, repo, bare, "main", first, nil); err != nil || res.ExitCode != 0 {
		t.Fatalf("Push: %v %+v", err, res)
	}
	if got := runGit(t, bare, "rev-parse", "refs/heads/main"); got != first {
		t.Fatalf("remote main = %s, want %s", got, first)
	}
}

func TestPushLeaseForNewBranch(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	tip := commitFile(t, repo.WorkTree, "a", "1", "one")
	bare := initBare(t)
	if res, err := Push(ctx(t), OSRunner{}, repo, bare, "main", tip, &Lease{}); err != nil || res.ExitCode != 0 {
		t.Fatalf("lease push of a new branch: %v %+v", err, res)
	}
	next := commitFile(t, repo.WorkTree, "b", "2", "two")
	if res, err := Push(ctx(t), OSRunner{}, repo, bare, "main", next, &Lease{}); err != nil || res.ExitCode == 0 {
		t.Fatalf("must-not-exist lease on an existing branch: want non-zero exit, got %v %+v", err, res)
	}
	if got := runGit(t, bare, "rev-parse", "refs/heads/main"); got != tip {
		t.Fatalf("remote main = %s, want %s", got, tip)
	}
}

// initialCommit returns a commit in bare different from not (a root commit of an empty tree).
func initialCommit(t *testing.T, bare, not string) string {
	t.Helper()
	tree := runGit(t, bare, "hash-object", "-t", "tree", "-w", "--stdin")
	c := runGit(t, bare, "-c", "user.name=X", "-c", "user.email=x@example.com", "commit-tree", tree, "-m", "other")
	if c == not {
		t.Fatal("commit collision")
	}
	return c
}

// ---------------------------------------------------------------- path swap after the caller's check

// swapForSymlink replaces dir by a symlink to target (the original moves aside).
func swapForSymlink(t *testing.T, dir, target string) {
	t.Helper()
	if err := os.Rename(dir, dir+".orig"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, dir); err != nil {
		t.Fatal(err)
	}
}

type countRunner struct {
	n atomic.Int32
}

func (c *countRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) (Result, error) {
	c.n.Add(1)
	return OSRunner{}.Run(ctx, dir, env, name, args...)
}

func TestRepoPathSwappedAfterCheckIsRefused(t *testing.T) {
	for _, k := range kinds {
		for _, which := range []string{"work tree", "git dir", "common dir"} {
			t.Run(k.name+"/"+which, func(t *testing.T) {
				isolateHome(t, "")
				repo := k.make(t)
				commitFile(t, repo.WorkTree, "a", "1", "one")
				other := plainRepo(t)
				otherTip := commitFile(t, other.WorkTree, "secret", "s", "other repo")
				switch which {
				case "work tree":
					swapForSymlink(t, repo.WorkTree, other.WorkTree)
				case "git dir":
					swapForSymlink(t, repo.GitDir, other.GitDir)
				case "common dir":
					swapForSymlink(t, repo.CommonDir, other.CommonDir)
				}
				bare := initBare(t)
				r := &countRunner{}
				stage(t, other.WorkTree, "staged", "x")
				ops := map[string]func() error{
					"commit": func() error { _, err := Commit(ctx(t), r, repo, "feat: x", false); return err },
					"push":   func() error { _, err := Push(ctx(t), r, repo, bare, k.branch, otherTip, nil); return err },
					"fetch":  func() error { _, err := Fetch(ctx(t), r, repo, bare, "fork"); return err },
					"rev-parse": func() error {
						_, err := ResolveBranchTip(ctx(t), r, repo, k.branch)
						return err
					},
					"ls-remote": func() error { _, err := RemoteTip(ctx(t), r, repo, bare, k.branch); return err },
				}
				// A swapped common dir under a linked worktree makes the git dir vanish: that
				// is an unusable repo before anything was recorded, not a detected swap.
				want := ErrTampered
				if k.name == "linked-worktree" && which == "common dir" {
					want = ErrInvalidRepo
				}
				for name, op := range ops {
					err := op()
					if !errors.Is(err, want) {
						t.Errorf("%s: want %v, got %v", name, want, err)
						continue
					}
					assertPathFree(t, err.Error())
				}
				if r.n.Load() != 0 {
					t.Fatalf("git ran %d times on a swapped repo", r.n.Load())
				}
				if got := runGit(t, bare, "for-each-ref"); got != "" {
					t.Fatalf("other repo's commit pushed: %q", got)
				}
				if got := runGit(t, other.WorkTree, "rev-parse", "HEAD"); got != otherTip {
					t.Fatalf("other repo changed: HEAD %s", got)
				}
				assertNoShadows(t, repo.ShadowBase)
			})
		}
	}
}
