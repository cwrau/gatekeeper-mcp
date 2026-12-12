package remoteproxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(cleanEnv(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+filepath.Join(dir, "..", "gitconfig"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

type rig struct {
	t    *testing.T
	repo string
	sess Session
	host *fakeHost
	c    *Committer
	cl   *Client
}

func newRig(t *testing.T) *rig {
	t.Helper()
	home := resolvedTemp(t)
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(home, ".gitconfig"))
	writeFile(t, filepath.Join(home, ".gitconfig"), "[user]\n\tname = Global\n\temail = global@example.com\n[commit]\n\tgpgsign = false\n")
	repo := filepath.Join(resolvedTemp(t), "proj")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "init", "-q", "-b", "main")
	runGit(t, repo, "config", "user.email", "t@example.com")
	runGit(t, repo, "config", "user.name", "T")
	runGit(t, repo, "config", "commit.gpgsign", "false")
	writeFile(t, filepath.Join(repo, "a.txt"), "a\n")
	runGit(t, repo, "add", "a.txt")
	runGit(t, repo, "commit", "-q", "-m", "base")

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeHost(t, pub)
	f.buildCommit = func(args hostproto.CommitArgs) ([]byte, error) { return gitCommitObject(t, repo, args) }
	cl := &Client{
		BaseURL: f.srv.URL, Signer: hostauth.Signer{Host: testHost, Key: priv}, ServerKey: testServerPub,
		RetryBase: time.Millisecond, RetryMax: 5 * time.Millisecond, MinPollGap: time.Millisecond,
		PollWait: time.Second, PollDeadline: 5 * time.Second,
	}
	return &rig{
		t: t, repo: repo, host: f, cl: cl,
		sess: Session{ID: "local-1", RemoteID: "rs-1", PathMap: []session.PathPair{{Container: "/workspace", Host: repo}}},
		c:    &Committer{Host: testHost, Link: cl, Git: gitexec.OSRunner{}, TempDir: t.TempDir()},
	}
}

func (r *rig) stage(name, content string) {
	r.t.Helper()
	writeFile(r.t, filepath.Join(r.repo, name), content)
	runGit(r.t, r.repo, "add", name)
}

func (r *rig) commit(msg string) (string, error) {
	return r.c.Commit(context.Background(), r.sess, CommitInput{RepoPath: "/workspace", Message: msg})
}

func TestCommitEndToEnd(t *testing.T) {
	r := newRig(t)
	base := runGit(t, r.repo, "rev-parse", "HEAD")
	runGit(t, r.repo, "remote", "add", "origin", "https://github.com/example-org/example-repo.git")
	r.stage("b.txt", "b\n")
	tree := runGit(t, r.repo, "write-tree")
	out, err := r.commit("feat: add b\n\nbody")
	if err != nil {
		t.Fatal(err)
	}
	tip := runGit(t, r.repo, "rev-parse", "refs/heads/main")
	if tip == base {
		t.Fatal("branch did not move")
	}
	if got := runGit(t, r.repo, "rev-parse", tip+"^"); got != base {
		t.Fatalf("parent = %s", got)
	}
	if got := runGit(t, r.repo, "rev-parse", tip+"^{tree}"); got != tree {
		t.Fatalf("tree = %s", got)
	}
	if !strings.HasPrefix(out, "[main "+tip[:12]+"] feat: add b") || !strings.Contains(out, "1 file changed") {
		t.Fatalf("out = %q", out)
	}
	if strings.Contains(out, r.repo) {
		t.Fatalf("output leaks host path: %q", out)
	}
	a := r.host.lastArgs
	if a.Base != base || a.Tree != tree || a.Branch != "main" || a.Message != "feat: add b\n\nbody" ||
		a.RepoURL != "https://github.com/example-org/example-repo.git" || a.UploadID != testUpload || len(a.Config) != 0 {
		t.Fatalf("args = %+v", a)
	}
	common := runGit(t, r.repo, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if want := RepoID(resolvedPath(t, common), testHost); a.RepoID != want || !hostproto.ValidRepoID(a.RepoID) {
		t.Fatalf("repo id %q, want %q", a.RepoID, want)
	}
	if r.host.lastSession != "rs-1" {
		t.Fatalf("session = %q", r.host.lastSession)
	}
	if r.host.authFailed != 0 {
		t.Fatal("unsigned or badly signed request")
	}
	bundle := filepath.Join(t.TempDir(), "got.bundle")
	if err := os.WriteFile(bundle, r.host.bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, r.repo, "bundle", "verify", bundle)
	entries, _ := os.ReadDir(r.c.TempDir)
	if len(entries) != 0 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func resolvedPath(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCommitSendsOnlyMissingObjects(t *testing.T) {
	r := newRig(t)
	base := runGit(t, r.repo, "rev-parse", "HEAD")
	r.host.tips = []string{base, strings.Repeat("e", 40), "bogus"}
	r.stage("b.txt", "b\n")
	if _, err := r.commit("feat: b"); err != nil {
		t.Fatal(err)
	}
	header := string(r.host.bundle)
	if i := strings.Index(header, "\n\n"); i > 0 {
		header = header[:i]
	}
	if !strings.Contains(header, "\n-"+base) || strings.Contains(header, "eeee") {
		t.Fatalf("bundle header = %q", header)
	}
}

func TestCommitUnreachableReturnsFixedErrorQuickly(t *testing.T) {
	r := newRig(t)
	r.stage("b.txt", "b\n")
	r.host.srv.Close()
	start := time.Now()
	_, err := r.commit("feat: b")
	if err == nil || err.Error() != "main gatekeeper unreachable, retry later" {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

func TestCommitTunnelDownOnCallDoesNotRetry(t *testing.T) {
	r := newRig(t)
	r.stage("b.txt", "b\n")
	r.host.statusFor["call"] = []int{530}
	_, err := r.commit("feat: b")
	if err == nil || err.Error() != "main gatekeeper unreachable, retry later" || r.host.count("call") != 1 {
		t.Fatalf("err=%v calls=%d", err, r.host.count("call"))
	}
	if tip := runGit(t, r.repo, "log", "-1", "--format=%s"); tip != "base" {
		t.Fatalf("branch moved: %s", tip)
	}
}

func TestCommitBranchMovedMeanwhile(t *testing.T) {
	r := newRig(t)
	r.stage("b.txt", "b\n")
	r.host.buildCommit = func(args hostproto.CommitArgs) ([]byte, error) {
		runGit(t, r.repo, "commit", "-q", "--allow-empty", "-m", "racing")
		return gitCommitObject(t, r.repo, args)
	}
	_, err := r.commit("feat: b")
	if err == nil || !strings.Contains(err.Error(), "branch moved") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), r.repo) {
		t.Fatalf("leaks host path: %v", err)
	}
	if tip := runGit(t, r.repo, "log", "-1", "--format=%s"); tip != "racing" {
		t.Fatalf("racing commit lost: %s", tip)
	}
}

func TestCommitHostileRepoConfigExecutesNothing(t *testing.T) {
	r := newRig(t)
	marker := filepath.Join(t.TempDir(), "pwned")
	r.stage("b.txt", "b\n")
	runGit(t, r.repo, "config", "core.fsmonitor", "touch "+marker)
	runGit(t, r.repo, "config", "alias.status", "!touch "+marker)
	runGit(t, r.repo, "config", "core.sshCommand", "touch "+marker)
	writeFile(t, filepath.Join(r.repo, ".git", "hooks", "pre-commit"), "#!/bin/sh\ntouch "+marker+"\n")
	if err := os.Chmod(filepath.Join(r.repo, ".git", "hooks", "pre-commit"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := r.commit("feat: b")
	if err == nil {
		t.Fatal("hostile config accepted")
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Fatal("hostile config executed")
	}
	if r.host.count("have") != 0 || r.host.count("call") != 0 {
		t.Fatal("main gatekeeper was contacted for a hostile repo")
	}
	if strings.Contains(err.Error(), r.repo) {
		t.Fatalf("leaks host path: %v", err)
	}
}

func TestCommitHooksInRepoNeverRun(t *testing.T) {
	r := newRig(t)
	marker := filepath.Join(t.TempDir(), "hook-ran")
	hook := filepath.Join(r.repo, ".git", "hooks", "pre-commit")
	writeFile(t, hook, "#!/bin/sh\ntouch "+marker+"\n")
	if err := os.Chmod(hook, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(r.repo, ".git", "hooks", "reference-transaction"), "#!/bin/sh\ntouch "+marker+"\n")
	if err := os.Chmod(filepath.Join(r.repo, ".git", "hooks", "reference-transaction"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.stage("b.txt", "b\n")
	if _, err := r.commit("feat: b"); err != nil {
		t.Fatal(err)
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Fatal("repo hook executed")
	}
}

func TestCommitRemoteFailureIsScrubbed(t *testing.T) {
	r := newRig(t)
	r.stage("b.txt", "b\n")
	r.host.failWith = "denied: cannot read /home/someone/.secret/token for " + r.repo + "/x"
	_, err := r.commit("feat: b")
	if err == nil || !strings.HasPrefix(err.Error(), "main gatekeeper: denied") {
		t.Fatalf("err = %v", err)
	}
	for _, bad := range []string{"/home/someone", r.repo} {
		if strings.Contains(err.Error(), bad) {
			t.Fatalf("leaks %q: %v", bad, err)
		}
	}
	if !strings.Contains(err.Error(), "/workspace/x") {
		t.Fatalf("not mapped to the container path: %v", err)
	}
}

func TestCommitRejectsForeignCommitObject(t *testing.T) {
	r := newRig(t)
	r.stage("b.txt", "b\n")
	r.host.buildCommit = func(args hostproto.CommitArgs) ([]byte, error) {
		args.Tree = runGit(t, r.repo, "rev-parse", "HEAD^{tree}")
		return gitCommitObject(t, r.repo, args)
	}
	_, err := r.commit("feat: b")
	if err == nil || !strings.Contains(err.Error(), "invalid commit object") {
		t.Fatalf("err = %v", err)
	}
	if tip := runGit(t, r.repo, "log", "-1", "--format=%s"); tip != "base" {
		t.Fatalf("branch moved: %s", tip)
	}
}

func TestCommitNothingStaged(t *testing.T) {
	r := newRig(t)
	_, err := r.commit("feat: b")
	if err == nil || !strings.Contains(err.Error(), "nothing to commit") || r.host.count("have") != 0 {
		t.Fatalf("err=%v", err)
	}
}

func TestCommitDetachedHeadRefused(t *testing.T) {
	r := newRig(t)
	runGit(t, r.repo, "checkout", "-q", "--detach")
	r.stage("b.txt", "b\n")
	_, err := r.commit("feat: b")
	if err == nil || !strings.Contains(err.Error(), "detached HEAD") {
		t.Fatalf("err = %v", err)
	}
	if r.host.count("have") != 0 {
		t.Fatal("contacted main")
	}
}

func TestCommitInputValidation(t *testing.T) {
	r := newRig(t)
	r.stage("b.txt", "b\n")
	for name, in := range map[string]CommitInput{
		"empty message": {RepoPath: "/workspace", Message: "  \n"},
		"nul":           {RepoPath: "/workspace", Message: "a\x00b"},
		"huge":          {RepoPath: "/workspace", Message: strings.Repeat("a", 20<<10)},
		"outside":       {RepoPath: "/etc", Message: "x"},
		"relative":      {RepoPath: "workspace", Message: "x"},
		"escape":        {RepoPath: "/workspace/../etc", Message: "x"},
	} {
		_, err := r.c.Commit(context.Background(), r.sess, in)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), r.repo) {
			t.Errorf("%s: leaks host path: %v", name, err)
		}
	}
	if r.host.count("have") != 0 {
		t.Fatal("contacted main for invalid input")
	}
}

func TestCommitUnbornBranch(t *testing.T) {
	r := newRig(t)
	repo := filepath.Join(resolvedTemp(t), "fresh")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "init", "-q", "-b", "main")
	runGit(t, repo, "config", "user.email", "t@example.com")
	runGit(t, repo, "config", "user.name", "T")
	writeFile(t, filepath.Join(repo, "a.txt"), "a\n")
	runGit(t, repo, "add", "a.txt")
	r.sess.PathMap = []session.PathPair{{Container: "/workspace", Host: repo}}
	r.host.buildCommit = func(args hostproto.CommitArgs) ([]byte, error) { return gitCommitObject(t, repo, args) }
	if _, err := r.commit("feat: first"); err != nil {
		t.Fatal(err)
	}
	if got := runGit(t, repo, "log", "-1", "--format=%s"); got != "feat: first" {
		t.Fatalf("got %q", got)
	}
}

func TestCommitSessionRootsNeverContainShadow(t *testing.T) {
	r := newRig(t)
	r.stage("b.txt", "b\n")
	r.c.Roots = func() []string { return []string{filepath.Dir(r.repo)} }
	_, err := r.commit("feat: b")
	if err == nil || !strings.Contains(err.Error(), "narrower root") {
		t.Fatalf("err = %v", err)
	}
}

func TestCommitSendsOnlyAllowedCustomConfig(t *testing.T) {
	r := newRig(t)
	r.c.ConfigAllow = []string{"pushrules.*", "user.*"}
	runGit(t, r.repo, "config", "pushrules.maxfiles", "7")
	runGit(t, r.repo, "config", "pushrules.flag", "")
	r.stage("b.txt", "b\n")
	if _, err := r.commit("feat: b"); err != nil {
		t.Fatal(err)
	}
	got := r.host.lastArgs.Config
	if len(got) != 2 || got["pushrules.maxfiles"] != "7" || got["pushrules.flag"] != "" {
		t.Fatalf("config = %v", got)
	}
}

func TestCommitRefusesCustomConfigWithoutAnAllowPattern(t *testing.T) {
	r := newRig(t)
	runGit(t, r.repo, "config", "pushrules.maxfiles", "7")
	r.stage("b.txt", "b\n")
	if _, err := r.commit("feat: b"); err == nil {
		t.Fatal("custom key accepted")
	}
	if r.host.count("call") != 0 {
		t.Fatal("main gatekeeper was contacted")
	}
}

func TestCommitHardDenyBeatsTheAllowPattern(t *testing.T) {
	r := newRig(t)
	r.c.ConfigAllow = []string{"*", "hook.*", "core.*"}
	runGit(t, r.repo, "config", "hook.x.command", "true")
	r.stage("b.txt", "b\n")
	if _, err := r.commit("feat: b"); err == nil {
		t.Fatal("hard-denied key accepted")
	}
}

func TestCommitConfigCaps(t *testing.T) {
	r := newRig(t)
	r.c.ConfigAllow = []string{"pushrules.*"}
	runGit(t, r.repo, "config", "pushrules.v", strings.Repeat("v", 4097))
	r.stage("b.txt", "b\n")
	if _, err := r.commit("feat: b"); err == nil {
		t.Fatal("oversized value accepted")
	}
	runGit(t, r.repo, "config", "pushrules.v", "ok")
	for i := range 64 {
		runGit(t, r.repo, "config", "pushrules.k"+strconv.Itoa(i), "x")
	}
	if _, err := r.commit("feat: b"); err == nil {
		t.Fatal("65 keys accepted")
	}
}

func TestCommitShowsTheServersScrubbedErrorText(t *testing.T) {
	r := newRig(t)
	r.stage("b.txt", "b\n")
	r.host.errorBody = "too many sessions for this host at /srv/secret/path"
	r.host.statusFor["call"] = []int{429}
	_, err := r.commit("feat: b")
	if err == nil || !strings.HasPrefix(err.Error(), "main gatekeeper: too many sessions for this host") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "/srv/secret") {
		t.Fatalf("host path leaked: %v", err)
	}
}

func TestCommitWithoutServerTextKeepsTheStatusLine(t *testing.T) {
	r := newRig(t)
	r.stage("b.txt", "b\n")
	r.host.statusFor["call"] = []int{418}
	_, err := r.commit("feat: b")
	if err == nil || err.Error() != "main gatekeeper answered HTTP 418" {
		t.Fatalf("err = %v", err)
	}
}

func TestCommitSendsNoURLForAnOriginTheMainGatekeeperCannotParse(t *testing.T) {
	r := newRig(t)
	runGit(t, r.repo, "remote", "add", "origin", "/srv/git/local-only.git")
	r.stage("b.txt", "b\n")
	if _, err := r.commit("feat: b"); err != nil {
		t.Fatal(err)
	}
	if r.host.lastArgs.RepoURL != "" || r.host.haveURL != "" || r.host.uploadURL != "" {
		t.Fatalf("url sent: call=%q have=%q upload=%q", r.host.lastArgs.RepoURL, r.host.haveURL, r.host.uploadURL)
	}
}

func TestCommitNeverSendsTheUserinfoOfTheOriginURL(t *testing.T) {
	r := newRig(t)
	runGit(t, r.repo, "remote", "add", "origin", "https://user:s3cret@github.com/example-org/example-repo.git")
	r.stage("b.txt", "b\n")
	if _, err := r.commit("feat: b"); err != nil {
		t.Fatal(err)
	}
	const want = "https://github.com/example-org/example-repo.git"
	if r.host.lastArgs.RepoURL != want || r.host.haveURL != want || r.host.uploadURL != want {
		t.Fatalf("urls sent: call=%q have=%q upload=%q", r.host.lastArgs.RepoURL, r.host.haveURL, r.host.uploadURL)
	}
}
