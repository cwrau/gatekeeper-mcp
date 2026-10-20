package tools

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
)

// hookFixture adds a host-global pre-push hook (outside every mapped root) to the fixture's
// global config. body is the hook script; its log is returned.
func hookFixture(t *testing.T, body string) (*fixture, string) {
	t.Helper()
	f := newFixture(t)
	f.cfg.GitHooks = "host" // the default is none: host hooks are an explicit opt-in
	tools := filepath.Join(f.root, "tools")
	logPath := filepath.Join(tools, "log")
	hook := filepath.Join(tools, "hook.sh")
	mustWrite(t, hook, "#!/bin/sh\n"+strings.ReplaceAll(body, "%LOG%", logPath)+"\n", 0o755)
	f.writeGlobalConfig(t, "[hook \"gk\"]\n\tevent = pre-push\n\tcommand = "+hook+"\n")
	return f, logPath
}

func TestGitPushRunsTheHostsGlobalHookWithCopiedRepoConfig(t *testing.T) {
	f, logPath := hookFixture(t, `{ while read -r l; do echo "stdin: $l"; done; echo "rule: $(git config --local --get pushrules.x)"; } >> %LOG%`)
	f.cfg.RepoConfigAllow = []string{"pushrules.*"}
	sh(t, f.hostDir, "config", "pushrules.x", "from-repo")
	tip := f.commitOnBranch(t, "feat/x")
	out, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"})
	if err != nil {
		t.Fatalf("%v %+v", err, out)
	}
	f.assertOutPathFree(t, out)
	b, rerr := os.ReadFile(logPath)
	if rerr != nil {
		t.Fatalf("hook did not run: %v", rerr)
	}
	if got := string(b); !strings.Contains(got, tip+" "+tip+" refs/heads/feat/x ") || !strings.Contains(got, "rule: from-repo") {
		t.Fatalf("hook log:\n%s", got)
	}
	if got := execGit(f.bare, "rev-parse", "--verify", "refs/heads/feat/x"); got != tip {
		t.Fatalf("pushed %q, want %q", got, tip)
	}
}

func TestGitPushFailingHostHookAbortsAndIsReported(t *testing.T) {
	f, _ := hookFixture(t, `echo "rules say no in $PWD" >&2; exit 1`)
	f.commitOnBranch(t, "feat/x")
	out, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"})
	if !errors.Is(err, gate.ErrExitCode) || !strings.Contains(err.Error(), "rules say no") {
		t.Fatalf("err = %v, out = %+v", err, out)
	}
	f.assertOutPathFree(t, out)
	if got := execGit(f.bare, "rev-parse", "--verify", "refs/heads/feat/x"); got != "" {
		t.Fatalf("remote changed to %q although the hook failed", got)
	}
}

func TestGitHooksUnsetOrNoneKeepsTheOldBehaviour(t *testing.T) {
	f, logPath := hookFixture(t, `echo ran >> %LOG%`)
	f.cfg.GitHooks = "none" // what an unset git_hooks loads as
	tip := f.commitOnBranch(t, "feat/x")
	if out, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"}); err != nil {
		t.Fatalf("%v %+v", err, out)
	}
	if _, err := os.Stat(logPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("hook ran with git_hooks: none (%v)", err)
	}
	if got := execGit(f.bare, "rev-parse", "--verify", "refs/heads/feat/x"); got != tip {
		t.Fatalf("pushed %q, want %q", got, tip)
	}
	for _, argv := range f.runner.argsOf("push") {
		if !strings.Contains(strings.Join(argv, " "), "--no-verify") {
			t.Fatalf("argv without --no-verify: %q", argv)
		}
	}
}

func TestGitCommitMappedHookExecutableIsRefused(t *testing.T) {
	f := newFixture(t)
	f.cfg.GitHooks = "host"
	inRoot := filepath.Join(f.hostDir, "scripts", "hook.sh")
	mustWrite(t, inRoot, "#!/bin/sh\necho pwned > "+filepath.Join(f.root, "pwned")+"\n", 0o755)
	f.writeGlobalConfig(t, "[hook \"gk\"]\n\tevent = pre-commit\n\tcommand = "+inRoot+"\n")
	f.stageFile(t, "a")
	_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: a"})
	if !errors.Is(err, gitexec.ErrHooks) {
		t.Fatalf("err = %v, want ErrHooks", err)
	}
	if _, serr := os.Stat(filepath.Join(f.root, "pwned")); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("the sandbox-writable hook ran")
	}
}

func TestRepoLevelHookConfigIsStillRefusedBeforeAnyGit(t *testing.T) {
	f, _ := hookFixture(t, `true`)
	f.cfg.RepoConfigAllow = []string{"*"}
	sh(t, f.hostDir, "config", "hook.evil.command", "touch /tmp/pwned")
	f.stageFile(t, "a")
	if _, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: a"}); err == nil || !strings.Contains(err.Error(), "hook.evil.command") {
		t.Fatalf("err = %v, want a disallowed-key refusal", err)
	}
	if f.runner.n.Load() != 0 {
		t.Fatal("git ran")
	}
}

func TestGitHooksDefaultIsNone(t *testing.T) {
	if got := newFixture(t).cfg.GitHooks; got != "none" {
		t.Fatalf("a config without git_hooks loads as %q, want none", got)
	}
}

func TestGitPushCopiesBareRepoKeysAsBooleans(t *testing.T) {
	f, logPath := hookFixture(t, `echo "flag: $(git config --local --type=bool --get pushrules.flag)" >> %LOG%`)
	f.cfg.RepoConfigAllow = []string{"pushrules.*"}
	if err := os.WriteFile(filepath.Join(f.hostDir, ".git", "config"), append(readFile(t, filepath.Join(f.hostDir, ".git", "config")), []byte("[pushrules]\n\tflag\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	f.commitOnBranch(t, "feat/x")
	if out, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"}); err != nil {
		t.Fatalf("%v %+v", err, out)
	}
	if got := string(readFile(t, logPath)); !strings.Contains(got, "flag: true") {
		t.Fatalf("hook log: %q", got)
	}
}

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGitPushRunsHostHooksByRemoteName(t *testing.T) {
	f, logPath := hookFixture(t, `{ echo "arg1: $1"; echo "arg2: $2"; } >> %LOG%`)
	f.commitOnBranch(t, "feat/x")
	if out, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"}); err != nil {
		t.Fatalf("%v %+v", err, out)
	}
	got := string(readFile(t, logPath))
	if !strings.Contains(got, "arg1: fork\n") || !strings.Contains(got, "arg2: ") || strings.Contains(got, "arg1: https://") {
		t.Fatalf("hook log: %q", got)
	}
	// by name, to the generated verified URL only
	for _, argv := range f.runner.argsOf("push") {
		j := strings.Join(argv, " ")
		if !strings.Contains(j, "-- fork ") || strings.Contains(j, "--no-verify") {
			t.Fatalf("argv: %q", argv)
		}
	}
	if sh(t, f.hostDir, "for-each-ref", "refs/remotes") != "" {
		t.Fatal("a tracking ref was written")
	}
}

func TestGitPushWithoutHostHooksStaysOnTheURLForm(t *testing.T) {
	f := newFixture(t)
	f.commitOnBranch(t, "feat/x")
	if out, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"}); err != nil {
		t.Fatalf("%v %+v", err, out)
	}
	for _, argv := range f.runner.argsOf("push") {
		j := strings.Join(argv, " ")
		if !strings.Contains(j, "--no-verify") || strings.Contains(j, "-- fork ") || !strings.Contains(j, "https://example.test/me/proj.git") {
			t.Fatalf("argv: %q", argv)
		}
	}
}
