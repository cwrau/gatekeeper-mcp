package gitexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
)

// hooksWorld is a hermetic host: a temp HOME whose global config the test controls, an empty
// system config, a hooks tool dir, and a log the hook scripts append to. Nothing here reads the
// real user's git config or hooks.
type hooksWorld struct {
	home, tools, log string
}

// newHooksWorld isolates HOME and points the system config at an empty file. global is appended
// to the global config; it may use %TOOLS% for the tool dir.
func newHooksWorld(t *testing.T, global string) *hooksWorld {
	t.Helper()
	w := &hooksWorld{tools: resolved(t, t.TempDir())}
	w.log = filepath.Join(w.tools, "log")
	w.home = isolateHome(t, strings.ReplaceAll(global, "%TOOLS%", w.tools))
	sys := filepath.Join(w.tools, "system.gitconfig")
	mustWrite(t, sys, "", 0o644)
	orig := testDiscoveryEnv
	testDiscoveryEnv = []string{"GIT_CONFIG_SYSTEM=" + sys}
	t.Cleanup(func() { testDiscoveryEnv = orig })
	return w
}

func (w *hooksWorld) logged(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(w.log)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(b)
}

// hookBody appends a tag, the stdin lines and what the hook can read with git config --local.
func (w *hooksWorld) hookBody(tag string) string {
	return fmt.Sprintf(`{
echo "%s"
while read -r line; do echo "stdin: $line"; done
echo "rule: $(git config --local --get pushrules.x)"
echo "gitdir: $GIT_DIR"
} >> %s`, tag, w.log)
}

// hookedRepo is a plain repo with one commit on feat/x, HostHooks on and its root mapped.
func hookedRepo(t *testing.T) (Repo, string, string) {
	t.Helper()
	repo := plainRepo(t)
	commitFile(t, repo.WorkTree, "a", "1", "one")
	runGit(t, repo.WorkTree, "switch", "-q", "-c", "feat/x")
	tip := commitFile(t, repo.WorkTree, "b", "2", "two")
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	return repo, tip, initBare(t)
}

func remoteHas(t *testing.T, bare, ref string) bool {
	t.Helper()
	return runGit(t, bare, "for-each-ref", "--format=%(refname)", ref) != ""
}

func TestHostHooksConfigHookRunsOnPushWithStdin(t *testing.T) {
	w := newHooksWorld(t, "[hook \"test\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/hook.sh\n")
	script(t, filepath.Join(w.tools, "bin"), "hook.sh", w.hookBody("RAN"))
	repo, tip, bare := hookedRepo(t)
	res, err := Push(ctx(t), OSRunner{}, repo, bare, "feat/x", tip, nil)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Push: %v %+v", err, res)
	}
	got := w.logged(t)
	if !strings.Contains(got, "RAN") {
		t.Fatalf("hook did not run:\n%s", got)
	}
	// stdin is "<local ref> <local sha> <remote ref> <remote sha>"; Push sends the sha itself
	if !strings.Contains(got, "stdin: "+tip+" "+tip+" refs/heads/feat/x ") {
		t.Fatalf("stdin lacks the pushed sha and ref:\n%s", got)
	}
	if !remoteHas(t, bare, "refs/heads/feat/x") {
		t.Fatal("push did not land")
	}
	assertNoShadows(t, repo.ShadowBase)
}

func TestHostHooksFailingConfigHookAbortsPushAndOutputIsScrubbed(t *testing.T) {
	w := newHooksWorld(t, "[hook \"test\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/hook.sh\n")
	script(t, filepath.Join(w.tools, "bin"), "hook.sh", `echo "refused in $PWD" >&2; echo "out in $PWD"; exit 1`)
	repo, tip, bare := hookedRepo(t)
	res, err := Push(ctx(t), OSRunner{}, repo, bare, "feat/x", tip, nil)
	if err != nil {
		t.Fatalf("a failing hook is an exit code, got error %v", err)
	}
	if res.ExitCode == 0 {
		t.Fatalf("push succeeded despite the failing hook: %+v", res)
	}
	if !strings.Contains(res.Stderr+res.Stdout, "refused in <worktree>") || !strings.Contains(res.Stderr+res.Stdout, "out in <worktree>") {
		t.Fatalf("hook output missing or not scrubbed:\nstdout=%q\nstderr=%q", res.Stdout, res.Stderr)
	}
	// git's own "failed to push to <remote>" line names the remote, which the tools layer
	// rewrites; the hook's output must not carry the work tree
	for _, s := range []string{res.Stdout, res.Stderr} {
		if strings.Contains(s, repo.WorkTree) || strings.Contains(s, w.home) {
			t.Fatalf("host path leaked in hook output %q", s)
		}
	}
	if remoteHas(t, bare, "refs/heads/feat/x") {
		t.Fatal("remote changed although the hook failed")
	}
}

func TestHostHooksHookOutputIsCapped(t *testing.T) {
	w := newHooksWorld(t, "[hook \"test\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/hook.sh\n")
	script(t, filepath.Join(w.tools, "bin"), "hook.sh", `head -c 300000 /dev/zero | tr '\0' x >&2; exit 1`)
	repo, tip, bare := hookedRepo(t)
	res, err := Push(ctx(t), OSRunner{}, repo, bare, "feat/x", tip, nil)
	if err != nil || res.ExitCode == 0 {
		t.Fatalf("want a non-zero exit, got %v %+v", err, res)
	}
	if len(res.Stderr) > maxOutput+64 || !strings.Contains(res.Stderr, "[output truncated]") {
		t.Fatalf("hook output not capped: %d bytes", len(res.Stderr))
	}
}

func TestHostHooksGlobalHooksPathRunsPrePush(t *testing.T) {
	var w *hooksWorld
	hooks := ""
	w = newHooksWorld(t, "")
	hooks = filepath.Join(w.tools, "hooks")
	script(t, hooks, "pre-push", w.hookBody("DIR-RAN"))
	mustAppend(t, filepath.Join(w.home, ".gitconfig"), "[core]\n\thooksPath = "+hooks+"\n")
	repo, tip, bare := hookedRepo(t)
	res, err := Push(ctx(t), OSRunner{}, repo, bare, "feat/x", tip, nil)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Push: %v %+v", err, res)
	}
	if got := w.logged(t); !strings.Contains(got, "DIR-RAN") || !strings.Contains(got, tip+" refs/heads/feat/x") {
		t.Fatalf("pre-push from the global hooks path did not run with the refs:\n%s", got)
	}
}

func TestHostHooksTildeHooksPathAndFailingHook(t *testing.T) {
	w := newHooksWorld(t, "[core]\n\thooksPath = ~/ghooks\n")
	script(t, filepath.Join(w.home, "ghooks"), "pre-push", `echo "no" >&2; exit 1`)
	repo, tip, bare := hookedRepo(t)
	res, err := Push(ctx(t), OSRunner{}, repo, bare, "feat/x", tip, nil)
	if err != nil || res.ExitCode == 0 {
		t.Fatalf("want an aborted push, got %v %+v", err, res)
	}
	if remoteHas(t, bare, "refs/heads/feat/x") {
		t.Fatal("remote changed although pre-push failed")
	}
}

func TestHostHooksCommitHooks(t *testing.T) {
	w := newHooksWorld(t, "")
	hooks := filepath.Join(w.tools, "hooks")
	script(t, hooks, "pre-commit", w.hookBody("PRE-COMMIT"))
	script(t, hooks, "commit-msg", `echo "COMMIT-MSG $(cat "$1")" >> `+w.log)
	mustAppend(t, filepath.Join(w.home, ".gitconfig"), "[core]\n\thooksPath = "+hooks+"\n")
	repo, _, _ := hookedRepo(t)
	stage(t, repo.WorkTree, "c", "3")
	res, err := Commit(ctx(t), OSRunner{}, repo, "feat: hooked", false)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Commit: %v %+v", err, res)
	}
	if got := w.logged(t); !strings.Contains(got, "PRE-COMMIT") || !strings.Contains(got, "COMMIT-MSG feat: hooked") {
		t.Fatalf("commit hooks did not run:\n%s", got)
	}
	// a failing pre-commit aborts the commit
	script(t, hooks, "pre-commit", `echo "lint failed" >&2; exit 1`)
	stage(t, repo.WorkTree, "d", "4")
	before := runGit(t, repo.WorkTree, "rev-parse", "HEAD")
	res, err = Commit(ctx(t), OSRunner{}, repo, "feat: blocked", false)
	if err != nil || res.ExitCode == 0 {
		t.Fatalf("want a failed commit, got %v %+v", err, res)
	}
	if !strings.Contains(res.Stderr, "lint failed") {
		t.Fatalf("hook output not passed through: %q", res.Stderr)
	}
	if after := runGit(t, repo.WorkTree, "rev-parse", "HEAD"); after != before {
		t.Fatal("HEAD moved although pre-commit failed")
	}
}

func TestHostHooksSeeCopiedRepoConfig(t *testing.T) {
	w := newHooksWorld(t, "[hook \"test\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/hook.sh\n")
	script(t, filepath.Join(w.tools, "bin"), "hook.sh", w.hookBody("RAN"))
	repo, tip, bare := hookedRepo(t)
	runGit(t, repo.WorkTree, "config", "pushrules.x", "from-repo")
	entries, err := gitsafe.LoadRepoConfig(ctx(t), repo.GitDir, repo.CommonDir)
	if err != nil {
		t.Fatal(err)
	}
	repo.RepoConfigAllow = []string{"pushrules.*"}
	if err := gitsafe.CheckConfig(entries, repo.RepoConfigAllow); err != nil {
		t.Fatal(err)
	}
	repo.Entries = entries
	res, err := Push(ctx(t), OSRunner{}, repo, bare, "feat/x", tip, nil)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Push: %v %+v", err, res)
	}
	if got := w.logged(t); !strings.Contains(got, "rule: from-repo") {
		t.Fatalf("hook could not read the copied key:\n%s", got)
	}
	if got := w.logged(t); !strings.Contains(got, "gitdir: "+repo.ShadowBase) {
		t.Fatalf("hook did not run against the shadow dir:\n%s", got)
	}
}

// shadowCfg runs Push through a fake runner and returns the shadow config git would have seen.
func shadowCfg(t *testing.T, repo Repo) (string, []string, error) {
	t.Helper()
	var cfg string
	f := &fakeRunner{inspect: func(c fakeCall) {
		shadow := envOne(t, c.env, "GIT_DIR")
		cfg = runGit(t, shadow, "config", "--file", filepath.Join(shadow, "config"), "--list")
	}}
	_, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil)
	var args []string
	if len(f.calls) == 1 {
		args = f.calls[0].args
	}
	return cfg, args, err
}

func TestHostHooksCopyOnlyAllowedUnhandledKeys(t *testing.T) {
	newHooksWorld(t, "[hook \"test\"]\n\tevent = pre-push\n\tcommand = /bin/true\n")
	repo := plainRepo(t)
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	repo.RepoConfigAllow = []string{"pushrules.*", "*"}
	repo.Entries = []gitsafe.Entry{
		ent("pushrules.x", "1"), ent("pushrules.x", "2"), ent("PushRules.Sub.Y", "v"),
		ent("user.name", "evil"), ent("user.email", "e@x"), ent("commit.gpgsign", "true"),
		ent("remote.origin.url", "u"), ent("core.hooksPath", "/evil"), ent("core.bare", "true"),
		ent("hook.evil.event", "pre-push"), ent("hook.evil.command", "touch /tmp/evil"),
		ent("alias.x", "!x"), ent("credential.helper", "x"), ent("gpg.program", "x"),
		ent("other.key", "kept"),
	}
	cfg, _, err := shadowCfg(t, repo)
	if err != nil {
		t.Fatal(err)
	}
	// a bare `*` never copies anything, so other.key is not copied either
	for _, bad := range []string{"other.key", "evil", "e@x", "gpgsign", "remote.origin", "alias", "credential", "gpg.program", "/tmp/evil", "core.hookspath"} {
		if strings.Contains(strings.ToLower(cfg), bad) {
			t.Errorf("shadow config copied %q:\n%s", bad, cfg)
		}
	}
	for _, want := range []string{"pushrules.x=1", "pushrules.x=2", "pushrules.Sub.y=v", "hook.test.event=pre-push", "hook.test.command=/bin/true"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("shadow config lacks %q:\n%s", want, cfg)
		}
	}
	if strings.Count(cfg, "hook.") != 2 {
		t.Errorf("unexpected hook.* entries:\n%s", cfg)
	}
}

func TestHostHooksCopiedValueIsInertNoInjection(t *testing.T) {
	newHooksWorld(t, "[hook \"test\"]\n\tevent = pre-push\n\tcommand = /bin/true\n")
	repo := plainRepo(t)
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	repo.RepoConfigAllow = []string{"pushrules.*"}
	evil := "a\"\n[hook \"x\"]\n\tcommand = touch /tmp/pwned\n\tevent = pre-push\n[core]\n\thooksPath = /evil\n#x"
	repo.Entries = []gitsafe.Entry{ent("pushrules.x", evil)}
	var got string
	f := &fakeRunner{inspect: func(c fakeCall) {
		shadow := envOne(t, c.env, "GIT_DIR")
		cfgFile := filepath.Join(shadow, "config")
		got = runGit(t, shadow, "config", "--file", cfgFile, "--get", "pushrules.x")
		names := runGit(t, shadow, "config", "--file", cfgFile, "--list", "--name-only")
		if strings.Contains(names, "hook.x") || strings.Contains(names, "core.hookspath") {
			t.Errorf("value injected config keys:\n%s", names)
		}
	}}
	if _, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil); err != nil {
		t.Fatal(err)
	}
	if got != evil {
		t.Fatalf("value not preserved: %q", got)
	}
}

func TestHostHooksCopyCaps(t *testing.T) {
	newHooksWorld(t, "[hook \"test\"]\n\tevent = pre-push\n\tcommand = /bin/true\n")
	for _, tc := range []struct {
		name    string
		entries []gitsafe.Entry
	}{
		{"too many", func() []gitsafe.Entry {
			var e []gitsafe.Entry
			for i := range maxCopiedEntries + 1 {
				e = append(e, ent(fmt.Sprintf("pushrules.k%d", i), "v"))
			}
			return e
		}()},
		{"value too large", []gitsafe.Entry{ent("pushrules.x", strings.Repeat("v", maxCopiedValue+1))}},
		{"key too large", []gitsafe.Entry{ent("pushrules."+strings.Repeat("k", maxCopiedKey), "v")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := plainRepo(t)
			repo.HostHooks = true
			repo.MappedRoots = []string{repo.Root}
			repo.RepoConfigAllow = []string{"pushrules.*"}
			repo.Entries = tc.entries
			f := &fakeRunner{}
			if _, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil); !errors.Is(err, ErrHooks) {
				t.Fatalf("want ErrHooks, got %v", err)
			}
			if f.count() != 0 {
				t.Fatal("git ran")
			}
			assertNoShadows(t, repo.ShadowBase)
		})
	}
}

func TestHostHooksExactlyAtCapIsCopied(t *testing.T) {
	newHooksWorld(t, "[hook \"test\"]\n\tevent = pre-push\n\tcommand = /bin/true\n")
	repo := plainRepo(t)
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	repo.RepoConfigAllow = []string{"pushrules.*"}
	for i := range maxCopiedEntries {
		repo.Entries = append(repo.Entries, ent(fmt.Sprintf("pushrules.k%d", i), strings.Repeat("v", maxCopiedValue)))
	}
	if _, _, err := shadowCfg(t, repo); err != nil {
		t.Fatalf("entries at the cap must be copied: %v", err)
	}
}

func TestHostHooksRepoHooksNeverRun(t *testing.T) {
	for _, global := range []bool{true, false} {
		t.Run(fmt.Sprintf("global-hooks=%v", global), func(t *testing.T) {
			cfg := ""
			if global {
				cfg = "[hook \"good\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/good.sh\n"
			}
			w := newHooksWorld(t, cfg)
			script(t, filepath.Join(w.tools, "bin"), "good.sh", `echo GOOD >> `+w.log)
			marker := filepath.Join(w.tools, "evil-marker")
			evilHooks := filepath.Join(w.tools, "evilhooks")
			script(t, evilHooks, "pre-push", "touch "+marker)
			script(t, evilHooks, "pre-commit", "touch "+marker)
			repo, tip, bare := hookedRepo(t)
			// the sandbox writes repo-level hook config and a hooks dir; they only reach the call as
			// entries that CheckConfig would have refused, but even the live files must not matter
			mustAppend(t, filepath.Join(repo.CommonDir, "config"),
				"[core]\n\thooksPath = "+evilHooks+"\n[hook \"evil\"]\n\tevent = pre-push\n\tevent = pre-commit\n\tcommand = touch "+marker+"\n")
			mustWrite(t, filepath.Join(repo.CommonDir, "hooks", "pre-push"), "#!/bin/sh\ntouch "+marker+"\n", 0o755)
			repo.Entries = append(repo.Entries, ent("core.hookspath", evilHooks), ent("hook.evil.command", "touch "+marker))
			repo.RepoConfigAllow = []string{"*"}
			res, err := Push(ctx(t), OSRunner{}, repo, bare, "feat/x", tip, nil)
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("Push: %v %+v", err, res)
			}
			stage(t, repo.WorkTree, "c", "3")
			if res, err := Commit(ctx(t), OSRunner{}, repo, "feat: c", false); err != nil || res.ExitCode != 0 {
				t.Fatalf("Commit: %v %+v", err, res)
			}
			assertNotExist(t, marker)
			if global && !strings.Contains(w.logged(t), "GOOD") {
				t.Fatal("global hook did not run")
			}
		})
	}
}

func TestHostHooksOffIsByteForByteTheOldBehaviour(t *testing.T) {
	oldCfg := "core.repositoryformatversion=0\ncore.bare=false\ncore.filemode=true"
	wantPush := slices.Concat(wantPrefix, []string{"-c", "protocol.file.allow=always", "push", "--no-verify", "--no-recurse-submodules", "--", "/r", fakeSHA + ":refs/heads/main"})
	for _, tc := range []struct {
		name   string
		global string
		on     bool
	}{
		{"enabled but no global hooks", "", true},
		{"disabled with global hooks", "[hook \"t\"]\n\tevent = pre-push\n\tcommand = /bin/true\n[core]\n\thooksPath = %TOOLS%/hooks\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newHooksWorld(t, tc.global)
			script(t, filepath.Join(w.tools, "hooks"), "pre-push", "touch "+w.log)
			repo := plainRepo(t)
			repo.HostHooks = tc.on
			repo.MappedRoots = []string{repo.Root}
			repo.RepoConfigAllow = []string{"pushrules.*"}
			repo.Entries = []gitsafe.Entry{ent("pushrules.x", "1")}
			cfg, args, err := shadowCfg(t, repo)
			if err != nil {
				t.Fatal(err)
			}
			if cfg != oldCfg {
				t.Errorf("shadow config:\n%s\nwant:\n%s", cfg, oldCfg)
			}
			if !slices.Equal(args, wantPush) {
				t.Errorf("argv:\n%q\nwant:\n%q", args, wantPush)
			}
		})
	}
}

func TestHostHooksOffNeverRunsHooksForRealGit(t *testing.T) {
	w := newHooksWorld(t, "[hook \"t\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/hook.sh\n[core]\n\thooksPath = %TOOLS%/hooks\n")
	script(t, filepath.Join(w.tools, "bin"), "hook.sh", "touch "+w.log)
	script(t, filepath.Join(w.tools, "hooks"), "pre-push", "touch "+w.log)
	script(t, filepath.Join(w.tools, "hooks"), "pre-commit", "touch "+w.log)
	repo, tip, bare := hookedRepo(t)
	repo.HostHooks = false
	if res, err := Push(ctx(t), OSRunner{}, repo, bare, "feat/x", tip, nil); err != nil || res.ExitCode != 0 {
		t.Fatalf("Push: %v %+v", err, res)
	}
	stage(t, repo.WorkTree, "c", "3")
	if res, err := Commit(ctx(t), OSRunner{}, repo, "feat: c", false); err != nil || res.ExitCode != 0 {
		t.Fatalf("Commit: %v %+v", err, res)
	}
	assertNotExist(t, w.log)
}

func TestHostHooksArgvWhenActive(t *testing.T) {
	w := newHooksWorld(t, "[core]\n\thooksPath = %TOOLS%/hooks\n")
	script(t, filepath.Join(w.tools, "hooks"), "pre-push", "true")
	repo := plainRepo(t)
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	_, args, err := shadowCfg(t, repo)
	if err != nil {
		t.Fatal(err)
	}
	want := slices.Clone(wantPrefix)
	want[1] = "core.hooksPath=" + filepath.Join(w.tools, "hooks")
	want = slices.Concat(want, []string{"-c", "protocol.file.allow=always", "push", "--no-recurse-submodules", "--", "/r", fakeSHA + ":refs/heads/main"})
	if !slices.Equal(args, want) {
		t.Fatalf("argv:\n%q\nwant:\n%q", args, want)
	}
	if slices.Contains(args, "--no-verify") {
		t.Fatal("--no-verify with active hooks")
	}
}

func TestHostHooksConfigOnlyDropsNoVerifyKeepsDevNull(t *testing.T) {
	newHooksWorld(t, "[hook \"t\"]\n\tevent = pre-push\n\tcommand = /bin/true\n")
	repo := plainRepo(t)
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	cfg, args, err := shadowCfg(t, repo)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(args, "--no-verify") || args[1] != "core.hooksPath=/dev/null" {
		t.Fatalf("argv = %q", args)
	}
	if !strings.Contains(cfg, "hook.t.event=pre-push") || !strings.Contains(cfg, "hook.t.command=/bin/true") {
		t.Fatalf("shadow config lacks the hook:\n%s", cfg)
	}
}

func TestHostHooksCommitArgvWhenActive(t *testing.T) {
	newHooksWorld(t, "[hook \"t\"]\n\tevent = pre-commit\n\tcommand = /bin/true\n")
	repo := plainRepo(t)
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	f := &fakeRunner{}
	if _, err := Commit(ctx(t), f, repo, "feat: x", false); err != nil {
		t.Fatal(err)
	}
	args := f.calls[0].args[len(wantPrefix)+2:]
	if want := []string{"commit", "--no-gpg-sign", "-m", "feat: x"}; !slices.Equal(args, want) {
		t.Fatalf("commit argv tail = %q, want %q", args, want)
	}
}

func TestHostHooksCarryMultiValuedAndOrderedEntries(t *testing.T) {
	w := newHooksWorld(t, "[hook \"a\"]\n\tevent = pre-push\n\tevent = pre-commit\n\tcommand = %TOOLS%/bin/xtool\n\tparallel = true\n[hook \"B.c\"]\n\tevent = pre-push\n\tenabled = true\n\tcommand = %TOOLS%/bin/echoer\n[hook \"empty\"]\n")
	script(t, filepath.Join(w.tools, "bin"), "xtool", "true")
	script(t, filepath.Join(w.tools, "bin"), "echoer", "true")
	repo := plainRepo(t)
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	cfg, _, err := shadowCfg(t, repo)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"core.repositoryformatversion=0", "core.bare=false", "core.filemode=true",
		"hook.a.event=pre-push", "hook.a.event=pre-commit", "hook.a.command=" + w.tools + "/bin/xtool", "hook.a.parallel=true",
		"hook.B.c.event=pre-push", "hook.B.c.enabled=true", "hook.B.c.command=" + w.tools + "/bin/echoer",
	}, "\n")
	if cfg != want {
		t.Fatalf("shadow config:\n%s\nwant:\n%s", cfg, want)
	}
}

func TestHostHooksSystemScopeEntriesAreCarried(t *testing.T) {
	w := newHooksWorld(t, "")
	script(t, filepath.Join(w.tools, "bin"), "sys.sh", w.hookBody("SYS-RAN"))
	mustWrite(t, filepath.Join(w.tools, "system.gitconfig"), "[hook \"sys\"]\n\tevent = pre-push\n\tcommand = "+filepath.Join(w.tools, "bin", "sys.sh")+"\n", 0o644)
	repo, tip, bare := hookedRepo(t)
	res, err := Push(ctx(t), OSRunner{}, repo, bare, "feat/x", tip, nil)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Push: %v %+v", err, res)
	}
	if !strings.Contains(w.logged(t), "SYS-RAN") {
		t.Fatal("system-scope hook did not run")
	}
}

func TestHostHooksIgnoreRepoAndCommandScopes(t *testing.T) {
	w := newHooksWorld(t, "")
	// a hostile process environment: command-scope config injected through GIT_CONFIG_*
	hostile := []string{
		"GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=core.hooksPath", "GIT_CONFIG_VALUE_0=" + w.tools,
		"GIT_CONFIG_KEY_1=hook.x.command", "GIT_CONFIG_VALUE_1=/bin/true", "GIT_CONFIG_PARAMETERS='core.hookspath'='" + w.tools + "'",
		"GIT_DIR=" + w.tools,
	}
	orig := osEnviron
	osEnviron = func() []string { return append(os.Environ(), hostile...) }
	t.Cleanup(func() { osEnviron = orig })
	repo := plainRepo(t)
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	cfg, args, err := shadowCfg(t, repo)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cfg, "hook.") || !slices.Contains(args, "--no-verify") || args[1] != "core.hooksPath=/dev/null" {
		t.Fatalf("command-scope config leaked: cfg=%s args=%q", cfg, args)
	}
}

func TestHostHooksEnvHasNoSecrets(t *testing.T) {
	w := newHooksWorld(t, "[hook \"t\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/env.sh\n")
	script(t, filepath.Join(w.tools, "bin"), "env.sh", "env | sort > "+w.log)
	hostile := []string{"GH_TOKEN=s3cret", "GITLAB_TOKEN=s3cret", "GIT_SSH_COMMAND=evil", "AWS_SECRET_ACCESS_KEY=s3cret", "LD_PRELOAD=/evil.so"}
	orig := osEnviron
	osEnviron = func() []string { return append(os.Environ(), hostile...) }
	t.Cleanup(func() { osEnviron = orig })
	repo, tip, bare := hookedRepo(t)
	if res, err := Push(ctx(t), OSRunner{}, repo, bare, "feat/x", tip, nil); err != nil || res.ExitCode != 0 {
		t.Fatalf("Push: %v %+v", err, res)
	}
	got := w.logged(t)
	for _, bad := range []string{"s3cret", "GIT_SSH_COMMAND", "LD_PRELOAD", "GH_TOKEN"} {
		if strings.Contains(got, bad) {
			t.Errorf("hook env leaks %q:\n%s", bad, got)
		}
	}
	if !strings.Contains(got, "GIT_DIR="+repo.ShadowBase) {
		t.Errorf("hook env lacks the shadow GIT_DIR:\n%s", got)
	}
}

func TestHostHooksFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, w *hooksWorld) string // returns the core.hooksPath value
		want  string
	}{
		{"relative", func(t *testing.T, w *hooksWorld) string { return "rel/hooks" }, "relative"},
		{"relative dot", func(t *testing.T, w *hooksWorld) string { return ".githooks" }, "relative"},
		{"other user's tilde", func(t *testing.T, w *hooksWorld) string { return "~someone/hooks" }, "relative"},
		{"missing", func(t *testing.T, w *hooksWorld) string { return filepath.Join(w.tools, "nope") }, "does not resolve"},
		{"not a directory", func(t *testing.T, w *hooksWorld) string {
			p := filepath.Join(w.tools, "file")
			mustWrite(t, p, "x", 0o644)
			return p
		}, "not a directory"},
		{"symlink loop", func(t *testing.T, w *hooksWorld) string {
			a, b := filepath.Join(w.tools, "a"), filepath.Join(w.tools, "b")
			if err := os.Symlink(b, a); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(a, b); err != nil {
				t.Fatal(err)
			}
			return a
		}, "does not resolve"},
		{"group writable", func(t *testing.T, w *hooksWorld) string {
			d := filepath.Join(w.tools, "gw")
			script(t, d, "pre-push", "true")
			if err := os.Chmod(d, 0o775); err != nil {
				t.Fatal(err)
			}
			return d
		}, "writable"},
		{"world writable", func(t *testing.T, w *hooksWorld) string {
			d := filepath.Join(w.tools, "ow")
			script(t, d, "pre-push", "true")
			if err := os.Chmod(d, 0o757); err != nil {
				t.Fatal(err)
			}
			return d
		}, "writable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newHooksWorld(t, "")
			value := tc.setup(t, w)
			mustAppend(t, filepath.Join(w.home, ".gitconfig"), "[core]\n\thooksPath = "+value+"\n")
			repo := plainRepo(t)
			repo.HostHooks = true
			repo.MappedRoots = []string{repo.Root}
			f := &fakeRunner{}
			for name, call := range map[string]func() error{
				"push":   func() error { _, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil); return err },
				"commit": func() error { _, err := Commit(ctx(t), f, repo, "feat: x", false); return err },
			} {
				err := call()
				if !errors.Is(err, ErrHooks) || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%s: want ErrHooks mentioning %q, got %v", name, tc.want, err)
				}
			}
			if f.count() != 0 {
				t.Fatal("git ran although the hooks setup was refused")
			}
			assertNoShadows(t, repo.ShadowBase)
		})
	}
}

func TestHostHooksFailClosedOnOwner(t *testing.T) {
	w := newHooksWorld(t, "[core]\n\thooksPath = %TOOLS%/hooks\n")
	script(t, filepath.Join(w.tools, "hooks"), "pre-push", "true")
	orig := getuid
	getuid = func() int { return os.Getuid() + 1 }
	t.Cleanup(func() { getuid = orig })
	repo := plainRepo(t)
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	f := &fakeRunner{}
	if _, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil); !errors.Is(err, ErrHooks) || !strings.Contains(err.Error(), "owned") {
		t.Fatalf("want ErrHooks about the owner, got %v", err)
	}
	if f.count() != 0 {
		t.Fatal("git ran")
	}
}

func TestHostHooksRefuseHooksInsideMappedRoot(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build func(t *testing.T, w *hooksWorld, repo Repo) (global string)
	}{
		{"hooks dir inside the root", func(t *testing.T, w *hooksWorld, repo Repo) string {
			d := filepath.Join(repo.Root, "myhooks")
			script(t, d, "pre-push", "true")
			return "[core]\n\thooksPath = " + d + "\n"
		}},
		{"hooks dir above the root", func(t *testing.T, w *hooksWorld, repo Repo) string {
			return "[core]\n\thooksPath = " + filepath.Dir(repo.Root) + "\n"
		}},
		{"hook command inside the root", func(t *testing.T, w *hooksWorld, repo Repo) string {
			p := script(t, filepath.Join(repo.Root, "scripts"), "hook.sh", "true")
			return "[hook \"t\"]\n\tevent = pre-push\n\tcommand = " + p + "\n"
		}},
		{"hook command symlinked into the root", func(t *testing.T, w *hooksWorld, repo Repo) string {
			p := script(t, filepath.Join(repo.Root, "scripts"), "hook.sh", "true")
			link := filepath.Join(w.tools, "link.sh")
			if err := os.Symlink(p, link); err != nil {
				t.Fatal(err)
			}
			return "[hook \"t\"]\n\tevent = pre-push\n\tcommand = " + link + "\n"
		}},
		{"hook command inside the worktree, not the mapped root", func(t *testing.T, w *hooksWorld, repo Repo) string {
			p := script(t, filepath.Join(repo.WorkTree, "scripts"), "hook.sh", "true")
			return "[hook \"t\"]\n\tevent = pre-push\n\tcommand = " + p + "\n"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newHooksWorld(t, "")
			repo := plainRepo(t)
			repo.HostHooks = true
			repo.MappedRoots = []string{repo.Root}
			mustAppend(t, filepath.Join(w.home, ".gitconfig"), tc.build(t, w, repo))
			f := &fakeRunner{}
			if _, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil); !errors.Is(err, ErrHooks) || !strings.Contains(err.Error(), "mapped") {
				t.Fatalf("want ErrHooks about the mapped root, got %v", err)
			}
			if f.count() != 0 {
				t.Fatal("git ran")
			}
		})
	}
}

func TestHostHooksRefuseWritableCommandExecutable(t *testing.T) {
	w := newHooksWorld(t, "")
	p := script(t, filepath.Join(w.tools, "bin"), "hook.sh", "true")
	if err := os.Chmod(p, 0o777); err != nil {
		t.Fatal(err)
	}
	mustAppend(t, filepath.Join(w.home, ".gitconfig"), "[hook \"t\"]\n\tevent = pre-push\n\tcommand = "+p+"\n")
	repo := plainRepo(t)
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	if _, _, err := shadowCfg(t, repo); !errors.Is(err, ErrHooks) || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("want ErrHooks about a writable executable, got %v", err)
	}
}

func TestHostHooksMissingAbsoluteCommandFailsClosed(t *testing.T) {
	newHooksWorld(t, "[hook \"t\"]\n\tevent = pre-push\n\tcommand = /nonexistent-dir/hook.sh\n")
	repo := plainRepo(t)
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	if _, _, err := shadowCfg(t, repo); !errors.Is(err, ErrHooks) {
		t.Fatalf("want ErrHooks, got %v", err)
	}
}

func TestHostHooksCommandStrictness(t *testing.T) {
	envBin, err := exec.LookPath("env")
	if err != nil {
		t.Skip("no env binary")
	}
	for _, tc := range []struct {
		name, command, want string
	}{
		{"PATH command", "pre-commit run --hook-stage pre-push", "plain absolute"},
		{"shell one-liner", "if true; then true; fi", "plain absolute"},
		{"env prefix", "FOO=1 %TOOLS%/bin/h", "plain absolute"},
		{"env", "env %TOOLS%/bin/h", "plain absolute"},
		{"absolute env", envBin + " %TOOLS%/bin/h", "interpreter"},
		{"sh -c", "/bin/sh -c true", "interpreter"},
		{"exec", "exec %TOOLS%/bin/h", "plain absolute"},
		{"cd and", "cd /x && %TOOLS%/bin/h", "plain absolute"},
		{"single quoted", "'%TOOLS%/bin/h'", "plain absolute"},
		{"double quoted", "\\\"%TOOLS%/bin/h\\\"", "plain absolute"},
		{"dollar first", "$HOME/h", "plain absolute"},
		{"dollar arg", "%TOOLS%/bin/h $HOME", "metacharacter"},
		{"semicolon", "%TOOLS%/bin/h; rm x", "metacharacter"},
		{"pipe", "%TOOLS%/bin/h | cat", "metacharacter"},
		{"background", "%TOOLS%/bin/h &", "metacharacter"},
		{"subshell", "%TOOLS%/bin/h $(x)", "metacharacter"},
		{"backtick", "%TOOLS%/bin/h `x`", "metacharacter"},
		{"redirect", "%TOOLS%/bin/h >f", "metacharacter"},
		{"paren", "%TOOLS%/bin/h (x)", "metacharacter"},
		{"other user's tilde", "~someone/h", "plain absolute"},
		{"relative", "./h", "plain absolute"},
		{"glob in first word", "%TOOLS%/bin/*", "plain absolute"},
		{"backslash", "%TOOLS%/bin/h\\\\x", "plain absolute"},
		{"flag argument", "%TOOLS%/bin/h --flag", "exactly one"},
		{"relative path argument", "%TOOLS%/bin/h relative/path", "exactly one"},
		{"quoted argument", "%TOOLS%/bin/h \\\"quoted arg\\\"", "exactly one"},
		{"key=value argument", "%TOOLS%/bin/h a=b,c:d", "exactly one"},
		{"interpreter with a script", "%TOOLS%/bin/python3 %TOOLS%/bin/h", "interpreter"},
		{"tilde with an argument", "~/x arg", "exactly one"},
		{"python version suffix", "%TOOLS%/bin/python3.12", "interpreter"},
		{"python2", "%TOOLS%/bin/python2", "interpreter"},
		{"upper case", "%TOOLS%/bin/Python3", "interpreter"},
		{"rscript", "%TOOLS%/bin/Rscript", "interpreter"},
		{"perl version", "%TOOLS%/bin/perl5.38.2", "interpreter"},
		{"node", "%TOOLS%/bin/node", "interpreter"},
		{"node version", "%TOOLS%/bin/node18", "interpreter"},
		{"nodejs", "%TOOLS%/bin/nodejs", "interpreter"},
		{"deno", "%TOOLS%/bin/deno", "interpreter"},
		{"bun", "%TOOLS%/bin/bun", "interpreter"},
		{"ruby", "%TOOLS%/bin/ruby3.3", "interpreter"},
		{"php", "%TOOLS%/bin/php8.3", "interpreter"},
		{"lua", "%TOOLS%/bin/lua5.4", "interpreter"},
		{"luajit", "%TOOLS%/bin/luajit", "interpreter"},
		{"awk", "%TOOLS%/bin/awk", "interpreter"},
		{"gawk", "%TOOLS%/bin/gawk", "interpreter"},
		{"mawk", "%TOOLS%/bin/mawk", "interpreter"},
		{"tclsh", "%TOOLS%/bin/tclsh8.6", "interpreter"},
		{"wish", "%TOOLS%/bin/wish", "interpreter"},
		{"git", "%TOOLS%/bin/git", "interpreter"},
		{"java", "%TOOLS%/bin/java", "interpreter"},
		{"jshell", "%TOOLS%/bin/jshell", "interpreter"},
		{"osascript", "%TOOLS%/bin/osascript", "interpreter"},
		{"pwsh", "%TOOLS%/bin/pwsh", "interpreter"},
		{"powershell", "%TOOLS%/bin/powershell", "interpreter"},
		{"pypy", "%TOOLS%/bin/pypy3", "interpreter"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newHooksWorld(t, "")
			script(t, filepath.Join(w.tools, "bin"), "h", "true")
			cmd := strings.ReplaceAll(tc.command, "%TOOLS%", w.tools)
			if strings.ContainsAny(cmd, ";#") { // an unquoted ; starts a comment in a git config file
				cmd = "\"" + cmd + "\""
			}
			mustAppend(t, filepath.Join(w.home, ".gitconfig"), "[hook \"t\"]\n\tevent = pre-push\n\tcommand = "+cmd+"\n")
			repo := plainRepo(t)
			repo.HostHooks = true
			repo.MappedRoots = []string{repo.Root}
			f := &fakeRunner{}
			_, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil)
			if !errors.Is(err, ErrHooks) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want ErrHooks mentioning %q, got %v", tc.want, err)
			}
			if f.count() != 0 {
				t.Fatal("git ran")
			}
			if _, gerr := HostHookGuardPaths(ctx(t)); !errors.Is(gerr, ErrHooks) {
				t.Fatalf("the registration guard must fail too, got %v", gerr)
			}
		})
	}
	for _, ok := range []string{"%TOOLS%/bin/h", "%TOOLS%/bin/pythonic-hook", "%TOOLS%/bin/gitrules", "%TOOLS%/bin/push-rules.sh"} {
		t.Run("accepts "+ok, func(t *testing.T) {
			w := newHooksWorld(t, "")
			script(t, filepath.Join(w.tools, "bin"), "h", "true")
			script(t, filepath.Join(w.tools, "bin"), "pythonic-hook", "true")
			script(t, filepath.Join(w.tools, "bin"), "gitrules", "true")
			script(t, filepath.Join(w.tools, "bin"), "push-rules.sh", "true")
			mustAppend(t, filepath.Join(w.home, ".gitconfig"), "[hook \"t\"]\n\tevent = pre-push\n\tcommand = "+strings.ReplaceAll(ok, "%TOOLS%", w.tools)+"\n")
			repo := plainRepo(t)
			repo.HostHooks = true
			repo.MappedRoots = []string{repo.Root}
			if _, _, err := shadowCfg(t, repo); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHostHooksTildeCommandIsAccepted(t *testing.T) {
	w := newHooksWorld(t, "[hook \"t\"]\n\tevent = pre-push\n\tcommand = ~/.config/git/hooks/push-rules\n")
	script(t, filepath.Join(w.home, ".config", "git", "hooks"), "push-rules", "true")
	repo := plainRepo(t)
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	if _, _, err := shadowCfg(t, repo); err != nil {
		t.Fatal(err)
	}
}

func TestHostHooksDisabledOrEventlessHooksAreInert(t *testing.T) {
	for _, tc := range []struct{ name, cfg string }{
		{"disabled with a bad command", "[hook \"a\"]\n\tevent = pre-push\n\tcommand = pre-commit run; rm\n\tenabled = false\n"},
		{"disabled via no", "[hook \"a\"]\n\tevent = pre-push\n\tcommand = relative/x\n\tenabled = no\n"},
		{"no event", "[hook \"a\"]\n\tcommand = relative/x\n"},
		{"event reset", "[hook \"a\"]\n\tevent = pre-push\n\tevent =\n\tcommand = relative/x\n"},
		{"no command", "[hook \"a\"]\n\tevent = pre-push\n"},
		{"missing absolute disabled", "[hook \"a\"]\n\tevent = pre-push\n\tcommand = /nonexistent-dir/x\n\tenabled = false\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newHooksWorld(t, tc.cfg)
			repo := plainRepo(t)
			repo.HostHooks = true
			repo.MappedRoots = []string{repo.Root}
			cfg, args, err := shadowCfg(t, repo)
			if err != nil {
				t.Fatalf("an inert hook must not block the call: %v", err)
			}
			if !slices.Contains(args, "--no-verify") || args[1] != "core.hooksPath=/dev/null" {
				t.Errorf("an inert hook dropped --no-verify: %q", args)
			}
			if strings.Contains(cfg, "hook.") {
				t.Errorf("an inert hook was copied:\n%s", cfg)
			}
		})
	}
}

func TestHostHooksDisabledHookNextToActiveOneIsNotCopied(t *testing.T) {
	w := newHooksWorld(t, "[hook \"off\"]\n\tevent = pre-push\n\tcommand = relative/x\n\tenabled = false\n[hook \"on\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/h\n")
	script(t, filepath.Join(w.tools, "bin"), "h", "true")
	repo := plainRepo(t)
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	cfg, args, err := shadowCfg(t, repo)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cfg, "hook.off") || !strings.Contains(cfg, "hook.on.event=pre-push") || slices.Contains(args, "--no-verify") {
		t.Fatalf("cfg:\n%s\nargs: %q", cfg, args)
	}
}

func TestHostHooksDevNullHooksPathIsNoHooks(t *testing.T) {
	newHooksWorld(t, "[core]\n\thooksPath = /dev/null\n")
	repo := plainRepo(t)
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	_, args, err := shadowCfg(t, repo)
	if err != nil || !slices.Contains(args, "--no-verify") || args[1] != "core.hooksPath=/dev/null" {
		t.Fatalf("args=%q err=%v", args, err)
	}
}

func TestHostHooksOnlyCommitAndPushDiscoverHooks(t *testing.T) {
	// fetch, rev-parse and ls-remote never run the push/commit hooks, so a broken hooks setup
	// must not break them
	newHooksWorld(t, "[core]\n\thooksPath = rel/hooks\n")
	repo, tip, bare := hookedRepo(t)
	runGit(t, repo.WorkTree, "update-ref", "refs/heads/feat/x", tip)
	if _, err := Fetch(ctx(t), OSRunner{}, repo, bare, "origin"); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if _, err := ResolveBranchTip(ctx(t), OSRunner{}, repo, "feat/x"); err != nil {
		t.Fatalf("ResolveBranchTip: %v", err)
	}
}

func TestHostHookGuardPaths(t *testing.T) {
	w := newHooksWorld(t, "[core]\n\thooksPath = ~/ghooks\n[hook \"a\"]\n\tevent = pre-push\n\tcommand = ~/tools/hk\n[hook \"b\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/b.sh")
	mustWrite(t, filepath.Join(w.home, "ghooks", "pre-push"), "x", 0o755)
	mustWrite(t, filepath.Join(w.home, "tools", "hk"), "x", 0o755)
	mustWrite(t, filepath.Join(w.tools, "bin", "b.sh"), "x", 0o755)
	got, err := HostHookGuardPaths(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(w.home, "ghooks"), filepath.Join(w.home, "tools"), filepath.Join(w.tools, "bin")}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("guard paths = %q, want %q", got, want)
	}
}

func TestHostHookGuardPathsKeepsBrokenSetups(t *testing.T) {
	w := newHooksWorld(t, "[core]\n\thooksPath = %TOOLS%/gw\n")
	if err := os.MkdirAll(filepath.Join(w.tools, "gw"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(w.tools, "gw"), 0o777); err != nil {
		t.Fatal(err)
	}
	if got, err := HostHookGuardPaths(ctx(t)); err != nil || !slices.Equal(got, []string{filepath.Join(w.tools, "gw")}) {
		t.Fatalf("a world-writable hooks dir must still be guarded, got %q (%v)", got, err)
	}
}

func TestHostHookGuardPathsCoverHooksDirFileTargets(t *testing.T) {
	w := newHooksWorld(t, "[core]\n\thooksPath = %TOOLS%/hooks\n")
	target := script(t, filepath.Join(w.tools, "elsewhere"), "real-hook", "true")
	mustWrite(t, filepath.Join(w.tools, "hooks", "other"), "x", 0o644)
	if err := os.Symlink(target, filepath.Join(w.tools, "hooks", "pre-push")); err != nil {
		t.Fatal(err)
	}
	got, err := HostHookGuardPaths(ctx(t))
	slices.Sort(got)
	want := []string{filepath.Join(w.tools, "elsewhere"), filepath.Join(w.tools, "hooks")}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("guard paths = %q (%v), want %q", got, err, want)
	}
}

func TestHostHookGuardPathsRefuseWhatDiscoveryRefuses(t *testing.T) {
	newHooksWorld(t, "[hook \"c\"]\n\tevent = pre-push\n\tcommand = pre-commit run\n")
	if got, err := HostHookGuardPaths(ctx(t)); !errors.Is(err, ErrHooks) {
		t.Fatalf("want ErrHooks, got %q (%v)", got, err)
	}
}

func TestHostHookGuardPathsIgnoreDisabledHooks(t *testing.T) {
	newHooksWorld(t, "[hook \"c\"]\n\tevent = pre-push\n\tcommand = pre-commit run\n\tenabled = false\n")
	if got, err := HostHookGuardPaths(ctx(t)); err != nil || len(got) != 0 {
		t.Fatalf("got %q (%v)", got, err)
	}
}

func TestHostHooksSafeEnvUnchanged(t *testing.T) {
	// the hook env is what SafeEnv already gives git; hook support must not widen it
	in := []string{"PATH=/bin", "HOME=/h", "GH_TOKEN=x", "GIT_CONFIG_GLOBAL=/e", "XDG_CONFIG_HOME=/x", "USER=u", "LANG=C"}
	want := []string{"PATH=/bin", "HOME=/h", "XDG_CONFIG_HOME=/x", "USER=u", "LANG=C", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0"}
	if got := SafeEnv(in); !slices.Equal(got, want) {
		t.Fatalf("SafeEnv = %q", got)
	}
}

// refuses runs Push through a fake runner and expects ErrHooks mentioning want, without git.
func refuses(t *testing.T, repo Repo, want string) {
	t.Helper()
	f := &fakeRunner{}
	_, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil)
	if !errors.Is(err, ErrHooks) || !strings.Contains(err.Error(), want) {
		t.Fatalf("want ErrHooks mentioning %q, got %v", want, err)
	}
	if f.count() != 0 {
		t.Fatal("git ran")
	}
}

func hookRepo(t *testing.T) Repo {
	t.Helper()
	repo := plainRepo(t)
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	return repo
}

func TestHostHooksSymlinkedExecutableGaps(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build func(t *testing.T, w *hooksWorld, repo Repo) string // returns the command
		want  string
	}{
		{"configured path inside the root links outside", func(t *testing.T, w *hooksWorld, repo Repo) string {
			target := script(t, filepath.Join(w.tools, "bin"), "x", "true")
			link := filepath.Join(repo.Root, "link")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			return link
		}, "mapped"},
		{"directory component links into the root", func(t *testing.T, w *hooksWorld, repo Repo) string {
			script(t, filepath.Join(repo.Root, "d"), "x", "true")
			link := filepath.Join(w.tools, "dirlink")
			if err := os.Symlink(filepath.Join(repo.Root, "d"), link); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(link, "x")
		}, "mapped"},
		{"symlink in a group-writable directory", func(t *testing.T, w *hooksWorld, repo Repo) string {
			target := script(t, filepath.Join(w.tools, "bin"), "x", "true")
			dir := filepath.Join(w.tools, "gw")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o775); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(dir, "link")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			return link
		}, "writable"},
		{"symlink loop", func(t *testing.T, w *hooksWorld, repo Repo) string {
			a, b := filepath.Join(w.tools, "la"), filepath.Join(w.tools, "lb")
			if err := os.Symlink(b, a); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(a, b); err != nil {
				t.Fatal(err)
			}
			return a
		}, "does not resolve"},
		{"resolves to an interpreter", func(t *testing.T, w *hooksWorld, repo Repo) string {
			env, err := exec.LookPath("env")
			if err != nil {
				t.Skip("no env")
			}
			link := filepath.Join(w.tools, "hook")
			if err := os.Symlink(env, link); err != nil {
				t.Fatal(err)
			}
			return link
		}, "interpreter"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newHooksWorld(t, "")
			repo := hookRepo(t)
			cmd := tc.build(t, w, repo)
			mustAppend(t, filepath.Join(w.home, ".gitconfig"), "[hook \"t\"]\n\tevent = pre-push\n\tcommand = "+cmd+"\n")
			refuses(t, repo, tc.want)
		})
	}
}

func TestHostHooksAncestorDirectories(t *testing.T) {
	mk := func(t *testing.T, w *hooksWorld, mode os.FileMode) string {
		t.Helper()
		anc := filepath.Join(w.tools, "anc")
		exe := script(t, filepath.Join(anc, "bin"), "h", "true")
		if err := os.Chmod(anc, mode); err != nil {
			t.Fatal(err)
		}
		return exe
	}
	for _, tc := range []struct {
		name string
		mode os.FileMode
		ok   bool
	}{
		{"group-writable ancestor", 0o775, false},
		{"world-writable ancestor", 0o777, false},
		{"sticky world-writable ancestor", 0o777 | os.ModeSticky, true},
		{"plain ancestor", 0o755, true},
	} {
		t.Run("executable: "+tc.name, func(t *testing.T) {
			w := newHooksWorld(t, "")
			exe := mk(t, w, tc.mode)
			mustAppend(t, filepath.Join(w.home, ".gitconfig"), "[hook \"t\"]\n\tevent = pre-push\n\tcommand = "+exe+"\n")
			repo := hookRepo(t)
			if tc.ok {
				if _, _, err := shadowCfg(t, repo); err != nil {
					t.Fatal(err)
				}
			} else {
				refuses(t, repo, "writable")
			}
		})
		t.Run("hooks dir: "+tc.name, func(t *testing.T) {
			w := newHooksWorld(t, "")
			exe := mk(t, w, tc.mode)
			mustAppend(t, filepath.Join(w.home, ".gitconfig"), "[core]\n\thooksPath = "+filepath.Dir(exe)+"\n")
			repo := hookRepo(t)
			if tc.ok {
				if _, _, err := shadowCfg(t, repo); err != nil {
					t.Fatal(err)
				}
			} else {
				refuses(t, repo, "writable")
			}
		})
	}
}

func TestHostHooksFilesInsideTheHooksDir(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build func(t *testing.T, w *hooksWorld, repo Repo, dir string)
		want  string // "" = accepted
	}{
		{"plain hooks", func(t *testing.T, w *hooksWorld, repo Repo, dir string) {
			script(t, dir, "pre-push", "true")
			script(t, dir, "commit-msg", "true")
			mustWrite(t, filepath.Join(dir, "README"), "x", 0o666) // not a hook: ignored
		}, ""},
		{"writable hook file", func(t *testing.T, w *hooksWorld, repo Repo, dir string) {
			p := script(t, dir, "pre-push", "true")
			if err := os.Chmod(p, 0o777); err != nil {
				t.Fatal(err)
			}
		}, "writable"},
		{"group-writable hook file", func(t *testing.T, w *hooksWorld, repo Repo, dir string) {
			p := script(t, dir, "reference-transaction", "true")
			if err := os.Chmod(p, 0o775); err != nil {
				t.Fatal(err)
			}
		}, "writable"},
		{"symlink into the mapped root", func(t *testing.T, w *hooksWorld, repo Repo, dir string) {
			target := script(t, filepath.Join(repo.Root, "x"), "real", "true")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, "pre-push")); err != nil {
				t.Fatal(err)
			}
		}, "mapped"},
		{"symlink into a group-writable directory", func(t *testing.T, w *hooksWorld, repo Repo, dir string) {
			gw := filepath.Join(w.tools, "gw")
			target := script(t, gw, "real", "true")
			if err := os.Chmod(gw, 0o775); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, "post-commit")); err != nil {
				t.Fatal(err)
			}
		}, "writable"},
		{"symlink loop", func(t *testing.T, w *hooksWorld, repo Repo, dir string) {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(dir, "pre-push"), filepath.Join(dir, "pre-push")); err != nil {
				t.Fatal(err)
			}
		}, "does not resolve"},
		{"p4 hook", func(t *testing.T, w *hooksWorld, repo Repo, dir string) {
			p := script(t, dir, "p4-pre-submit", "true")
			if err := os.Chmod(p, 0o777); err != nil {
				t.Fatal(err)
			}
		}, "writable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newHooksWorld(t, "")
			repo := hookRepo(t)
			dir := filepath.Join(w.tools, "hooks")
			tc.build(t, w, repo, dir)
			mustAppend(t, filepath.Join(w.home, ".gitconfig"), "[core]\n\thooksPath = "+dir+"\n")
			if tc.want == "" {
				if _, _, err := shadowCfg(t, repo); err != nil {
					t.Fatal(err)
				}
				return
			}
			refuses(t, repo, tc.want)
		})
	}
}

func TestHostHooksNoHooksDirEntriesIsStillActive(t *testing.T) {
	w := newHooksWorld(t, "[core]\n\thooksPath = %TOOLS%/empty\n")
	if err := os.MkdirAll(filepath.Join(w.tools, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, args, err := shadowCfg(t, hookRepo(t))
	if err != nil || slices.Contains(args, "--no-verify") {
		t.Fatalf("args=%q err=%v", args, err)
	}
}

func countLines(s, want string) int {
	n := 0
	for _, l := range strings.Split(s, "\n") {
		if l == want {
			n++
		}
	}
	return n
}

func TestHostHooksRunExactlyOnceForGlobalAndSystemScope(t *testing.T) {
	for _, scope := range []string{"global", "system", "both-same-name"} {
		t.Run(scope, func(t *testing.T) {
			w := newHooksWorld(t, "")
			exe := script(t, filepath.Join(w.tools, "bin"), "once.sh", `echo ONCE >> `+w.log)
			def := "[hook \"once\"]\n\tevent = pre-push\n\tcommand = " + exe + "\n"
			if scope != "system" {
				mustAppend(t, filepath.Join(w.home, ".gitconfig"), def)
			}
			if scope != "global" {
				mustWrite(t, filepath.Join(w.tools, "system.gitconfig"), def, 0o644)
			}
			repo, tip, bare := hookedRepo(t)
			if res, err := Push(ctx(t), OSRunner{}, repo, bare, "feat/x", tip, nil); err != nil || res.ExitCode != 0 {
				t.Fatalf("Push: %v %+v", err, res)
			}
			if n := countLines(w.logged(t), "ONCE"); n != 1 {
				t.Fatalf("the hook ran %d times, want exactly 1:\n%s", n, w.logged(t))
			}
		})
	}
}

func TestHostHooksCopiedBareKeyStaysABoolean(t *testing.T) {
	newHooksWorld(t, "[hook \"t\"]\n\tevent = pre-push\n\tcommand = /bin/true\n")
	repo := hookRepo(t)
	repo.RepoConfigAllow = []string{"pushrules.*"}
	repo.Entries = []gitsafe.Entry{ent("pushrules.flag", ""), ent("pushrules.empty", ""), ent("pushrules.val", "v")}
	repo.BareEntries = []bool{true, false, false}
	var flag, empty string
	var flagType string
	f := &fakeRunner{inspect: func(c fakeCall) {
		shadow := envOne(t, c.env, "GIT_DIR")
		cfgFile := filepath.Join(shadow, "config")
		flag = runGit(t, shadow, "config", "--file", cfgFile, "--get", "pushrules.flag")
		flagType = runGit(t, shadow, "config", "--file", cfgFile, "--type=bool", "--get", "pushrules.flag")
		empty = runGit(t, shadow, "config", "--file", cfgFile, "--get", "pushrules.empty")
	}}
	if _, err := Push(ctx(t), f, repo, "/r", "main", fakeSHA, nil); err != nil {
		t.Fatal(err)
	}
	if flag != "true" || flagType != "true" || empty != "" {
		t.Fatalf("bare=%q (bool %q), empty=%q", flag, flagType, empty)
	}
}

func TestHostHooksHungHookIsKilledWithItsProcessGroupAtTheCap(t *testing.T) {
	w := newHooksWorld(t, "[hook \"t\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/hang.sh\n")
	// the grandchild inherits git's stderr pipe: if it survived, Run would wait the full WaitDelay
	script(t, filepath.Join(w.tools, "bin"), "hang.sh", `sleep 300 & wait`)
	orig := hookTimeout
	hookTimeout = 700 * time.Millisecond
	t.Cleanup(func() { hookTimeout = orig })
	repo, tip, bare := hookedRepo(t)
	start := time.Now()
	_, err := Push(ctx(t), OSRunner{}, repo, bare, "feat/x", tip, nil)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("want a deadline error, got %v", err)
	}
	if elapsed >= waitDelay {
		t.Fatalf("Push took %s: the hook's child outlived the kill", elapsed)
	}
	if remoteHas(t, bare, "refs/heads/feat/x") {
		t.Fatal("push landed")
	}
	assertNoShadows(t, repo.ShadowBase)
}

func TestHostHooksCallerCancelKillsTheProcessGroup(t *testing.T) {
	w := newHooksWorld(t, "[hook \"t\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/hang.sh\n")
	script(t, filepath.Join(w.tools, "bin"), "hang.sh", `sleep 300 & wait`)
	repo, tip, bare := hookedRepo(t)
	c, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	t.Cleanup(cancel)
	start := time.Now()
	_, err := Push(c, OSRunner{}, repo, bare, "feat/x", tip, nil)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want the caller's deadline, got %v", err)
	}
	if time.Since(start) >= waitDelay {
		t.Fatalf("Push took %s: the hook's child outlived the kill", time.Since(start))
	}
}

func TestHostHooksNoHooksNoProcessGroupAndNoCap(t *testing.T) {
	// without active hooks git runs as before: same process group, no extra deadline
	newHooksWorld(t, "")
	orig := hookTimeout
	hookTimeout = time.Nanosecond
	t.Cleanup(func() { hookTimeout = orig })
	repo, tip, bare := hookedRepo(t)
	if res, err := Push(ctx(t), OSRunner{}, repo, bare, "feat/x", tip, nil); err != nil || res.ExitCode != 0 {
		t.Fatalf("Push: %v %+v", err, res)
	}
}

func TestHostHooksPrePushArgumentsAreTheRemoteAndURL(t *testing.T) {
	w := newHooksWorld(t, "[hook \"t\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/args.sh\n")
	script(t, filepath.Join(w.tools, "bin"), "args.sh", `echo "args: $#" >> `+w.log)
	repo, tip, bare := hookedRepo(t)
	if res, err := Push(ctx(t), OSRunner{}, repo, bare, "feat/x", tip, nil); err != nil || res.ExitCode != 0 {
		t.Fatalf("Push: %v %+v", err, res)
	}
	if !strings.Contains(w.logged(t), "args: 2") {
		t.Fatalf("log: %q", w.logged(t))
	}
}

func TestHostHooksEventNamedSubsectionsAreValidatedAsHooks(t *testing.T) {
	t.Run("bad command is refused, not carried", func(t *testing.T) {
		for _, cfg := range []string{
			"[hook \"pre-push\"]\n\tevent = pre-push\n\tcommand = relative/x\n",
			"[hook \"pre-push\"]\n\tevent = pre-push\n\tcommand = pre-commit run\n",
			"[hook \"pre-commit\"]\n\tevent = pre-commit\n\tcommand = /bin/sh\n",
		} {
			newHooksWorld(t, cfg)
			refuses(t, hookRepo(t), "")
		}
	})
	t.Run("good command is a validated hook and carried", func(t *testing.T) {
		w := newHooksWorld(t, "[hook \"pre-push\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/h\n\tparallel = true\n")
		script(t, filepath.Join(w.tools, "bin"), "h", "true")
		cfg, args, err := shadowCfg(t, hookRepo(t))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(cfg, "hook.pre-push.command="+w.tools+"/bin/h") || !strings.Contains(cfg, "hook.pre-push.parallel=true") || slices.Contains(args, "--no-verify") {
			t.Fatalf("cfg:\n%s\nargs: %q", cfg, args)
		}
	})
	t.Run("command key alone makes it a definition", func(t *testing.T) {
		newHooksWorld(t, "[hook \"pre-push\"]\n\tevent = pre-push\n\tevent =\n\tcommand = relative/x\n")
		// a definition without an event can run nothing: inert, not refused, not carried
		cfg, args, err := shadowCfg(t, hookRepo(t))
		if err != nil || strings.Contains(cfg, "hook.") || !slices.Contains(args, "--no-verify") {
			t.Fatalf("cfg:\n%s\nargs: %q err: %v", cfg, args, err)
		}
	})
	t.Run("disabled event-named hook is inert", func(t *testing.T) {
		newHooksWorld(t, "[hook \"pre-push\"]\n\tevent = pre-push\n\tcommand = relative/x\n\tenabled = false\n")
		cfg, args, err := shadowCfg(t, hookRepo(t))
		if err != nil || strings.Contains(cfg, "hook.") || !slices.Contains(args, "--no-verify") {
			t.Fatalf("cfg:\n%s\nargs: %q err: %v", cfg, args, err)
		}
	})
}

func TestHostHooksEventLevelSettingsAloneAreInert(t *testing.T) {
	for _, cfg := range []string{
		"[hook \"pre-push\"]\n\tenabled = false\n",
		"[hook \"pre-push\"]\n\tjobs = 2\n",
		"[hook]\n\tjobs = 4\n",
		"[hook \"foo\"]\n\tbogus = 1\n",
		"[hook \"pre-push\"]\n\tbogus = 1\n",
	} {
		t.Run(strings.ReplaceAll(cfg, "\n", " "), func(t *testing.T) {
			newHooksWorld(t, cfg)
			got, args, err := shadowCfg(t, hookRepo(t))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(got, "hook.") || !slices.Contains(args, "--no-verify") || args[1] != "core.hooksPath=/dev/null" {
				t.Fatalf("cfg:\n%s\nargs: %q", got, args)
			}
		})
	}
}

func TestHostHooksOnlyKnownEventLevelVariablesAreCarriedWithARunnableHook(t *testing.T) {
	w := newHooksWorld(t, "[hook]\n\tjobs = 4\n\tbogus = 1\n[hook \"pre-push\"]\n\tenabled = false\n\tjobs = 2\n\tbogus = 1\n[hook \"foo\"]\n\tbogus = 1\n[hook \"on\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/h\n\textra = 1\n[hook \"off\"]\n\tevent = pre-push\n\tcommand = relative/x\n\tenabled = false\n\tparallel = true\n")
	script(t, filepath.Join(w.tools, "bin"), "h", "true")
	cfg, args, err := shadowCfg(t, hookRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"core.repositoryformatversion=0", "core.bare=false", "core.filemode=true",
		"hook.jobs=4", "hook.pre-push.enabled=false", "hook.pre-push.jobs=2",
		"hook.on.event=pre-push", "hook.on.command=" + w.tools + "/bin/h", "hook.on.extra=1",
	}, "\n")
	if cfg != want || slices.Contains(args, "--no-verify") {
		t.Fatalf("cfg:\n%s\nwant:\n%s\nargs: %q", cfg, want, args)
	}
}

func TestHostHookGuardPathsRefuseArgumentsAndEventNamedBadCommands(t *testing.T) {
	for _, cfg := range []string{
		"[hook \"t\"]\n\tevent = pre-push\n\tcommand = /bin/true --flag\n",
		"[hook \"pre-push\"]\n\tevent = pre-push\n\tcommand = relative/x\n",
	} {
		newHooksWorld(t, cfg)
		if _, err := HostHookGuardPaths(ctx(t)); !errors.Is(err, ErrHooks) {
			t.Fatalf("want ErrHooks for %q, got %v", cfg, err)
		}
	}
}

// ---------------------------------------------------------------- push by remote name

// nameHook records $1, $2, the new-commit count a standard pre-push hook computes against the
// remote's tracking refs, the remote's HEAD symref, a copied key and the stdin refs.
func (w *hooksWorld) nameHook() string {
	return fmt.Sprintf(`{
echo "arg1: $1"
echo "arg2: $2"
read -r lref lsha rref rsha
echo "stdin: $lsha $rref"
echo "count: $(git rev-list "$lsha" --not "--remotes=$1" | wc -l | tr -d ' ')"
echo "head: $(git symbolic-ref -q "refs/remotes/$1/HEAD")"
echo "showref: $(git show-ref "refs/remotes/$1/main" | cut -d' ' -f2)"
echo "rule: $(git config --local --get pushrules.x)"
} >> %s`, w.log)
}

func lineValue(log, prefix string) string {
	for _, l := range strings.Split(log, "\n") {
		if v, ok := strings.CutPrefix(l, prefix); ok {
			return v
		}
	}
	return "<missing>"
}

// trackedRepo: a repo whose base history is already on the remote and tracked as refs/remotes/<name>/main,
// plus one new commit on feat/x.
func trackedRepo(t *testing.T, name string) (Repo, string, string, string) {
	t.Helper()
	repo := plainRepo(t)
	for i := range 5 {
		commitFile(t, repo.WorkTree, fmt.Sprintf("f%d", i), "x", fmt.Sprintf("c%d", i))
	}
	base := runGit(t, repo.WorkTree, "rev-parse", "HEAD")
	bare := initBare(t)
	runGit(t, repo.WorkTree, "push", "-q", bare, "HEAD:refs/heads/main")
	runGit(t, repo.WorkTree, "update-ref", "refs/remotes/"+name+"/main", base)
	runGit(t, repo.WorkTree, "symbolic-ref", "refs/remotes/"+name+"/HEAD", "refs/remotes/"+name+"/main")
	runGit(t, repo.WorkTree, "switch", "-q", "-c", "feat/x")
	tip := commitFile(t, repo.WorkTree, "new", "n", "new commit")
	repo.HostHooks = true
	repo.MappedRoots = []string{repo.Root}
	return repo, tip, bare, base
}

func TestPushRemoteRunsTheHookByRemoteName(t *testing.T) {
	w := newHooksWorld(t, "[hook \"test\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/hook.sh\n")
	script(t, filepath.Join(w.tools, "bin"), "hook.sh", w.nameHook())
	repo, tip, bare, base := trackedRepo(t, "fork")
	runGit(t, repo.WorkTree, "config", "pushrules.x", "from-repo")
	entries, err := gitsafe.LoadRepoConfig(ctx(t), repo.GitDir, repo.CommonDir)
	if err != nil {
		t.Fatal(err)
	}
	repo.Entries, repo.RepoConfigAllow = entries, []string{"pushrules.*"}
	res, err := PushRemote(ctx(t), OSRunner{}, repo, "fork", bare, "feat/x", tip, nil)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("PushRemote: %v %+v", err, res)
	}
	got := w.logged(t)
	for prefix, want := range map[string]string{
		"arg1: ": "fork", "arg2: ": bare, "count: ": "1", "head: ": "refs/remotes/fork/main",
		"showref: ": "refs/remotes/fork/main", "rule: ": "from-repo", "stdin: ": tip + " refs/heads/feat/x",
	} {
		if v := lineValue(got, prefix); v != want {
			t.Errorf("%s%q, want %q\nlog:\n%s", prefix, v, want, got)
		}
	}
	if !remoteHas(t, bare, "refs/heads/feat/x") {
		t.Fatal("push did not land")
	}
	// no tracking ref is ever written: the shadow's refs are the sandbox-shared real ones
	if got := runGit(t, repo.WorkTree, "for-each-ref", "--format=%(refname) %(objectname)", "refs/remotes"); got != "refs/remotes/fork/HEAD "+base+"\nrefs/remotes/fork/main "+base {
		t.Fatalf("tracking refs changed:\n%s", got)
	}
	assertNoShadows(t, repo.ShadowBase)
}

func TestPushRemoteShadowConfigAndArgv(t *testing.T) {
	newHooksWorld(t, "[hook \"t\"]\n\tevent = pre-push\n\tcommand = /bin/true\n")
	repo := hookRepo(t)
	repo.Entries = []gitsafe.Entry{ent("remote.fork.url", "evil"), ent("remote.fork.fetch", "+refs/heads/*:refs/remotes/fork/*"), ent("remote.fork.pushurl", "evil"), ent("push.default", "current"), ent("branch.main.remote", "fork")}
	var cfg string
	f := &fakeRunner{inspect: func(c fakeCall) {
		shadow := envOne(t, c.env, "GIT_DIR")
		cfg = runGit(t, shadow, "config", "--file", filepath.Join(shadow, "config"), "--list")
	}}
	if _, err := PushRemote(ctx(t), f, repo, "fork", "https://example.test/me/proj.git", "feat/x", fakeSHA, &Lease{Expected: otherSHA}); err != nil {
		t.Fatal(err)
	}
	want := "core.repositoryformatversion=0\ncore.bare=false\ncore.filemode=true\nhook.t.event=pre-push\nhook.t.command=/bin/true\nremote.fork.url=https://example.test/me/proj.git"
	if cfg != want {
		t.Fatalf("shadow config:\n%s\nwant:\n%s", cfg, want)
	}
	args := f.calls[0].args
	tail := []string{"push", "--no-recurse-submodules", "--force-with-lease=refs/heads/feat/x:" + otherSHA, "--", "fork", fakeSHA + ":refs/heads/feat/x"}
	if got := args[len(args)-len(tail):]; !slices.Equal(got, tail) || slices.Contains(args, "--no-verify") {
		t.Fatalf("argv tail = %q", got)
	}
}

func TestPushRemoteHooksOffKeepsTheURLForm(t *testing.T) {
	oldCfg := "core.repositoryformatversion=0\ncore.bare=false\ncore.filemode=true"
	wantPush := slices.Concat(wantPrefix, []string{"-c", "protocol.file.allow=always", "push", "--no-verify", "--no-recurse-submodules", "--", "https://example.test/me/proj.git", fakeSHA + ":refs/heads/feat/x"})
	for _, tc := range []struct {
		name   string
		global string
		on     bool
	}{
		{"enabled but no hooks", "", true},
		{"disabled with hooks", "[hook \"t\"]\n\tevent = pre-push\n\tcommand = /bin/true\n", false},
		{"only an inert hook", "[hook \"t\"]\n\tevent = pre-push\n\tcommand = relative/x\n\tenabled = false\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newHooksWorld(t, tc.global)
			repo := plainRepo(t)
			repo.HostHooks = tc.on
			repo.MappedRoots = []string{repo.Root}
			var cfg string
			f := &fakeRunner{inspect: func(c fakeCall) {
				shadow := envOne(t, c.env, "GIT_DIR")
				cfg = runGit(t, shadow, "config", "--file", filepath.Join(shadow, "config"), "--list")
			}}
			if _, err := PushRemote(ctx(t), f, repo, "fork", "https://example.test/me/proj.git", "feat/x", fakeSHA, nil); err != nil {
				t.Fatal(err)
			}
			if cfg != oldCfg || !slices.Equal(f.calls[0].args, wantPush) {
				t.Fatalf("cfg:\n%s\nargs: %q", cfg, f.calls[0].args)
			}
		})
	}
}

func TestPushRemoteRefusesBadRemoteNames(t *testing.T) {
	newHooksWorld(t, "[hook \"t\"]\n\tevent = pre-push\n\tcommand = /bin/true\n")
	for _, name := range []string{"", "-x", "--upload-pack=x", "a b", "a/b", "..", "a..b", "x\n", "a\tb", ".hidden", "a\x00b", "é", strings.Repeat("a", 101), "a:b", "a=b", "a[b", "a\"b", "x.lock."} {
		for _, hooks := range []bool{true, false} {
			t.Run(fmt.Sprintf("%q hooks=%v", name, hooks), func(t *testing.T) {
				repo := hookRepo(t)
				repo.HostHooks = hooks
				f := &fakeRunner{}
				_, err := PushRemote(ctx(t), f, repo, name, "https://h/o/r", "feat/x", fakeSHA, nil)
				if !errors.Is(err, ErrInvalidArgument) || f.count() != 0 {
					t.Fatalf("err = %v, git runs = %d", err, f.count())
				}
			})
		}
	}
	for _, name := range []string{"fork", "origin", "my.fork", "up_stream-2", "A"} {
		repo := hookRepo(t)
		f := &fakeRunner{}
		if _, err := PushRemote(ctx(t), f, repo, name, "https://h/o/r", "feat/x", fakeSHA, nil); err != nil {
			t.Fatalf("%q: %v", name, err)
		}
	}
}

func TestPushRemoteRefusesHostConfigThatCouldRedirectThePushedRemote(t *testing.T) {
	for _, key := range []string{"url", "pushurl", "push", "mirror", "proxy", "receivepack", "uploadpack", "vcs", "fetch", "tagopt", "promisor"} {
		t.Run(key, func(t *testing.T) {
			w := newHooksWorld(t, "[hook \"t\"]\n\tevent = pre-push\n\tcommand = /bin/true\n[remote \"fork\"]\n\t"+key+" = x\n")
			_ = w
			repo := hookRepo(t)
			f := &fakeRunner{}
			if _, err := PushRemote(ctx(t), f, repo, "fork", "https://h/o/r", "feat/x", fakeSHA, nil); !errors.Is(err, ErrHooks) || !strings.Contains(err.Error(), "remote") {
				t.Fatalf("want ErrHooks about the remote, got %v", err)
			}
			if f.count() != 0 {
				t.Fatal("git ran")
			}
			// another remote name is unaffected, and so is the URL form
			if _, err := PushRemote(ctx(t), f, repo, "other", "https://h/o/r", "feat/x", fakeSHA, nil); err != nil {
				t.Fatalf("other remote: %v", err)
			}
		})
	}
	t.Run("system scope", func(t *testing.T) {
		w := newHooksWorld(t, "[hook \"t\"]\n\tevent = pre-push\n\tcommand = /bin/true\n")
		mustWrite(t, filepath.Join(w.tools, "system.gitconfig"), "[remote \"fork\"]\n\tpushurl = x\n", 0o644)
		f := &fakeRunner{}
		if _, err := PushRemote(ctx(t), f, hookRepo(t), "fork", "https://h/o/r", "feat/x", fakeSHA, nil); !errors.Is(err, ErrHooks) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestPushRemoteKeepsHostUrlRewritesLikeTheURLForm(t *testing.T) {
	// parity with the URL form: the host's own url.<x>.insteadOf applies to the verified URL
	// either way (host-trusted config, never sandbox-writable)
	w := newHooksWorld(t, "[hook \"test\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/hook.sh\n")
	script(t, filepath.Join(w.tools, "bin"), "hook.sh", w.nameHook())
	repo, tip, bare, _ := trackedRepo(t, "fork")
	mustAppend(t, filepath.Join(w.home, ".gitconfig"), "[url \""+bare+"\"]\n\tinsteadOf = https://example.test/me/proj.git\n")
	res, err := PushRemote(ctx(t), OSRunner{}, repo, "fork", "https://example.test/me/proj.git", "feat/x", tip, nil)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("PushRemote: %v %+v", err, res)
	}
	if !remoteHas(t, bare, "refs/heads/feat/x") {
		t.Fatal("the rewritten URL did not receive the push")
	}
	if v := lineValue(w.logged(t), "arg1: "); v != "fork" {
		t.Fatalf("arg1 = %q", v)
	}
}

func TestPushRemoteFailingHookAbortsAndIsScrubbed(t *testing.T) {
	w := newHooksWorld(t, "[hook \"test\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/hook.sh\n")
	script(t, filepath.Join(w.tools, "bin"), "hook.sh", `echo "no $1 in $PWD" >&2; exit 1`)
	repo, tip, bare, _ := trackedRepo(t, "fork")
	res, err := PushRemote(ctx(t), OSRunner{}, repo, "fork", bare, "feat/x", tip, nil)
	if err != nil || res.ExitCode == 0 {
		t.Fatalf("want an aborted push, got %v %+v", err, res)
	}
	if !strings.Contains(res.Stderr, "no fork in <worktree>") {
		t.Fatalf("hook output not scrubbed: %q", res.Stderr)
	}
	if remoteHas(t, bare, "refs/heads/feat/x") {
		t.Fatal("remote changed although the hook failed")
	}
}
