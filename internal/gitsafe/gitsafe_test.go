package gitsafe

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestValidRef(t *testing.T) {
	for _, ok := range []string{"main", "feat/x-1", "release/1.2.3", "a_b", "a+b", "x.lockfile", "a.b/c.d"} {
		if err := ValidRef(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "-evil", "--upload-pack=x", "a..b", "a//b", "a/", "a.", "a.lock", "a/.hidden",
		"x.lock/y", "a b", "a\nb", "a:b", "a@{1}", "~x", "a^", "a*", "a?",
		"@", "a@b", "@{", "/a", ".a", ".", "..", "a/./b", "a/../b", "a/b.lock", "a\\b",
		"a\tb", "a\x00b", "a\x7fb", "a\x1bb", "a\r", "a\n", "ä", "a/ö", "a[b", "a\"b", "a'b", "a;b", "a`b", "a$b",
		"-", "a/-b/..", strings.Repeat("a", 201),
	} {
		if err := ValidRef(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := ValidRef(strings.Repeat("a", 200)); err != nil {
		t.Errorf("200 char ref rejected: %v", err)
	}
}

func TestValidHeadAndRemoteName(t *testing.T) {
	if ValidHead("main") != nil || ValidHead("cwrau:feat/x") != nil {
		t.Fatal("valid head rejected")
	}
	for _, bad := range []string{
		"a:b:c", ":x", "-o:x", "o:-x", "", "o:", "o:a..b", "o:a.lock", "o b:x", "o:a b", "ö:x", "o:ö",
		"o\n:x", "o:x\n", "o/p:x", "o:@", "-", "o:--x",
	} {
		if ValidHead(bad) == nil {
			t.Errorf("head %q accepted", bad)
		}
	}
	if ValidRemoteName("fork") != nil || ValidRemoteName("origin-2") != nil || ValidRemoteName("a.b") != nil {
		t.Fatal("valid remote name rejected")
	}
	for _, bad := range []string{
		"", "-x", "a b", "a/b", "../x", "a..b", ".x", "a\nb", "a\x00", "a\x1b", "ä", "a:b", "a\n",
		strings.Repeat("a", 101),
	} {
		if ValidRemoteName(bad) == nil {
			t.Errorf("remote name %q accepted", bad)
		}
	}
}

func TestCheckConfig(t *testing.T) {
	ok := []Entry{
		{"core.repositoryformatversion", "0"}, {"core.filemode", "true"},
		{"remote.origin.url", "https://github.com/o/r.git"},
		{"remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"},
		{"branch.main.remote", "origin"}, {"branch.feat/x.merge", "refs/heads/feat/x"},
		{"user.email", "a@b"}, {"commit.gpgsign", "true"},
	}
	if err := CheckConfig(ok, nil); err != nil {
		t.Fatal(err)
	}
	if err := CheckConfig(nil, nil); err != nil {
		t.Fatalf("empty config rejected: %v", err)
	}
	for _, key := range []string{
		"core.sshCommand", "Core.SshCommand", "core.fsmonitor", "core.pager",
		"gpg.program", "gpg.ssh.program", "user.signingkey", "credential.helper",
		"include.path", "includeIf.gitdir:/x.path", "Url.https://evil/.insteadOf", "url.x.pushInsteadOf",
		"remote.origin.pushurl", "remote.origin.proxy", "filter.lfs.clean", "alias.x", "protocol.ext.allow",
		"unknown.key", "core.worktree", "", ".", "core", "url.a\nb.insteadof", "core.sshcommand\n",
		"uploadpack.packobjectshook", "core.alternaterefscommand", "http.proxy", "submodule.x.update",
		"core.editor", "core.askpass", "core.gitproxy", "diff.external", "merge.x.driver", "sequence.editor",
		"remote.origin.uploadpack", "remote.origin.receivepack", "remote.origin.vcs",
	} {
		err := CheckConfig([]Entry{{key, "x"}}, nil)
		if err == nil {
			t.Errorf("%q accepted", key)
		}
	}
}

// core.hooksPath is accepted but ignored: gitexec never copies it into the shadow config and
// forces core.hooksPath=/dev/null (TestRepoHooksPathIgnored).
func TestCheckConfigAcceptsToolMetadata(t *testing.T) {
	for _, key := range []string{
		"remote.origin.gh-resolved", "remote.o.dmb-enabled", "delete-merged-branches.configured",
		"branch.feat/x.vscode-merge-base", "Branch.main.VSCode-Merge-Base",
	} {
		if err := CheckConfig([]Entry{{key, "x"}}, nil); err != nil {
			t.Errorf("%q rejected: %v", key, err)
		}
	}
}

func TestCheckConfigAcceptsHooksPath(t *testing.T) {
	for _, key := range []string{"core.hooksPath", "CORE.HOOKSPATH", "core.hookspath"} {
		if err := CheckConfig([]Entry{{key, "/repo/.git/hooks"}}, nil); err != nil {
			t.Errorf("%q rejected: %v", key, err)
		}
	}
	for _, key := range []string{"core.hooksPath\n", "core.hooksPath ", "core.hooksPath.x"} {
		if err := CheckConfig([]Entry{{key, "x"}}, nil); err == nil {
			t.Errorf("%q accepted", key)
		}
	}
	err := CheckConfig([]Entry{{"core.hooksPath", "/x"}, {"core.sshCommand", "evil"}}, nil)
	if err == nil || !strings.Contains(err.Error(), "core.sshCommand") || strings.Contains(err.Error(), "hooksPath") {
		t.Fatalf("got %v", err)
	}
}

func TestCheckConfigDeniesOneBadAmongGood(t *testing.T) {
	entries := []Entry{
		{"core.filemode", "true"}, {"core.sshCommand", "evil"}, {"user.name", "x"},
	}
	err := CheckConfig(entries, nil)
	if err == nil || !strings.Contains(err.Error(), "core.sshCommand") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "filemode") {
		t.Fatalf("allowed key listed: %v", err)
	}
}

func TestCheckConfigErrorQuotesAttackerKeys(t *testing.T) {
	err := CheckConfig([]Entry{{"evil.\x1b[31mred\nline", "x"}}, nil)
	if err == nil {
		t.Fatal("accepted")
	}
	if strings.ContainsAny(err.Error(), "\x1b\n") {
		t.Fatalf("raw control chars in error: %q", err.Error())
	}
}

func TestCheckConfigValueAndMultiValue(t *testing.T) {
	// Values are not inspected by key matching; every entry of a multi-valued key
	// is checked and one bad key anywhere in the list fails the whole config.
	ok := []Entry{
		{"remote.origin.fetch", "a"}, {"remote.origin.fetch", "b"},
		{"remote.origin.url", "https://a/b"}, {"remote.origin.url", "https://c/d"},
		{"core.filemode", ""}, {"core.bare", "line1\nline2"},
	}
	if err := CheckConfig(ok, nil); err != nil {
		t.Fatal(err)
	}
	bad := append(append([]Entry{}, ok...), Entry{"core.fsmonitor", ""})
	if err := CheckConfig(bad, nil); err == nil {
		t.Fatal("key with no value accepted")
	}
	bad = append([]Entry{{"core.sshcommand", "a\nb"}}, ok...)
	if err := CheckConfig(bad, nil); err == nil {
		t.Fatal("key with newline value accepted")
	}
}

func TestExtraAllowCannotOverrideHardDeny(t *testing.T) {
	if err := CheckConfig([]Entry{{"lfs.url", "x"}}, []string{"lfs.*"}); err != nil {
		t.Fatalf("extra allow ignored: %v", err)
	}
	if err := CheckConfig([]Entry{{"LFS.URL", "x"}}, []string{"lfs.*"}); err != nil {
		t.Fatalf("extra allow is case sensitive: %v", err)
	}
	if err := CheckConfig([]Entry{{"core.sshCommand", "x"}}, []string{"core.*"}); err == nil {
		t.Fatal("hard deny overridden")
	}
	for _, key := range []string{
		"core.sshcommand", "core.fsmonitor", "core.pager", "core.editor", "core.askpass",
		"core.gitproxy", "core.worktree", "gpg.program", "user.signingkey", "credential.helper",
		"include.path", "includeif.gitdir:/x.path", "url.x.insteadof", "remote.o.proxy", "remote.o.pushurl",
		"remote.o.receivepack", "remote.o.uploadpack", "remote.o.vcs", "filter.x.clean", "diff.x.textconv",
		"merge.x.driver", "alias.x", "protocol.ext.allow", "http.proxy", "submodule.x.url", "sequence.editor",
	} {
		for _, extra := range [][]string{{"*"}, {key}, {strings.ToUpper(key)}} {
			if err := CheckConfig([]Entry{{key, "x"}}, extra); err == nil {
				t.Errorf("%q allowed by extra %v", key, extra)
			}
		}
	}
}

func TestDenyBeatsAllowOnOverlap(t *testing.T) {
	// No default allow entry overlaps the hard deny table, so overlap is exercised through extraAllow.
	key := "remote.a.proxy"
	if err := CheckConfig([]Entry{{key, "x"}}, []string{"remote.*"}); err == nil {
		t.Fatal("overlapping allow/deny accepted")
	}
	if err := CheckConfig([]Entry{{"core.sshcommand", "x"}}, []string{"core.sshcommand", "*"}); err == nil {
		t.Fatal("exact extra allow beat hard deny")
	}
}

func TestRemoteURLs(t *testing.T) {
	entries := []Entry{
		{"remote.origin.url", "https://github.com/o/r.git"},
		{"remote.origin.url", "https://second/r.git"},
		{"remote.a.b.url", "https://dots/r.git"},
		{"remote.a/b.url", "https://slash/r.git"},
		{"Remote.Up.URL", "https://upper/r.git"},
		{"remote.x.pushurl", "https://push/r.git"},
		{"remote.x.proxy", "https://proxy"},
		{"submodule.foo.url", "https://sub/r.git"},
		{"remote.url", "https://noname"},
		{"remote..url", "https://emptyname"},
		{"remote.", "x"},
		{"remote", "x"},
		{"url.x.insteadof", "y"},
		{"branch.remote.url", "z"},
	}
	want := map[string]string{
		"origin": "https://github.com/o/r.git",
		"a.b":    "https://dots/r.git",
		"a/b":    "https://slash/r.git",
		"Up":     "https://upper/r.git",
	}
	if got := RemoteURLs(entries); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if got := RemoteURLs(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil entries: %v", got)
	}
}

const testLimit = 1 << 20

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func gitInit(t *testing.T, dir string) {
	t.Helper()
	if out, err := exec.Command("git", "init", "-q", dir).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
}

func TestLoadRepoConfigAndRemoteURLs(t *testing.T) {
	dir := t.TempDir()
	gd := filepath.Join(dir, ".git")
	gitInit(t, dir)
	for _, args := range [][]string{
		{"remote", "add", "fork", "https://github.com/me/r.git"},
		{"config", "core.sshCommand", "evil"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	entries, err := LoadRepoConfig(context.Background(), gd, gd)
	if err != nil {
		t.Fatal(err)
	}
	if got := RemoteURLs(entries)["fork"]; got != "https://github.com/me/r.git" {
		t.Fatalf("url = %q", got)
	}
	err = CheckConfig(entries, nil)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "sshcommand") {
		t.Fatalf("hostile config not flagged: %v", err)
	}
}

func TestLoadRepoConfigOddKeysAndValues(t *testing.T) {
	gd := t.TempDir()
	writeFile(t, filepath.Join(gd, "config"), `[Core]
	SshCommand = evil
[CORE]
	HOOKSPATH = /x
[Url "https://evil/"]
	insteadOf = https://github.com/
[includeIf "gitdir:/x"]
	path = /etc/passwd
[remote "a.b"]
	url = https://dots/r.git
	url = https://second/r.git
	pushurl = https://push/r.git
[core]
	bare
	multi = "line1\nline2"
	empty =
`)
	entries, err := LoadRepoConfig(context.Background(), gd, gd)
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{
		{"core.sshcommand", "evil"},
		{"core.hookspath", "/x"},
		{"url.https://evil/.insteadof", "https://github.com/"},
		{"includeif.gitdir:/x.path", "/etc/passwd"},
		{"remote.a.b.url", "https://dots/r.git"},
		{"remote.a.b.url", "https://second/r.git"},
		{"remote.a.b.pushurl", "https://push/r.git"},
		{"core.bare", ""},
		{"core.multi", "line1\nline2"},
		{"core.empty", ""},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("got %#v\nwant %#v", entries, want)
	}
	if got := RemoteURLs(entries); !reflect.DeepEqual(got, map[string]string{"a.b": "https://dots/r.git"}) {
		t.Fatalf("urls = %v", got)
	}
	err = CheckConfig(entries, nil)
	if err == nil {
		t.Fatal("hostile config accepted")
	}
	for _, k := range []string{"core.sshcommand", "url.https://evil/.insteadof", "includeif.gitdir:/x.path", "remote.a.b.pushurl"} {
		if !strings.Contains(err.Error(), k) {
			t.Errorf("%q not reported: %v", k, err)
		}
	}
	if strings.Contains(err.Error(), "core.hookspath") {
		t.Errorf("ignored key reported: %v", err)
	}
}

func TestLoadRepoConfigDoesNotFollowIncludes(t *testing.T) {
	gd := t.TempDir()
	other := filepath.Join(t.TempDir(), "other")
	writeFile(t, other, "[user]\n\tname = included\n")
	writeFile(t, filepath.Join(gd, "config"), "[include]\n\tpath = "+other+"\n")
	entries, err := LoadRepoConfig(context.Background(), gd, gd)
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{{"include.path", other}}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("got %v want %v", entries, want)
	}
}

func TestLoadRepoConfigScrubbedEnvironment(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".gitconfig"), "[user]\n\tname = fromhome\n")
	writeFile(t, filepath.Join(home, "global"), "[user]\n\tname = fromglobal\n")
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(home, "global"))
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.sshcommand")
	t.Setenv("GIT_CONFIG_VALUE_0", "evil")
	t.Setenv("GIT_CONFIG_PARAMETERS", "'core.sshcommand=evil'")
	gd := t.TempDir()
	writeFile(t, filepath.Join(gd, "config"), "[core]\n\tfilemode = true\n")
	entries, err := LoadRepoConfig(context.Background(), gd, gd)
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{{"core.filemode", "true"}}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("got %v want %v", entries, want)
	}
}

func TestLoadRepoConfigMissingConfigFailsClosed(t *testing.T) {
	gd := t.TempDir()
	_, err := LoadRepoConfig(context.Background(), gd, gd)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
	_, err = LoadRepoConfig(context.Background(), filepath.Join(gd, "nope"), filepath.Join(gd, "nope"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadRepoConfigMalformedFailsClosed(t *testing.T) {
	gd := t.TempDir()
	writeFile(t, filepath.Join(gd, "config"), "[core\n\tfilemode = true\n")
	if _, err := LoadRepoConfig(context.Background(), gd, gd); err == nil {
		t.Fatal("malformed config accepted")
	}
}

func TestLoadRepoConfigRejectsNonRegular(t *testing.T) {
	t.Run("fifo", func(t *testing.T) {
		gd := t.TempDir()
		if err := syscall.Mkfifo(filepath.Join(gd, "config"), 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := LoadRepoConfig(context.Background(), gd, gd)
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "regular file") {
				t.Fatalf("err = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("LoadRepoConfig blocked on FIFO")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		gd := t.TempDir()
		target := filepath.Join(t.TempDir(), "real")
		writeFile(t, target, "[core]\n\tfilemode = true\n")
		if err := os.Symlink(target, filepath.Join(gd, "config")); err != nil {
			t.Fatal(err)
		}
		_, err := LoadRepoConfig(context.Background(), gd, gd)
		if !errors.Is(err, syscall.ELOOP) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("directory", func(t *testing.T) {
		gd := t.TempDir()
		mkdir(t, filepath.Join(gd, "config"))
		_, err := LoadRepoConfig(context.Background(), gd, gd)
		if err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("worktree fifo", func(t *testing.T) {
		common := t.TempDir()
		gd := t.TempDir()
		writeFile(t, filepath.Join(common, "config"), "[core]\n\tfilemode = true\n")
		if err := syscall.Mkfifo(filepath.Join(gd, "config.worktree"), 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := LoadRepoConfig(context.Background(), gd, common)
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "regular file") {
				t.Fatalf("err = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("blocked on worktree FIFO")
		}
	})
	t.Run("worktree symlink", func(t *testing.T) {
		common := t.TempDir()
		gd := t.TempDir()
		writeFile(t, filepath.Join(common, "config"), "[core]\n\tfilemode = true\n")
		writeFile(t, filepath.Join(common, "other"), "[core]\n\tfilemode = true\n")
		if err := os.Symlink(filepath.Join(common, "other"), filepath.Join(gd, "config.worktree")); err != nil {
			t.Fatal(err)
		}
		_, err := LoadRepoConfig(context.Background(), gd, common)
		if !errors.Is(err, syscall.ELOOP) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestLoadRepoConfigSizeBound(t *testing.T) {
	gd := t.TempDir()
	atLimit := strings.Repeat("#", testLimit-1) + "\n"
	writeFile(t, filepath.Join(gd, "config"), atLimit)
	entries, err := LoadRepoConfig(context.Background(), gd, gd)
	if err != nil {
		t.Fatalf("file at limit rejected: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("entries = %v", entries)
	}
	writeFile(t, filepath.Join(gd, "config"), atLimit+"#")
	_, err = LoadRepoConfig(context.Background(), gd, gd)
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("file over limit: err = %v", err)
	}
}

func TestLoadRepoConfigWorktreeConfig(t *testing.T) {
	common := t.TempDir()
	gd := t.TempDir()
	writeFile(t, filepath.Join(common, "config"), "[core]\n\tfilemode = true\n")
	// No config.worktree is fine.
	entries, err := LoadRepoConfig(context.Background(), gd, common)
	if err != nil {
		t.Fatal(err)
	}
	if want := []Entry{{"core.filemode", "true"}}; !reflect.DeepEqual(entries, want) {
		t.Fatalf("got %v", entries)
	}
	writeFile(t, filepath.Join(gd, "config.worktree"), "[core]\n\tsshCommand = evil\n")
	entries, err = LoadRepoConfig(context.Background(), gd, common)
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{{"core.filemode", "true"}, {"core.sshcommand", "evil"}}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("got %v want %v", entries, want)
	}
	if CheckConfig(entries, nil) == nil {
		t.Fatal("hostile worktree config accepted")
	}
	// Main worktree (gitDir == commonDir) also honors config.worktree.
	writeFile(t, filepath.Join(common, "config.worktree"), "[core]\n\thooksPath = /x\n")
	entries, err = LoadRepoConfig(context.Background(), common, common)
	if err != nil {
		t.Fatal(err)
	}
	want = []Entry{{"core.filemode", "true"}, {"core.hookspath", "/x"}}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("got %v want %v", entries, want)
	}
}

func TestLoadRepoConfigNeverRunsGitOnAttackerPath(t *testing.T) {
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '" + log + "'\nexec '" + realGit + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	common := t.TempDir()
	gd := t.TempDir()
	writeFile(t, filepath.Join(common, "config"), "[core]\n\tfilemode = true\n")
	writeFile(t, filepath.Join(gd, "config.worktree"), "[user]\n\tname = x\n")
	if _, err := LoadRepoConfig(context.Background(), gd, common); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("fake git never ran: %v", err)
	}
	if strings.Contains(string(b), common) || strings.Contains(string(b), gd) {
		t.Fatalf("git saw attacker path:\n%s", b)
	}
	left, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("temp copies left behind: %v", left)
	}
}

func TestLoadRepoConfigContextCancel(t *testing.T) {
	gd := t.TempDir()
	writeFile(t, filepath.Join(gd, "config"), "[core]\n\tfilemode = true\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := LoadRepoConfig(ctx, gd, gd); err == nil {
		t.Fatal("cancelled context accepted")
	}
}

func TestHardDenyMatchesKeysWithNewlines(t *testing.T) {
	for _, key := range []string{"url.a\nb.insteadof", "core.sshcommand\n", "include.\npath", "remote.a\nb.proxy"} {
		if err := CheckConfig([]Entry{{key, "x"}}, []string{"*"}); err == nil {
			t.Errorf("%q allowed by extra *", key)
		}
	}
}

func TestExtendedHardDenyIsUnoverridable(t *testing.T) {
	keys := []string{
		"hook.x.command", "hook.x.event", "extensions.partialclone", "extensions.refstorage",
		"remote.o.promisor", "remote.o.partialclonefilter", "remote.o.push", "remote.o.mirror",
		"remote.o.serveroption", "remote.pushdefault", "branch.main.pushremote", "bundle.x.uri",
		"bundle.version", "fetch.bundleuri", "core.attributesfile", "core.excludesfile",
		"core.sparsecheckout", "core.untrackedcache", "trace2.eventtarget", "push.pushoption",
		"init.templatedir", "merge.tool", "mergetool.x.cmd", "difftool.x.cmd", "safe.directory",
		"transfer.credentialsinurl", "credential.helper", "sendemail.smtpserver", "instaweb.browser",
		"web.browser", "browser.x.cmd", "man.viewer", "help.format", "maintenance.auto", "gc.auto",
		"fsck.skiplist",
	}
	for _, key := range keys {
		for _, extra := range [][]string{nil, {"*"}, {key}} {
			if err := CheckConfig([]Entry{{key, "x"}}, extra); err == nil {
				t.Errorf("%q accepted with extra %v", key, extra)
			}
		}
	}
	// Denies are specific: the allowed extensions stay allowed.
	for _, key := range []string{"extensions.worktreeconfig", "extensions.objectformat"} {
		if err := CheckConfig([]Entry{{key, "x"}}, nil); err != nil {
			t.Errorf("%q rejected: %v", key, err)
		}
	}
}

func TestNoDefaultAllowEntryIsDead(t *testing.T) {
	for _, p := range defaultAllowPatterns {
		key := strings.ReplaceAll(p, "*", "x")
		if matchAny(hardDeny, key) {
			t.Errorf("default allow %q (key %q) is matched by the hard deny table", p, key)
		}
		if !matchAny(defaultAllow, key) {
			t.Errorf("default allow %q does not match its own key", p)
		}
		if err := CheckConfig([]Entry{{key, "x"}}, nil); err != nil {
			t.Errorf("default allow %q rejected: %v", p, err)
		}
	}
}

func TestValidHeadRejectsDotDotOwner(t *testing.T) {
	if ValidHead("a..b:x") == nil {
		t.Fatal("owner with .. accepted")
	}
	if err := ValidHead("a.b:x"); err != nil {
		t.Fatal(err)
	}
}

func TestCopyableEntries(t *testing.T) {
	entries := []Entry{
		{"pushrules.x", "1"}, {"pushrules.x", "2"}, {"PushRules.Sub.y", "v"}, {"pushrules.branchtypes", "feat,fix"},
		{"custom.key", "o"},
		// covered by the defaults or the shadow: never copied, whatever extraAllow says
		{"user.name", "evil"}, {"user.email", "e@x"}, {"commit.gpgsign", "true"}, {"core.bare", "true"},
		{"core.filemode", "false"}, {"extensions.objectformat", "sha256"}, {"remote.origin.url", "u"},
		{"branch.main.remote", "origin"}, {"push.default", "current"},
		// reserved git sections
		{"push.followTags", "true"}, {"author.name", "a"}, {"AUTHOR.name", "a"}, {"committer.email", "c@x"},
		{"lfs.customtransfer.x.path", "/evil"}, {"tag.gpgsign", "true"}, {"fetch.prune", "true"},
		{"rebase.autosquash", "true"}, {"merge.ff", "false"}, {"diff.external", "x"}, {"color.ui", "never"},
		{"worktree.guessremote", "true"}, {"index.version", "4"}, {"pack.threads", "1"}, {"init.templatedir", "/x"},
		{"sparse.expectfilesoutsideofpatterns", "true"}, {"sendemail.smtpserver", "x"}, {"web.browser", "x"},
		// the hard denylist and the ignored keys always win
		{"hook.evil.command", "touch x"}, {"core.hookspath", "/evil"}, {"credential.helper", "x"},
		{"alias.x", "!x"}, {"include.path", "/x"}, {"url.x.insteadof", "y"}, {"gpg.program", "x"},
		{"pushrules.bad\n", "ctl"},
	}
	custom := []string{"pushrules.x", "pushrules.x", "PushRules.Sub.y", "pushrules.branchtypes"}
	for _, tc := range []struct {
		name  string
		allow []string
		want  []string
	}{
		{"no extra allow copies nothing", nil, nil},
		{"custom section", []string{"pushrules.*"}, custom},
		{"section case-insensitive", []string{"PUSHRULES.*"}, custom},
		{"exact keys", []string{"pushrules.x", "custom.key"}, []string{"pushrules.x", "pushrules.x", "custom.key"}},
		{"bare star copies nothing", []string{"*"}, nil},
		{"wildcard section copies nothing", []string{"p*.x", "*.x", "push*"}, nil},
		{"empty section copies nothing", []string{".x", ""}, nil},
		{"push.* is reserved", []string{"push.*"}, nil},
		{"author.* is reserved", []string{"author.*", "AUTHOR.name"}, nil},
		{"committer.* is reserved", []string{"committer.*"}, nil},
		{"lfs.* is reserved", []string{"lfs.*"}, nil},
		{"tag, fetch, pull are reserved", []string{"tag.*", "fetch.*", "pull.*"}, nil},
		{"git sections stay out next to a good pattern", []string{"*", "push.*", "pushrules.*"}, custom},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, e := range CopyableEntries(entries, tc.allow) {
				got = append(got, e.Key)
				if err := CheckConfig([]Entry{e}, tc.allow); err != nil {
					t.Errorf("copied %q, which CheckConfig refuses: %v", e.Key, err)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("copied %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLoadRepoConfigFullMarksBareKeys(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte("[pushrules]\n\tflag\n\tempty =\n\tval = v\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, bare, err := LoadRepoConfigFull(context.Background(), dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := []Entry{{"pushrules.flag", ""}, {"pushrules.empty", ""}, {"pushrules.val", "v"}}; !reflect.DeepEqual(entries, want) {
		t.Fatalf("entries = %q", entries)
	}
	if want := []bool{true, false, false}; !slices.Equal(bare, want) {
		t.Fatalf("bare = %v, want %v", bare, want)
	}
}
