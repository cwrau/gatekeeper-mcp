package e2e

import (
	"os"
	"strings"
	"testing"
)

func TestRemoteP3LocalSessionUnaffected(t *testing.T) {
	cfg, _ := newP3Config(t, "")
	w := newP3(t, p3Opts{rcfg: cfg})
	local := connect(t, w.s, w.register(t, w.s, "local-agent").Token)

	sh(t, w.rworld.proj, "switch", "-q", "-c", "feat/local")
	tip := w.rworld.commit(t, "local.txt")
	out := mustSucceed(t, call(t, local, "git_push", pushArgs("fork", "feat/local")))
	if strings.Contains(out.Stdout, "re-signed") {
		t.Fatalf("a local push reported a re-sign: %+v", out)
	}
	if got := sh(t, w.forkBare, "rev-parse", "feat/local"); got != tip {
		t.Fatalf("the local push moved the remote to %s, want exactly %s", got, tip)
	}
	if got := sh(t, w.rworld.proj, "rev-parse", "refs/heads/feat/local"); got != tip {
		t.Fatalf("local branch = %s", got)
	}

	other := w.advanceRemote(t, "feat/elsewhere", "main", "else.txt", "else\n")
	mustSucceed(t, call(t, local, "git_fetch", map[string]any{"repo_path": "/workspace", "remote": "fork"}))
	if got := refOf(t, w.rworld.proj, "refs/remotes/fork/feat/elsewhere"); got != other {
		t.Fatalf("local fetch tracking ref = %q, want %s", got, other)
	}

	w.switchBranch(t, "feat/remote-too")
	orig := w.plainN(t, 1, "rt")
	w.mustPush(t, "feat/remote-too")
	w.assertResigned(t, orig, w.bareRange(t, "feat/remote-too"))
}

func TestRemoteP3PrePushHookFailure(t *testing.T) {
	cfg, marker := newP3Config(t, "  ERROR pre-push-says-no here")
	w := newP3(t, p3Opts{rcfg: cfg})
	w.switchBranch(t, "feat/hooked")
	w.plainN(t, 2, "hk")
	state := w.fullState(t)
	refs := w.bareRefs(t)

	res := w.push(t, "feat/hooked")
	w.failedContaining(t, res, "pre-push-says-no")
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the pre-push hook did not run: %v", err)
	}
	if got := w.bareRefs(t); got != refs {
		t.Fatalf("a push vetoed by the hook changed the remote:\n%s\n%s", refs, got)
	}
	if got := w.fullState(t); got != state {
		t.Fatal("a push vetoed by the hook changed the agent repository")
	}
}

func TestRemoteP3PrePushHookRunsWithoutInherit(t *testing.T) {
	cfg, marker := newP3Config(t, "")
	cfg.gitHooks = "host"
	w := newP3(t, p3Opts{rcfg: cfg, over: []cfgOverride{withHost(hostA, map[string]any{"git_hooks": nil})}})
	w.switchBranch(t, "feat/nohook")
	orig := w.plainN(t, 1, "nh")
	w.mustPush(t, "feat/nohook")
	w.assertResigned(t, orig, w.bareRange(t, "feat/nohook"))
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the global pre-push hook did not run although the host does not inherit hooks: %v", err)
	}
}

func TestRemoteP3FindingDownloadsAreReleased(t *testing.T) {
	w := newP3(t, p3Opts{})
	for i := range 6 {
		w.advanceRemote(t, "main", "main", "n"+string(rune('a'+i))+".txt", "n\n")
		res := w.fetch(t)
		if res.IsError {
			t.Fatalf("fetch %d of 6 needing a download failed: %s", i+1, textOf(res))
		}
	}
}

func TestRemoteP3FindingDeletedBranchesArePruned(t *testing.T) {
	t.Run("tracking ref", func(t *testing.T) {
		w := newP3(t, p3Opts{})
		w.advanceRemote(t, "feat/gone", "main", "g.txt", "g\n")
		w.mustFetch(t)
		if refOf(t, w.repo, "refs/remotes/origin/feat/gone") == "" {
			t.Fatal("setup: the branch was not fetched")
		}
		sh(t, w.forkBare, "update-ref", "-d", "refs/heads/feat/gone")
		w.advanceRemote(t, "main", "main", "m.txt", "m\n")
		w.mustFetch(t)
		if got := refOf(t, w.repo, "refs/remotes/origin/feat/gone"); got != "" {
			t.Fatalf("origin/feat/gone still points at %s after the branch was deleted on the remote", got)
		}
	})

	t.Run("fetch recovers", func(t *testing.T) {
		w := newP3(t, p3Opts{})
		blob := shStdin(t, w.forkBare, "x\n", "hash-object", "-w", "--stdin")
		tree := shStdin(t, w.forkBare, "100644 blob "+blob+"\t.git\n", "mktree")
		commit := sh(t, w.forkBare, "-c", "user.name=E", "-c", "user.email=e@example.com", "commit-tree", tree, "-p", w.baseSHA, "-m", "feat: hostile")
		sh(t, w.forkBare, "update-ref", "refs/heads/evil", commit)
		if res := w.fetch(t); !res.IsError {
			t.Fatal("the hostile branch was fetched")
		}
		sh(t, w.forkBare, "update-ref", "-d", "refs/heads/evil")
		w.advanceRemote(t, "main", "main", "ok.txt", "ok\n")
		if res := w.fetch(t); res.IsError {
			t.Fatalf("fetch stays broken after the hostile branch was deleted on the remote: %s", textOf(res))
		}
	})
}
