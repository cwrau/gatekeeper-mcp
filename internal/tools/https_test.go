package tools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
)

// fakeCLIs puts a do-nothing gh and glab in a temp dir and records which of them gitexec asked for.
func fakeCLIs(t *testing.T) func() []string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"gh", "glab"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	var asked []string
	t.Cleanup(gitexec.SetLookPathForTesting(func(name string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, name)
		return filepath.Join(dir, name), nil
	}))
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(asked)
	}
}

func sshNeverIn(argvs [][]string) bool {
	for _, argv := range argvs {
		if !slices.Contains(argv, "protocol.ssh.allow=never") {
			return false
		}
	}
	return len(argvs) > 0
}

func sshNeverAnywhere(argvs [][]string) bool {
	for _, argv := range argvs {
		if slices.Contains(argv, "protocol.ssh.allow=never") {
			return true
		}
	}
	return false
}

func TestGitPushAndFetchFollowGitHTTPS(t *testing.T) {
	for forgeName, cli := range map[string]string{"github": "gh", "gitlab": "glab"} {
		t.Run(forgeName, func(t *testing.T) {
			f := newFixture(t)
			asked := fakeCLIs(t)
			f.cfg.GitHTTPS = true
			f.facts.set(func(ff *fakeFacts) { ff.forge = forgeName })
			f.commitOnBranch(t, "feat/x")
			if out, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"}); err != nil {
				t.Fatalf("%v %+v", err, out)
			}
			if out, err := f.deps.GitFetch(bg(), f.sess, FetchInput{RepoPath: "/workspace", Remote: "fork"}); err != nil {
				t.Fatalf("%v %+v", err, out)
			}
			for _, sub := range []string{"push", "fetch"} {
				if !sshNeverIn(f.runner.argsOf(sub)) {
					t.Fatalf("%s did not go the https route: %q", sub, f.runner.argsOf(sub))
				}
			}
			if got := asked(); len(got) == 0 || slices.ContainsFunc(got, func(n string) bool { return n != cli }) {
				t.Fatalf("CLIs looked up = %q, want only %s", got, cli)
			}
		})
	}
}

func TestGitHTTPSHostWithoutLoginKeepsSSH(t *testing.T) {
	f := newFixture(t)
	asked := fakeCLIs(t)
	f.cfg.GitHTTPS = true
	f.facts.set(func(ff *fakeFacts) { ff.forgeErr = fmt.Errorf("%w for example.test", forge.ErrNoLogin) })
	f.commitOnBranch(t, "feat/x")
	if out, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"}); err != nil {
		t.Fatalf("%v %+v", err, out)
	}
	if sshNeverAnywhere(f.runner.argsOf("push")) || len(asked()) != 0 {
		t.Fatalf("a host without a forge login was routed: %q %q", f.runner.argsOf("push"), asked())
	}
}

func TestGitHTTPSDetectionFailureRefusesTheCall(t *testing.T) {
	f := newFixture(t)
	fakeCLIs(t)
	f.cfg.GitHTTPS = true
	f.facts.set(func(ff *fakeFacts) {
		ff.forgeErr = fmt.Errorf("forge detection for example.test: %w", context.DeadlineExceeded)
	})
	f.commitOnBranch(t, "feat/x")
	_, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"})
	if err == nil {
		t.Fatal("push ran although the forge detection failed")
	}
	if !errors.Is(err, errHTTPSDetect) {
		t.Fatalf("err = %v, want errHTTPSDetect", err)
	}
	if n := len(f.runner.argsOf("push")); n != 0 {
		t.Fatalf("git push ran %d times", n)
	}
}

func TestGitPushWithoutGitHTTPSNeverDetects(t *testing.T) {
	f := newFixture(t)
	f.commitOnBranch(t, "feat/x")
	if out, err := f.deps.GitPush(bg(), f.sess, PushInput{RepoPath: "/workspace", Remote: "fork", Branch: "feat/x"}); err != nil {
		t.Fatalf("%v %+v", err, out)
	}
	if sshNeverAnywhere(f.runner.argsOf("push")) || f.facts.forgeDetections() != 0 {
		t.Fatalf("git_https off but routed or detected: %q, %d detections", f.runner.argsOf("push"), f.facts.forgeDetections())
	}
}

func TestRemotePushFollowsGitHTTPS(t *testing.T) {
	p := newPushFx(t, 0)
	fakeCLIs(t)
	p.cfg.GitHTTPS = true
	c1 := p.commit(t, "chore: root", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	res := p.mustPush(t, c1)
	if p.remoteBranch("feat/x") != res.NewTip {
		t.Fatal("not pushed")
	}
	for _, sub := range []string{"push", "ls-remote"} {
		if !sshNeverIn(p.runner.argsOf(sub)) {
			t.Fatalf("%s did not go the https route: %q", sub, p.runner.argsOf(sub))
		}
	}
}

func TestRemotePushDetectionFailureRefusesBeforeAnyNetworkCall(t *testing.T) {
	p := newPushFx(t, 0)
	fakeCLIs(t)
	p.cfg.GitHTTPS = true
	p.facts.set(func(ff *fakeFacts) {
		ff.forgeErr = fmt.Errorf("forge detection for example.test: %w", context.DeadlineExceeded)
	})
	c1 := p.commit(t, "chore: root", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	if _, err := p.push(t, c1); err == nil {
		t.Fatal("remote push ran although the forge detection failed")
	}
	for _, sub := range []string{"push", "ls-remote", "fetch"} {
		if n := len(p.runner.argsOf(sub)); n != 0 {
			t.Fatalf("git %s ran %d times", sub, n)
		}
	}
}

func TestGitFetchDetectionFailureRefusesTheFetch(t *testing.T) {
	f := newFixture(t)
	fakeCLIs(t)
	f.cfg.GitHTTPS = true
	f.facts.set(func(ff *fakeFacts) {
		ff.forgeErr = fmt.Errorf("forge detection for example.test: %w", context.DeadlineExceeded)
	})
	if _, err := f.deps.GitFetch(bg(), f.sess, FetchInput{RepoPath: "/workspace", Remote: "fork"}); !errors.Is(err, errHTTPSDetect) {
		t.Fatalf("err = %v, want errHTTPSDetect", err)
	}
	if n := len(f.runner.argsOf("fetch")); n != 0 {
		t.Fatalf("git fetch ran %d times", n)
	}
}

type hostFacts struct {
	fakeFacts
	asked []string
}

func (h *hostFacts) Forge(_ context.Context, host string) (string, error) {
	h.asked = append(h.asked, host)
	return h.forge, h.forgeErr
}

func TestHTTPSRepoBranches(t *testing.T) {
	cfg := &policy.Config{GitHTTPS: true}
	hf := &hostFacts{fakeFacts: fakeFacts{forge: "github"}}
	d := &Deps{Facts: hf}
	repo, err := d.httpsRepo(bg(), cfg, gitexec.Repo{}, "ssh://git@Git.Example.com:2222/o/r.git")
	if err != nil || !slices.Equal(hf.asked, []string{"git.example.com"}) || repo.HTTPS["git.example.com"] != "gh" {
		t.Fatalf("port host: repo.HTTPS=%v asked=%q err=%v", repo.HTTPS, hf.asked, err)
	}
	hf.forge = "bitbucket"
	if _, err := d.httpsRepo(bg(), cfg, gitexec.Repo{}, "git@example.test:o/r.git"); !errors.Is(err, errHTTPSDetect) {
		t.Fatalf("unknown forge: %v", err)
	}
	if _, err := (&Deps{}).httpsRepo(bg(), cfg, gitexec.Repo{}, "git@example.test:o/r.git"); !errors.Is(err, errHTTPSDetect) {
		t.Fatalf("no forge detection: %v", err)
	}
	if _, err := d.httpsRepo(bg(), cfg, gitexec.Repo{}, "/local/path"); !errors.Is(err, errHTTPSDetect) {
		t.Fatalf("unparsable URL: %v", err)
	}
	stale := gitexec.Repo{HTTPS: map[string]string{"x": "gh"}}
	if repo, err := d.httpsRepo(bg(), &policy.Config{}, stale, "git@example.test:o/r.git"); err != nil || repo.HTTPS != nil {
		t.Fatalf("git_https off: %v %v", repo.HTTPS, err)
	}
}
