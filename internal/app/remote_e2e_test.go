package app

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remoteproxy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const (
	e2eRepoID  = "0123456789abcdef0123456789abcdef"
	e2eRuleURL = "https://example.test/special/proj.git"
)

type unsignedRunner struct{ inner gitexec.OSRunner }

func (u unsignedRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) (gitexec.Result, error) {
	out := make([]string, len(args))
	for i, a := range args {
		if a == "-S" {
			a = "--no-gpg-sign"
		}
		out[i] = a
	}
	return u.inner.Run(ctx, dir, env, name, out...)
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

type e2e struct {
	dir, rules string
	addrs      Addrs
	client     *remoteproxy.Client
	remoteID   string
	bundle     string
	tree       string
}

func startE2E(t *testing.T, before func(dir, rules string)) *e2e {
	t.Helper()
	home := privateDir(t)
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	writeFile(t, filepath.Join(home, ".gitconfig"), "[user]\n\tname = Host\n\temail = host@example.com\n")
	dir := privateDir(t)
	rules := filepath.Join(dir, "rules")
	writeFile(t, filepath.Join(dir, "c.yaml"), hostsConfig(dir)+"    scratch_rules:\n      - match: 'example.test/special/.*'\n        dir: "+rules+"\n")
	if before != nil {
		before(dir, rules)
	}
	addrs, _ := startApp(t, dir, func(o *Options) {
		o.Listen.Hosts = "127.0.0.1:0"
		o.Git = unsignedRunner{}
	})
	add, err := admin.NewUnixClient(addrs.AdminSocket).AddHost("example-host")
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(privateDir(t), "proxy")
	ctx := context.Background()
	if _, err := remoteproxy.Enroll(ctx, nil, "http://"+addrs.Hosts, add.Token, "example-host", state, add.ServerKeySHA256); err != nil {
		t.Fatal(err)
	}
	id, err := remoteproxy.LoadIdentity(state)
	if err != nil {
		t.Fatal(err)
	}
	c := remoteproxy.NewClient(id)
	sess, err := c.CreateSession(ctx, "lab", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(privateDir(t), "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	gitIn(t, src, "init", "-q", "-b", "main")
	writeFile(t, filepath.Join(src, "a.txt"), "one\n")
	gitIn(t, src, "add", "-A")
	gitIn(t, src, "commit", "-q", "-m", "src")
	bundle := filepath.Join(privateDir(t), "b.bundle")
	gitIn(t, src, "bundle", "create", "-q", bundle, "main")
	return &e2e{dir: dir, rules: rules, addrs: addrs, client: c, remoteID: sess.ID, bundle: bundle, tree: gitIn(t, src, "rev-parse", "HEAD^{tree}")}
}

func (e *e2e) commit(t *testing.T, repoURL string) (hostproto.CallStatus, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := e.client.Have(ctx, e2eRepoID, repoURL); err != nil {
		return hostproto.CallStatus{}, err
	}
	up, err := e.client.Upload(ctx, e2eRepoID, repoURL, e.bundle)
	if err != nil {
		return hostproto.CallStatus{}, err
	}
	id, deadline, err := e.client.Call(ctx, e.remoteID, "git_commit", hostproto.CommitArgs{
		RepoID: e2eRepoID, RepoURL: repoURL, UploadID: up, Tree: e.tree, Message: "feat: remote", Branch: "feat/x",
	})
	if err != nil {
		return hostproto.CallStatus{}, err
	}
	return e.client.Poll(ctx, id, deadline)
}

func TestRemoteCommitUsesTheScratchRuleDirEndToEnd(t *testing.T) {
	e := startE2E(t, nil)
	st, err := e.commit(t, e2eRuleURL)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != hostproto.StateDone || st.Output == nil || len(st.Output.CommitObject) == 0 {
		t.Fatalf("status = %+v", st)
	}
	if _, err := os.Stat(filepath.Join(e.rules, "example-host", e2eRepoID, ".git", "HEAD")); err != nil {
		t.Fatalf("repository is not in the rule dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "scratch", "example-host", e2eRepoID)); err == nil {
		t.Fatal("a repository was also created in the default dir")
	}
}

func TestRemoteCommitUsesTheDefaultDirWithoutAURL(t *testing.T) {
	e := startE2E(t, nil)
	st, err := e.commit(t, "")
	if err != nil || st.State != hostproto.StateDone {
		t.Fatalf("status = %+v err = %v", st, err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "scratch", "example-host", e2eRepoID, ".git", "HEAD")); err != nil {
		t.Fatalf("repository is not in the default dir: %v", err)
	}
}

func TestRemoteCommitSeesTheRootsOfLocalSessions(t *testing.T) {
	e := startE2E(t, func(dir, rules string) {
		if err := os.MkdirAll(rules, 0o755); err != nil {
			t.Fatal(err)
		}
		store, err := session.Open(filepath.Join(dir, "state", "gatekeeper.db"))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.Register("pre-existing", "", []session.PathPair{{Container: "/w", Host: rules}}, 0); err != nil {
			t.Fatal(err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	})
	st, err := e.commit(t, e2eRuleURL)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != hostproto.StateFailed || st.Error != "rejected: repository not available" {
		t.Fatalf("a scratch repo inside a local session root was signed: %+v", st)
	}
}
