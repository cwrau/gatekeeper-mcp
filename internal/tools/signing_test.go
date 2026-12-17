package tools

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
	"github.com/cwrau/gatekeeper-mcp/internal/signer"
)

type promptRunner struct {
	gitexec.Runner
	handles *pinunlock.Handles
	event   pinunlock.Event
	seenEnv []string
}

func (p *promptRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) (gitexec.Result, error) {
	if slices.Contains(args, "-S") {
		p.seenEnv = env
		for _, kv := range env {
			if h, ok := strings.CutPrefix(kv, pinunlock.EnvUserData+"="+pinunlock.UserDataPrefix); ok && p.event != "" {
				p.handles.Answer(h, p.event, "")
			}
		}
	}
	return p.Runner.Run(ctx, dir, env, name, args...)
}

func signingFixture(t *testing.T, event pinunlock.Event, helperBody string) (*fixture, *actions.Registry, *promptRunner, string) {
	t.Helper()
	f := newFixture(t)
	f.commitOnBranch(t, "main")
	f.stageFile(t, "b")
	dir := t.TempDir()
	out := filepath.Join(dir, "helper.out")
	helper := filepath.Join(dir, signer.HelperName)
	mustWrite(t, helper, "#!/bin/sh\necho \"prog=$"+signer.ProgramEnv+" pud=$PINENTRY_USER_DATA args=$*\" > "+out+"\n"+helperBody+"\n", 0o755)
	handles := pinunlock.NewHandles()
	reg := actions.New(f.mgr, f.notif, nil)
	t.Cleanup(func() { _ = reg.Stop() })
	pr := &promptRunner{Runner: gitexec.OSRunner{}, handles: handles, event: event}
	f.deps.Git = pr
	f.deps.Sign = true
	f.deps.Signing = &signer.Guard{Handles: handles, Actions: reg, Helper: func() string { return helper }}
	return f, reg, pr, out
}

func TestGitCommitPINPromptRaisesPINNeeded(t *testing.T) {
	f, reg, pr, out := signingFixture(t, pinunlock.EventGetPIN, "exit 1")
	_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: b"})
	if err == nil || !strings.Contains(err.Error(), "the OpenPGP card needs its PIN; the user was notified") {
		t.Fatalf("err %v", err)
	}
	open := reg.Open()
	if len(open) != 1 || open[0].Kind != actions.PINNeeded {
		t.Fatalf("open actions %+v", open)
	}
	b, rerr := os.ReadFile(out)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if !strings.HasPrefix(string(b), "prog=gpg pud=gatekeeper:") || !strings.Contains(string(b), "-bsau") {
		t.Fatalf("helper saw %q", b)
	}
	if !slices.ContainsFunc(pr.seenEnv, func(s string) bool { return strings.HasPrefix(s, pinunlock.EnvUserData+"=gatekeeper:") }) {
		t.Fatal("git did not get the handle")
	}
}

func TestGitCommitInsertCardPromptRaisesCardMissing(t *testing.T) {
	f, reg, _, _ := signingFixture(t, pinunlock.EventConfirm, "exit 1")
	_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: b"})
	if err == nil || !strings.Contains(err.Error(), "the OpenPGP card is not connected; the user was notified") {
		t.Fatalf("err %v", err)
	}
	if open := reg.Open(); len(open) != 1 || open[0].Kind != actions.CardMissing {
		t.Fatalf("open actions %+v", open)
	}
}

func TestGitCommitSigningFailureWithoutPromptStaysAPlainFailure(t *testing.T) {
	f, reg, _, _ := signingFixture(t, "", "exit 1")
	res, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: b"})
	if (err != nil && strings.Contains(err.Error(), "the user was notified")) || res.ExitCode == 0 {
		t.Fatalf("res %+v err %v", res, err)
	}
	if open := reg.Open(); len(open) != 0 {
		t.Fatalf("open actions %+v", open)
	}
}

func TestGitCommitSSHSigningSkipsTheHelper(t *testing.T) {
	f, _, _, out := signingFixture(t, "", "exit 1")
	f.writeGlobalConfig(t, "[gpg]\n\tformat = ssh\n[gpg \"ssh\"]\n\tprogram = /bin/false\n")
	_, _ = f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: b"})
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("helper ran for ssh signing: %v", err)
	}
}
