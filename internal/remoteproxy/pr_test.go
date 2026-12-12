package remoteproxy

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

const prURL = "https://github.com/example-org/example-repo/pull/7"

func (r *rig) prRepo() {
	r.t.Helper()
	runGit(r.t, r.repo, "remote", "add", "origin", "https://github.com/example-org/example-repo.git")
	runGit(r.t, r.repo, "remote", "add", "fork", "git@github.com:example-fork/example-repo.git")
}

func (r *rig) lastCall() hostproto.CallRequest {
	r.t.Helper()
	r.host.mu.Lock()
	defer r.host.mu.Unlock()
	if len(r.host.callOrder) == 0 {
		r.t.Fatal("no call reached the main gatekeeper")
	}
	return r.host.callOrder[len(r.host.callOrder)-1]
}

func createInput() PRCreateInput {
	return PRCreateInput{RepoPath: "/workspace", Remote: "origin", Title: "feat: x", Body: "why", Base: "main", Head: "feat/x", Draft: true}
}

func TestPRCreateSendsTheVerifiedRemoteURL(t *testing.T) {
	r := newRig(t)
	r.prRepo()
	r.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{Stdout: prURL}}
	}
	out, err := r.c.PRCreate(context.Background(), r.sess, createInput())
	if err != nil || out != prURL {
		t.Fatalf("out=%q err=%v", out, err)
	}
	call := r.lastCall()
	var a hostproto.PRCreateArgs
	if call.Tool != "pr_create" || call.Session != "rs-1" || json.Unmarshal(call.Args, &a) != nil {
		t.Fatalf("call = %+v", call)
	}
	want := hostproto.PRCreateArgs{
		RepoURL: "https://github.com/example-org/example-repo.git", RepoPath: "/workspace", Remote: "origin",
		Title: "feat: x", Body: "why", Base: "main", Head: "feat/x", Draft: true,
	}
	if a != want {
		t.Fatalf("args = %+v", a)
	}
}

func TestPRRemoteDefaultsToOriginAndHonoursTheName(t *testing.T) {
	r := newRig(t)
	r.prRepo()
	in := PRCommentInput{RepoPath: "/workspace", Number: 3, Body: "hi"}
	if _, err := r.c.PRComment(context.Background(), r.sess, in); err != nil {
		t.Fatal(err)
	}
	var a hostproto.PRCommentArgs
	if err := json.Unmarshal(r.lastCall().Args, &a); err != nil {
		t.Fatal(err)
	}
	if a.Remote != "origin" || a.RepoURL != "https://github.com/example-org/example-repo.git" || a.Number != 3 || a.Body != "hi" {
		t.Fatalf("args = %+v", a)
	}
	in.Remote = "fork"
	if _, err := r.c.PRComment(context.Background(), r.sess, in); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(r.lastCall().Args, &a); err != nil {
		t.Fatal(err)
	}
	if a.Remote != "fork" || a.RepoURL != "github.com:example-fork/example-repo.git" {
		t.Fatalf("args = %+v", a)
	}
}

func TestPRMergeRelaysMethodAndOutput(t *testing.T) {
	r := newRig(t)
	r.prRepo()
	r.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{Stdout: "merged"}}
	}
	out, err := r.c.PRMerge(context.Background(), r.sess, PRMergeInput{RepoPath: "/workspace", Remote: "origin", Number: 9, Method: "squash"})
	if err != nil || out != "merged" {
		t.Fatalf("out=%q err=%v", out, err)
	}
	var a hostproto.PRMergeArgs
	if err := json.Unmarshal(r.lastCall().Args, &a); err != nil {
		t.Fatal(err)
	}
	if r.lastCall().Tool != "pr_merge" || a.Method != "squash" || a.Number != 9 {
		t.Fatalf("args = %+v", a)
	}
}

func TestPRRefusesBadInputWithoutContactingMain(t *testing.T) {
	r := newRig(t)
	r.prRepo()
	ctx := context.Background()
	cases := map[string]func() error{
		"unknown remote": func() error {
			in := createInput()
			in.Remote = "nope"
			_, err := r.c.PRCreate(ctx, r.sess, in)
			return err
		},
		"dash remote": func() error {
			in := createInput()
			in.Remote = "-oProxyCommand=x"
			_, err := r.c.PRCreate(ctx, r.sess, in)
			return err
		},
		"slash remote": func() error {
			in := createInput()
			in.Remote = "a/b"
			_, err := r.c.PRCreate(ctx, r.sess, in)
			return err
		},
		"empty title": func() error {
			in := createInput()
			in.Title = " "
			_, err := r.c.PRCreate(ctx, r.sess, in)
			return err
		},
		"big body": func() error {
			in := createInput()
			in.Body = strings.Repeat("x", maxTextBytes+1)
			_, err := r.c.PRCreate(ctx, r.sess, in)
			return err
		},
		"nul body": func() error {
			_, err := r.c.PRComment(ctx, r.sess, PRCommentInput{RepoPath: "/workspace", Number: 1, Body: "a\x00b"})
			return err
		},
		"empty comment": func() error {
			_, err := r.c.PRComment(ctx, r.sess, PRCommentInput{RepoPath: "/workspace", Number: 1, Body: ""})
			return err
		},
		"zero number": func() error {
			_, err := r.c.PRComment(ctx, r.sess, PRCommentInput{RepoPath: "/workspace", Number: 0, Body: "x"})
			return err
		},
		"negative merge": func() error {
			_, err := r.c.PRMerge(ctx, r.sess, PRMergeInput{RepoPath: "/workspace", Number: -1, Method: "merge"})
			return err
		},
		"bad method": func() error {
			_, err := r.c.PRMerge(ctx, r.sess, PRMergeInput{RepoPath: "/workspace", Number: 1, Method: "octopus"})
			return err
		},
		"outside the map": func() error {
			in := createInput()
			in.RepoPath = "/etc"
			_, err := r.c.PRCreate(ctx, r.sess, in)
			return err
		},
	}
	for name, fn := range cases {
		err := fn()
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), r.repo) {
			t.Errorf("%s: leaks host path: %v", name, err)
		}
	}
	if n := r.host.count("call"); n != 0 {
		t.Fatalf("%d calls reached the main gatekeeper", n)
	}
}

func TestPRRefusesAnUnparsableOrControlURL(t *testing.T) {
	r := newRig(t)
	runGit(t, r.repo, "remote", "add", "origin", "file:///etc/passwd")
	if _, err := r.c.PRCreate(context.Background(), r.sess, createInput()); err == nil {
		t.Fatal("accepted")
	}
	runGit(t, r.repo, "remote", "set-url", "origin", "https://github.com/"+strings.Repeat("a", maxURLBytes)+"/r.git")
	if _, err := r.c.PRCreate(context.Background(), r.sess, createInput()); err == nil {
		t.Fatal("accepted a huge URL")
	}
	if r.host.count("call") != 0 {
		t.Fatal("main gatekeeper contacted")
	}
}

func TestPRHostileRepoConfigExecutesNothing(t *testing.T) {
	r := newRig(t)
	r.prRepo()
	marker := filepath.Join(t.TempDir(), "pwned")
	runGit(t, r.repo, "config", "core.fsmonitor", "touch "+marker)
	runGit(t, r.repo, "config", "alias.config", "!touch "+marker)
	runGit(t, r.repo, "config", "core.sshCommand", "touch "+marker)
	runGit(t, r.repo, "config", "credential.helper", "!touch "+marker)
	hook := filepath.Join(r.repo, ".git", "hooks", "reference-transaction")
	writeFile(t, hook, "#!/bin/sh\ntouch "+marker+"\n")
	if err := os.Chmod(hook, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := r.c.PRCreate(context.Background(), r.sess, createInput())
	if err == nil {
		t.Fatal("hostile config accepted")
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Fatal("hostile config executed")
	}
	if r.host.count("call") != 0 {
		t.Fatal("main gatekeeper contacted for a hostile repo")
	}
	if strings.Contains(err.Error(), r.repo) {
		t.Fatalf("leaks host path: %v", err)
	}
}

func TestPRUnreachableAndNoRetry(t *testing.T) {
	r := newRig(t)
	r.prRepo()
	r.host.statusFor["call"] = []int{530}
	_, err := r.c.PRCreate(context.Background(), r.sess, createInput())
	if err == nil || err.Error() != "main gatekeeper unreachable, retry later" || r.host.count("call") != 1 {
		t.Fatalf("err=%v calls=%d", err, r.host.count("call"))
	}
}

func TestPRRemoteFailureIsScrubbedAndLabelled(t *testing.T) {
	r := newRig(t)
	r.prRepo()
	r.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateFailed, Error: "denied at " + r.repo + "/x and /root/.ssh/id"}
	}
	_, err := r.c.PRMerge(context.Background(), r.sess, PRMergeInput{RepoPath: "/workspace", Number: 1, Method: "merge"})
	if err == nil || strings.Contains(err.Error(), r.repo) || strings.Contains(err.Error(), "/root") || !strings.Contains(err.Error(), "/workspace/x") {
		t.Fatalf("err = %v", err)
	}
	r.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateFailed}
	}
	_, err = r.c.PRMerge(context.Background(), r.sess, PRMergeInput{RepoPath: "/workspace", Number: 1, Method: "merge"})
	if err == nil || strings.Contains(err.Error(), "commit") {
		t.Fatalf("err = %v", err)
	}
}

func TestPROutputIsScrubbed(t *testing.T) {
	r := newRig(t)
	r.prRepo()
	r.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{Stdout: prURL + " from /root/secret\x07"}}
	}
	out, err := r.c.PRCreate(context.Background(), r.sess, createInput())
	if err != nil || !strings.HasPrefix(out, prURL) || strings.Contains(out, "/root") || strings.Contains(out, "\x07") {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

func TestPRMissingOutputIsAnEmptyResult(t *testing.T) {
	r := newRig(t)
	r.prRepo()
	r.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateDone}
	}
	out, err := r.c.PRComment(context.Background(), r.sess, PRCommentInput{RepoPath: "/workspace", Number: 1, Body: "x"})
	if err != nil || out != "" {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

func TestPRCallsNeverSendTheUserinfoOfARemoteURL(t *testing.T) {
	r := newRig(t)
	runGit(t, r.repo, "remote", "add", "origin", "https://user:s3cret@github.com/example-org/example-repo.git")
	runGit(t, r.repo, "remote", "add", "fork", "git@github.com:example-fork/example-repo.git")
	for remote, want := range map[string]string{
		"origin": "https://github.com/example-org/example-repo.git",
		"fork":   "github.com:example-fork/example-repo.git",
	} {
		if _, err := r.c.PRComment(context.Background(), r.sess, PRCommentInput{RepoPath: "/workspace", Remote: remote, Number: 3, Body: "hi"}); err != nil {
			t.Fatal(err)
		}
		var a hostproto.PRCommentArgs
		if err := json.Unmarshal(r.lastCall().Args, &a); err != nil || a.RepoURL != want {
			t.Fatalf("%s: url = %q err=%v", remote, a.RepoURL, err)
		}
		if strings.Contains(string(r.lastCall().Args), "s3cret") {
			t.Fatalf("%s: secret sent", remote)
		}
	}
}
