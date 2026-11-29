package remoteproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remotegit"
)

var (
	tipA = strings.Repeat("a", 40)
	tipB = strings.Repeat("b", 40)
	tipC = strings.Repeat("c", 40)
)

type adoptCall struct {
	branch, oldTip, newTip string
	res                    []hostproto.ResignedCommit
}

type fakeOps struct {
	mu         sync.Mutex
	haves      []string
	tip        string
	tipErr     error
	bundle     []byte
	bundleHave []string
	bundleTip  string
	bundleErr  error
	adoptErr   error
	adopts     []adoptCall
	imports    []string
	importData [][]byte
	importMode []os.FileMode
	importErr  error
	bundles    int
	pruned     [][]string
	pruneErr   error
}

func (o *fakeOps) PruneTracking(_ context.Context, _ gitexec.Repo, _ string, keep []string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.pruned = append(o.pruned, keep)
	return o.pruneErr
}

func (o *fakeOps) Haves(context.Context, gitexec.Repo, int) ([]string, error) { return o.haves, nil }

func (o *fakeOps) BundleTip(_ context.Context, _ gitexec.Repo, tip string, have []string, out string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.bundles++
	o.bundleTip, o.bundleHave = tip, have
	if o.bundleErr != nil {
		return o.bundleErr
	}
	return os.WriteFile(out, o.bundle, 0o600)
}

func (o *fakeOps) ReadTip(context.Context, gitexec.Repo, string) (string, error) {
	return o.tip, o.tipErr
}

func (o *fakeOps) AdoptResigned(_ context.Context, _ gitexec.Repo, branch, oldTip string, res []hostproto.ResignedCommit, newTip string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.adopts = append(o.adopts, adoptCall{branch, oldTip, newTip, res})
	return o.adoptErr
}

func (o *fakeOps) ImportFetched(_ context.Context, _ gitexec.Repo, bundlePath, remoteName string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	data, _ := os.ReadFile(bundlePath)
	fi, _ := os.Stat(bundlePath)
	o.imports = append(o.imports, remoteName)
	o.importData = append(o.importData, data)
	o.importMode = append(o.importMode, fi.Mode().Perm())
	return o.importErr
}

func (r *rig) pushRig() *fakeOps {
	r.t.Helper()
	r.prRepo()
	fo := &fakeOps{tip: tipA, bundle: []byte("PACK-bytes")}
	r.c.Ops = fo
	return fo
}

func pushIn() PushInput {
	return PushInput{RepoPath: "/workspace", Remote: "origin", Branch: "feat/x"}
}

func (r *rig) answer(out hostproto.CallOutput) {
	r.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateDone, Output: &out}
	}
}

func (r *rig) pushArgs() hostproto.PushArgs {
	r.t.Helper()
	var a hostproto.PushArgs
	call := r.lastCall()
	if call.Tool != "git_push" || json.Unmarshal(call.Args, &a) != nil {
		r.t.Fatalf("call = %+v", call)
	}
	return a
}

func (r *rig) noTempLeft() {
	r.t.Helper()
	if entries, _ := os.ReadDir(r.c.TempDir); len(entries) != 0 {
		r.t.Fatalf("temp files left behind: %v", entries)
	}
}

func TestPushUploadsTheBundleAndSendsTheVerifiedArguments(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	r.host.tips = []string{tipB, "bogus", strings.Repeat("e", 64)}
	r.answer(hostproto.CallOutput{Stdout: "To example-org/example-repo\n   111..222  feat/x -> feat/x"})
	out, err := r.c.Push(context.Background(), r.sess, pushIn())
	if err != nil {
		t.Fatal(err)
	}
	if out != "To example-org/example-repo\n   111..222  feat/x -> feat/x" {
		t.Fatalf("out = %q", out)
	}
	a := r.pushArgs()
	common := runGit(t, r.repo, "rev-parse", "--path-format=absolute", "--git-common-dir")
	want := hostproto.PushArgs{
		RepoID: RepoID(resolvedPath(t, common), testHost), RepoURL: "https://github.com/example-org/example-repo.git",
		UploadID: testUpload, RepoPath: "/workspace", Remote: "origin", Branch: "feat/x", Tip: tipA,
	}
	if a.RepoID != want.RepoID || a.RepoURL != want.RepoURL || a.UploadID != want.UploadID || a.RepoPath != want.RepoPath ||
		a.Remote != want.Remote || a.Branch != want.Branch || a.Tip != want.Tip || a.Force || len(a.Config) != 0 {
		t.Fatalf("args = %+v", a)
	}
	if !bytes.Equal(r.host.bundle, fo.bundle) || fo.bundleTip != tipA || len(fo.bundleHave) != 1 || fo.bundleHave[0] != tipB {
		t.Fatalf("bundle=%q tip=%s have=%v", r.host.bundle, fo.bundleTip, fo.bundleHave)
	}
	if len(fo.adopts) != 0 {
		t.Fatal("adopted without re-signed commits")
	}
	if r.host.count("call") != 1 || r.host.authFailed != 0 {
		t.Fatalf("calls=%d authFailed=%d", r.host.count("call"), r.host.authFailed)
	}
	r.noTempLeft()
}

func TestPushForwardsTheForceFlag(t *testing.T) {
	r := newRig(t)
	r.pushRig()
	r.answer(hostproto.CallOutput{Stdout: "ok"})
	in := pushIn()
	in.Force = true
	if _, err := r.c.Push(context.Background(), r.sess, in); err != nil {
		t.Fatal(err)
	}
	if !r.pushArgs().Force {
		t.Fatal("force flag not forwarded")
	}
}

func TestPushSkipsTheUploadWhenMainAlreadyHasTheTip(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	r.host.tips = []string{tipA}
	r.answer(hostproto.CallOutput{Stdout: "ok"})
	if _, err := r.c.Push(context.Background(), r.sess, pushIn()); err != nil {
		t.Fatal(err)
	}
	if fo.bundles != 0 || r.host.count("chunk") != 0 || r.host.count("upload-create") != 0 {
		t.Fatalf("bundles=%d chunks=%d", fo.bundles, r.host.count("chunk"))
	}
	if a := r.pushArgs(); a.UploadID != "" || a.Tip != tipA {
		t.Fatalf("args = %+v", a)
	}
}

func TestPushRightAfterACommitSendsNoUploadAndNoUploadID(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	fo.bundleErr = remotegit.ErrNothingToBundle
	r.host.tips = []string{tipB}
	r.answer(hostproto.CallOutput{Stdout: "ok"})
	if _, err := r.c.Push(context.Background(), r.sess, pushIn()); err != nil {
		t.Fatal(err)
	}
	if fo.bundles != 1 || r.host.count("upload-create") != 0 || r.host.count("chunk") != 0 || r.host.count("upload-commit") != 0 {
		t.Fatalf("bundles=%d upload-create=%d chunks=%d", fo.bundles, r.host.count("upload-create"), r.host.count("chunk"))
	}
	if a := r.pushArgs(); a.UploadID != "" || a.Tip != tipA {
		t.Fatalf("args = %+v", a)
	}
	r.noTempLeft()
}

func TestPushShowsMainsTipNotAvailableTextWithoutLooping(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	fo.bundleErr = remotegit.ErrNothingToBundle
	r.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateFailed, Error: "tip is not available: upload it first"}
	}
	_, err := r.c.Push(context.Background(), r.sess, pushIn())
	if err == nil || !strings.Contains(err.Error(), "tip is not available: upload it first") {
		t.Fatalf("err = %v", err)
	}
	if r.host.count("call") != 1 || fo.bundles != 1 || r.host.count("upload-create") != 0 {
		t.Fatalf("calls=%d bundles=%d uploads=%d", r.host.count("call"), fo.bundles, r.host.count("upload-create"))
	}
}

func TestPushAdoptsResignedCommitsAndReportsThem(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	res := []hostproto.ResignedCommit{
		{Old: tipB, New: tipC, Object: []byte("obj1")},
		{Old: tipA, New: strings.Repeat("d", 40), Object: []byte("obj2")},
	}
	newTip := strings.Repeat("d", 40)
	r.answer(hostproto.CallOutput{Stdout: "pushed", NewTip: newTip, Resigned: res})
	out, err := r.c.Push(context.Background(), r.sess, pushIn())
	if err != nil {
		t.Fatal(err)
	}
	if out != "pushed\nre-signed 2 commit(s)" {
		t.Fatalf("out = %q", out)
	}
	if len(fo.adopts) != 1 {
		t.Fatalf("adopts = %d", len(fo.adopts))
	}
	got := fo.adopts[0]
	if got.branch != "feat/x" || got.oldTip != tipA || got.newTip != newTip || len(got.res) != 2 || got.res[1].New != newTip {
		t.Fatalf("adopt = %+v", got)
	}
}

func TestPushBranchMovedNamesTheExactNewTip(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	fo.adoptErr = remotegit.ErrBranchMoved
	newTip := strings.Repeat("d", 40)
	r.answer(hostproto.CallOutput{Stdout: "pushed", NewTip: newTip, Resigned: []hostproto.ResignedCommit{{Old: tipA, New: newTip, Object: []byte("o")}}})
	_, err := r.c.Push(context.Background(), r.sess, pushIn())
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"push happened", "moved", newTip, "rebase"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q lacks %q", err, want)
		}
	}
}

func TestPushRejectedResignedCommitsGiveAFixedMessage(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	fo.adoptErr = errors.New("object 123 has the wrong tree " + r.repo)
	newTip := strings.Repeat("d", 40)
	r.answer(hostproto.CallOutput{NewTip: newTip, Resigned: []hostproto.ResignedCommit{{Old: tipA, New: newTip, Object: []byte("o")}}})
	_, err := r.c.Push(context.Background(), r.sess, pushIn())
	if err == nil || strings.Contains(err.Error(), "wrong tree") || strings.Contains(err.Error(), r.repo) || !strings.Contains(err.Error(), "local branch is unchanged") {
		t.Fatalf("err = %v", err)
	}
}

func TestPushRefusesHostileResultsWithoutTouchingTheRepo(t *testing.T) {
	big := bytes.Repeat([]byte("x"), maxResignedObject+1)
	many := make([]hostproto.ResignedCommit, maxResigned+1)
	for i := range many {
		many[i] = hostproto.ResignedCommit{Old: tipB, New: tipC, Object: []byte("o")}
	}
	one := func(old, nw string, obj []byte) []hostproto.ResignedCommit {
		return []hostproto.ResignedCommit{{Old: old, New: nw, Object: obj}}
	}
	cases := map[string]hostproto.CallOutput{
		"too many entries":         {NewTip: tipC, Resigned: many},
		"oversized object":         {NewTip: tipC, Resigned: one(tipA, tipC, big)},
		"empty object":             {NewTip: tipC, Resigned: one(tipA, tipC, nil)},
		"new tip missing":          {Resigned: one(tipA, tipC, []byte("o"))},
		"new tip not hex":          {NewTip: "zz", Resigned: one(tipA, tipC, []byte("o"))},
		"new tip too long":         {NewTip: strings.Repeat("a", 64), Resigned: one(tipA, tipC, []byte("o"))},
		"old not hex":              {NewTip: tipC, Resigned: one("../x", tipC, []byte("o"))},
		"new not hex":              {NewTip: tipC, Resigned: one(tipA, "HEAD", []byte("o"))},
		"new tip without resigned": {NewTip: tipC},
		"tip not mapped":           {NewTip: tipC, Resigned: one(tipB, tipC, []byte("o"))},
		"tip mapped elsewhere":     {NewTip: tipC, Resigned: one(tipA, tipB, []byte("o"))},
		"duplicate old": {NewTip: tipC, Resigned: []hostproto.ResignedCommit{
			{Old: tipB, New: tipA, Object: []byte("o")}, {Old: tipB, New: tipC, Object: []byte("o")}, {Old: tipA, New: tipC, Object: []byte("o")}}},
		"duplicate new": {NewTip: tipC, Resigned: []hostproto.ResignedCommit{
			{Old: tipB, New: tipC, Object: []byte("o")}, {Old: tipA, New: tipC, Object: []byte("o")}}},
	}
	for name, out := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			fo := r.pushRig()
			r.answer(out)
			_, err := r.c.Push(context.Background(), r.sess, pushIn())
			if err == nil || !strings.Contains(err.Error(), "invalid push result") {
				t.Fatalf("err = %v", err)
			}
			if len(fo.adopts) != 0 {
				t.Fatal("adopt reached with a hostile result")
			}
		})
	}
}

func TestPushAcceptsAnEchoedTipWithoutResigned(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	r.answer(hostproto.CallOutput{Stdout: "ok", NewTip: tipA})
	if out, err := r.c.Push(context.Background(), r.sess, pushIn()); err != nil || out != "ok" || len(fo.adopts) != 0 {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

func TestPushMissingOutputIsAnInvalidResult(t *testing.T) {
	r := newRig(t)
	r.pushRig()
	r.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateDone}
	}
	if _, err := r.c.Push(context.Background(), r.sess, pushIn()); err == nil || !strings.Contains(err.Error(), "invalid push result") {
		t.Fatalf("err = %v", err)
	}
}

func TestPushValidatesInputBeforeAnyRequest(t *testing.T) {
	cases := map[string]PushInput{
		"bad branch":      {RepoPath: "/workspace", Remote: "origin", Branch: "../x"},
		"empty branch":    {RepoPath: "/workspace", Remote: "origin"},
		"option branch":   {RepoPath: "/workspace", Remote: "origin", Branch: "-f"},
		"bad remote":      {RepoPath: "/workspace", Remote: "a b", Branch: "x"},
		"unknown remote":  {RepoPath: "/workspace", Remote: "nope", Branch: "x"},
		"empty remote":    {RepoPath: "/workspace", Branch: "x"},
		"outside mapping": {RepoPath: "/etc", Remote: "origin", Branch: "x"},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			fo := r.pushRig()
			if _, err := r.c.Push(context.Background(), r.sess, in); err == nil {
				t.Fatal("expected an error")
			}
			if fo.bundles != 0 || r.host.count("call") != 0 || r.host.count("have") != 0 {
				t.Fatal("work started for invalid input")
			}
		})
	}
}

func TestPushRejectsAnUnreadableLocalTip(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	fo.tip = "not-a-sha"
	if _, err := r.c.Push(context.Background(), r.sess, pushIn()); err == nil || r.host.count("call") != 0 {
		t.Fatalf("err = %v", err)
	}
	fo.tip = ""
	fo.tipErr = errors.New("no such branch in " + r.repo)
	_, err := r.c.Push(context.Background(), r.sess, pushIn())
	if err == nil || strings.Contains(err.Error(), r.repo) {
		t.Fatalf("err = %v", err)
	}
}

func TestPushCallIsNeverRetriedAndUnreachableIsFixed(t *testing.T) {
	r := newRig(t)
	r.pushRig()
	r.host.statusFor["call"] = []int{530, 530, 530}
	_, err := r.c.Push(context.Background(), r.sess, pushIn())
	if err == nil || err.Error() != "main gatekeeper unreachable, retry later" {
		t.Fatalf("err = %v", err)
	}
	if r.host.count("call") != 1 {
		t.Fatalf("call attempts = %d", r.host.count("call"))
	}
	r.noTempLeft()
}

func TestPushFailureFromMainIsRelayed(t *testing.T) {
	r := newRig(t)
	r.pushRig()
	r.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateFailed, Error: "denied by policy"}
	}
	_, err := r.c.Push(context.Background(), r.sess, pushIn())
	if err == nil || err.Error() != "main gatekeeper: denied by policy" {
		t.Fatalf("err = %v", err)
	}
}

func TestPushOutputIsScrubbed(t *testing.T) {
	r := newRig(t)
	r.pushRig()
	r.answer(hostproto.CallOutput{Stdout: "remote: see " + r.repo + "/x"})
	out, err := r.c.Push(context.Background(), r.sess, pushIn())
	if err != nil || strings.Contains(out, r.repo) {
		t.Fatalf("out=%q err=%v", out, err)
	}
}
