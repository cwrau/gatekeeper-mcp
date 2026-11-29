package remoteproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

func fetchIn() FetchInput { return FetchInput{RepoPath: "/workspace", Remote: "origin"} }

func (r *rig) fetchArgs() hostproto.FetchArgs {
	r.t.Helper()
	var a hostproto.FetchArgs
	call := r.lastCall()
	if call.Tool != "git_fetch" || json.Unmarshal(call.Args, &a) != nil {
		r.t.Fatalf("call = %+v", call)
	}
	return a
}

func TestFetchWithoutDownloadIsUpToDate(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	fo.haves = []string{tipA, "bogus", tipB, tipA, strings.Repeat("e", 64)}
	r.answer(hostproto.CallOutput{Stdout: "whatever main says"})
	out, err := r.c.Fetch(context.Background(), r.sess, fetchIn())
	if err != nil || out != "Already up to date." {
		t.Fatalf("out=%q err=%v", out, err)
	}
	a := r.fetchArgs()
	common := runGit(t, r.repo, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if a.RepoID != RepoID(resolvedPath(t, common), testHost) || a.RepoURL != "https://github.com/example-org/example-repo.git" ||
		a.Remote != "origin" || a.RepoPath != "/workspace" {
		t.Fatalf("args = %+v", a)
	}
	if len(a.Have) != 2 || a.Have[0] != tipA || a.Have[1] != tipB {
		t.Fatalf("have = %v", a.Have)
	}
	if len(fo.imports) != 0 {
		t.Fatal("imported without a download")
	}
	r.noTempLeft()
}

func TestFetchDownloadsAndImports(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	r.c.Link.(*Client).ChunkSize = 10
	data := bytes.Repeat([]byte("0123456789abc"), 4)
	info := r.host.serveDownload(data, 10)
	r.answer(hostproto.CallOutput{Stdout: "From example\n * [new branch] main -> origin/main", Download: &info})
	out, err := r.c.Fetch(context.Background(), r.sess, fetchIn())
	if err != nil {
		t.Fatal(err)
	}
	if out != "From example\n * [new branch] main -> origin/main" {
		t.Fatalf("out = %q", out)
	}
	if len(fo.imports) != 1 || fo.imports[0] != "origin" || !bytes.Equal(fo.importData[0], data) || fo.importMode[0] != 0o600 {
		t.Fatalf("imports=%v mode=%v", fo.imports, fo.importMode)
	}
	r.noTempLeft()
}

func TestFetchWithAnEmptyStdoutStillReportsSuccess(t *testing.T) {
	r := newRig(t)
	r.pushRig()
	info := r.host.serveDownload([]byte("PACK"), 0)
	r.answer(hostproto.CallOutput{Download: &info})
	out, err := r.c.Fetch(context.Background(), r.sess, fetchIn())
	if err != nil || out == "" || strings.Contains(out, r.repo) {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

func TestFetchRefusesHostileDownloadsAndLeavesTheRepoAlone(t *testing.T) {
	cases := map[string]func(r *rig, info *hostproto.DownloadInfo){
		"wrong digest": func(r *rig, i *hostproto.DownloadInfo) { i.SHA256 = strings.Repeat("0", 64) },
		"oversized chunk": func(r *rig, i *hostproto.DownloadInfo) {
			r.host.dlMangle = func(n int, p []byte) []byte { return append(bytes.Clone(p), 'x') }
		},
		"size over cap":   func(r *rig, i *hostproto.DownloadInfo) { i.Size = 1 << 40; i.Chunks = 1 },
		"too many chunks": func(r *rig, i *hostproto.DownloadInfo) { i.Chunks = 1 << 20 },
		"bad id":          func(r *rig, i *hostproto.DownloadInfo) { i.ID = "../../x" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			fo := r.pushRig()
			info := r.host.serveDownload(bytes.Repeat([]byte("z"), 64), 0)
			mut(r, &info)
			r.answer(hostproto.CallOutput{Stdout: "x", Download: &info})
			if _, err := r.c.Fetch(context.Background(), r.sess, fetchIn()); err == nil {
				t.Fatal("hostile download accepted")
			}
			if len(fo.imports) != 0 {
				t.Fatal("hostile bundle reached the import")
			}
			r.noTempLeft()
		})
	}
}

func TestFetchImportFailureIsFixedAndScrubbed(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	fo.importErr = errors.New("fsck: bad object in " + r.repo)
	info := r.host.serveDownload([]byte("PACK"), 0)
	r.answer(hostproto.CallOutput{Stdout: "x", Download: &info})
	_, err := r.c.Fetch(context.Background(), r.sess, fetchIn())
	if err == nil || strings.Contains(err.Error(), r.repo) || !strings.Contains(err.Error(), "could not be imported") {
		t.Fatalf("err = %v", err)
	}
	r.noTempLeft()
}

func TestFetchValidatesInputBeforeAnyRequest(t *testing.T) {
	for name, in := range map[string]FetchInput{
		"bad remote":     {RepoPath: "/workspace", Remote: "a b"},
		"unknown remote": {RepoPath: "/workspace", Remote: "nope"},
		"empty remote":   {RepoPath: "/workspace"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.pushRig()
			if _, err := r.c.Fetch(context.Background(), r.sess, in); err == nil || r.host.count("call") != 0 {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestFetchUnreachableIsFixedAndFailureRelayed(t *testing.T) {
	r := newRig(t)
	r.pushRig()
	r.host.statusFor["call"] = []int{530}
	if _, err := r.c.Fetch(context.Background(), r.sess, fetchIn()); err == nil || err.Error() != "main gatekeeper unreachable, retry later" {
		t.Fatalf("err = %v", err)
	}
	r.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		return hostproto.CallStatus{State: hostproto.StateFailed, Error: "denied by policy"}
	}
	if _, err := r.c.Fetch(context.Background(), r.sess, fetchIn()); err == nil || err.Error() != "main gatekeeper: denied by policy" {
		t.Fatalf("err = %v", err)
	}
}
