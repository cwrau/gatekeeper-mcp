package remoteproxy

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

func stdoutOf(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	var out struct {
		Stdout string `json:"stdout"`
	}
	if err := json.Unmarshal([]byte(textOf(res)), &out); err != nil {
		t.Fatalf("not a tool output: %q", textOf(res))
	}
	return out.Stdout
}

func (s *serverRig) gitRig() *fakeOps {
	s.t.Helper()
	return s.pushRig()
}

func TestServerGitPushAndFetchRelayThroughTheMainGatekeeper(t *testing.T) {
	s := newServerRig(t)
	fo := s.gitRig()
	newTip := strings.Repeat("d", 40)
	s.host.handle = func(cr hostproto.CallRequest) hostproto.CallStatus {
		if cr.Tool == "git_push" {
			return hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{
				Stdout: "pushed", NewTip: newTip, Resigned: []hostproto.ResignedCommit{{Old: tipA, New: newTip, Object: []byte("o")}},
			}}
		}
		return hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{Stdout: "ignored"}}
	}
	cs := s.connect(t)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "git_push", Arguments: map[string]any{
		"repo_path": "/workspace", "remote": "origin", "branch": "feat/x",
	}})
	if err != nil || res.IsError {
		t.Fatalf("res=%v err=%v", res, err)
	}
	if got := stdoutOf(t, res); got != "pushed\nre-signed 1 commit(s)" {
		t.Fatalf("text = %q", got)
	}
	if len(fo.adopts) != 1 {
		t.Fatalf("adopts = %d", len(fo.adopts))
	}
	res, err = cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "git_fetch", Arguments: map[string]any{
		"repo_path": "/workspace", "remote": "origin",
	}})
	if err != nil || res.IsError || stdoutOf(t, res) != "Already up to date." {
		t.Fatalf("res=%v err=%v", res, err)
	}
}

func TestServerGitPushErrorsAreToolErrors(t *testing.T) {
	s := newServerRig(t)
	s.gitRig()
	s.host.statusFor["call"] = []int{530}
	cs := s.connect(t)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "git_push", Arguments: map[string]any{
		"repo_path": "/workspace", "remote": "origin", "branch": "feat/x",
	}})
	if err != nil || !res.IsError || !strings.Contains(textOf(res), "main gatekeeper unreachable, retry later") {
		t.Fatalf("res=%v err=%v", res, err)
	}
}

func TestServerAllowsOnePushPerSessionAtATime(t *testing.T) {
	s := newServerRig(t)
	s.gitRig()
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	s.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		once.Do(func() { close(started) })
		<-release
		return hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{Stdout: "ok"}}
	}
	args := map[string]any{"repo_path": "/workspace", "remote": "origin", "branch": "feat/x"}
	first := make(chan *mcp.CallToolResult, 1)
	go func() {
		res, _ := s.connect(t).CallTool(context.Background(), &mcp.CallToolParams{Name: "git_push", Arguments: args})
		first <- res
	}()
	<-started
	res, err := s.connect(t).CallTool(context.Background(), &mcp.CallToolParams{Name: "git_push", Arguments: args})
	close(release)
	if err != nil || !res.IsError || !strings.Contains(textOf(res), "another push of this session is still in progress") {
		t.Fatalf("res=%v err=%v", res, err)
	}
	if r := <-first; r == nil || r.IsError {
		t.Fatalf("first push = %v", r)
	}
}

func TestServerPushCountsInThePerSessionLimit(t *testing.T) {
	s := newServerRig(t)
	fo := s.gitRig()
	var releases []func()
	for i := 0; i < maxSessionCalls; i++ {
		rel, ok := s.server.limiter.acquire(s.sess.ID)
		if !ok {
			t.Fatal("limiter refused")
		}
		releases = append(releases, rel)
	}
	cs := s.connect(t)
	for name, args := range map[string]map[string]any{
		"git_push":  {"repo_path": "/workspace", "remote": "origin", "branch": "feat/x"},
		"git_fetch": {"repo_path": "/workspace", "remote": "origin"},
	} {
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil || !res.IsError || !strings.Contains(textOf(res), errBusyText) {
			t.Fatalf("%s: res=%v err=%v", name, res, err)
		}
	}
	if fo.bundles != 0 || s.host.count("call") != 0 {
		t.Fatal("work started over the limit")
	}
	for _, rel := range releases {
		rel()
	}
}

func TestServerAllowsOneFetchPerSessionAtATime(t *testing.T) {
	s := newServerRig(t)
	s.gitRig()
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	s.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		once.Do(func() { close(started) })
		<-release
		return hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{Stdout: "ok"}}
	}
	args := map[string]any{"repo_path": "/workspace", "remote": "origin"}
	first := make(chan *mcp.CallToolResult, 1)
	go func() {
		res, _ := s.connect(t).CallTool(context.Background(), &mcp.CallToolParams{Name: "git_fetch", Arguments: args})
		first <- res
	}()
	<-started
	res, err := s.connect(t).CallTool(context.Background(), &mcp.CallToolParams{Name: "git_fetch", Arguments: args})
	close(release)
	if err != nil || !res.IsError || !strings.Contains(textOf(res), "another fetch of this session is still in progress") {
		t.Fatalf("res=%v err=%v", res, err)
	}
	if r := <-first; r == nil || r.IsError {
		t.Fatalf("first fetch = %v", r)
	}
	if res, err := s.connect(t).CallTool(context.Background(), &mcp.CallToolParams{Name: "git_fetch", Arguments: args}); err != nil || res.IsError {
		t.Fatalf("a fetch after the first finished: res=%v err=%v", res, err)
	}
}
