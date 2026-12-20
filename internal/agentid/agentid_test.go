package agentid

import (
	"os"
	"testing"
)

const (
	base = "0::/user.slice/user-1000.slice/user@1000.service/"
	id   = "0123456789abcdef"
)

func TestSession(t *testing.T) {
	for in, want := range map[string]string{
		base + "background.slice/background-aoe.slice/background-aoe-main-" + id + ".slice/aoe-session-" + id + "-x-1.scope\n": id,
		base + "background.slice/background-aoe-main-" + id + ".slice/agent-" + id + "-go-ci.service\n":                        id,
		base + "agent.slice/agent-" + id + "-go-ci.service\n":                                                                  id,
		base + "agent.slice/agent-" + id + "-go-ci.service/sub\n":                                                              id,
		base + "app.slice/agent-ui.service\n":                                                                                  "",
		base + "app.slice/github-mcp.service\n":                                                                                "",
		base + "app.slice/app-terminal.scope\n":                                                                                "",
		base + "app.slice/agent-0123.service\n":                                                                                "",
		"1:name=systemd:/background-aoe-main-" + id + ".slice\n" + base + "app.slice/app-terminal.scope\n":                     "",
		"": "",
	} {
		if got := Session(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestIs(t *testing.T) {
	session := base + "background.slice/background-aoe-main-" + id + ".slice/aoe-session-" + id + "-x.scope\n"
	own := base + "app.slice/app-terminal.scope\n"
	for name, c := range map[string]struct {
		env    []string
		cgroup string
		want   bool
	}{
		"own terminal":         {[]string{"DISPLAY=:0"}, own, false},
		"nothing known":        {nil, "", false},
		"session cgroup only":  {nil, session, true},
		"job variable":         {[]string{"AOE_SESSION_ID=" + id}, own, true},
		"session variable":     {[]string{"AOE_ARTIFACT_DIR=/x"}, "", true},
		"claude outside aoe":   {[]string{"CLAUDECODE=1"}, own, true},
		"empty marker":         {[]string{"CLAUDECODE="}, own, false},
		"forced on":            {[]string{Env + "=1"}, own, true},
		"forced off":           {[]string{Env + "=0", "CLAUDECODE=1"}, session, false},
		"unknown forced value": {[]string{Env + "=maybe"}, session, true},
	} {
		if got := Is(c.env, c.cgroup); got != c.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestProcessReadsTheLiveProcess(t *testing.T) {
	env, cgroup := Process(os.Getpid())
	if len(env) == 0 || cgroup == "" {
		t.Skip("no /proc")
	}
	if env, cgroup := Process(-1); env != nil || cgroup != "" {
		t.Fatalf("no such process: %v %q", env, cgroup)
	}
}
