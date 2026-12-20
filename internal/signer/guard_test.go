package signer

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

type call struct {
	env  []string
	args []string
}

type fakeGit struct {
	calls  []call
	config map[string]string
	fail   map[string]int
}

func (f *fakeGit) Run(_ context.Context, _ string, env []string, _ string, args ...string) (gitexec.Result, error) {
	f.calls = append(f.calls, call{env: env, args: args})
	if i := slices.Index(args, "config"); i >= 0 && len(args) > i+2 && args[i+1] == "--get" {
		key := args[i+2]
		if code, ok := f.fail[key]; ok {
			return gitexec.Result{ExitCode: code}, nil
		}
		if v, ok := f.config[key]; ok {
			return gitexec.Result{Stdout: v + "\n"}, nil
		}
		return gitexec.Result{ExitCode: 1}, nil
	}
	return gitexec.Result{}, nil
}

type fakeRaiser struct {
	reqs []actions.Request
	open map[string]actions.Action
	err  error
	n    int
}

func (f *fakeRaiser) Raise(req actions.Request) (actions.Action, bool, error) {
	if f.err != nil {
		return actions.Action{}, false, f.err
	}
	f.reqs = append(f.reqs, req)
	f.n++
	a := actions.Action{ID: strings.Repeat("a", f.n), Kind: req.Kind, Summary: string(req.Kind) + " summary"}
	if f.open == nil {
		f.open = map[string]actions.Action{}
	}
	f.open[a.ID] = a
	return a, true, nil
}

func (f *fakeRaiser) Lookup(id string) (actions.Action, bool) {
	a, ok := f.open[id]
	return a, ok
}

func newGuard() (*Guard, *pinunlock.Handles, *fakeRaiser) {
	h := pinunlock.NewHandles()
	r := &fakeRaiser{}
	return &Guard{Handles: h, Actions: r, Helper: func() string { return "/opt/gk/" + HelperName }}, h, r
}

var signArgs = []string{"-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0", "commit", "--no-verify", "-S", "-m", "msg"}

func TestRunnerAddsTheHandleToEveryCall(t *testing.T) {
	g, _, _ := newGuard()
	run, err := g.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer run.End()
	f := &fakeGit{}
	_, _ = run.Runner(f).Run(context.Background(), "/w", []string{"PATH=/usr/bin"}, "git", "rev-parse", "HEAD")
	if len(f.calls) != 1 || !slices.Contains(f.calls[0].env, run.run.Env()) || !slices.Equal(f.calls[0].args, []string{"rev-parse", "HEAD"}) {
		t.Fatalf("calls %+v", f.calls)
	}
}

func TestRunnerWrapsGPGForOpenPGPSigning(t *testing.T) {
	for name, tc := range map[string]struct {
		config map[string]string
		want   string
	}{
		"default":         {nil, "gpg"},
		"gpg.program":     {map[string]string{"gpg.program": "/usr/bin/gpg2"}, "/usr/bin/gpg2"},
		"openpgp program": {map[string]string{"gpg.program": "gpg2", "gpg.openpgp.program": "/opt/gpg"}, "/opt/gpg"},
		"helper is set":   {map[string]string{"gpg.program": "/home/me/.local/bin/" + HelperName}, "gpg"},
		"format openpgp":  {map[string]string{"gpg.format": "openpgp"}, "gpg"},
	} {
		g, _, _ := newGuard()
		run, _ := g.Begin()
		f := &fakeGit{config: tc.config}
		_, _ = run.Runner(f).Run(context.Background(), "/w", nil, "git", signArgs...)
		last := f.calls[len(f.calls)-1]
		want := append([]string{"-c", "gpg.openpgp.program=/opt/gk/" + HelperName}, signArgs...)
		if !slices.Equal(last.args, want) || !slices.Contains(last.env, ProgramEnv+"="+tc.want) {
			t.Errorf("%s: last call %+v", name, last)
		}
		for _, c := range f.calls[:len(f.calls)-1] {
			if !slices.Equal(c.args[:4], signArgs[:4]) || c.args[4] != "config" {
				t.Errorf("%s: config query without the global options: %v", name, c.args)
			}
		}
		run.End()
	}
}

func TestRunnerLeavesOtherSigningAlone(t *testing.T) {
	for name, tc := range map[string]struct {
		args   []string
		config map[string]string
		fail   map[string]int
		helper string
	}{
		"ssh format":     {signArgs, map[string]string{"gpg.format": "ssh"}, nil, "/h"},
		"x509 format":    {signArgs, map[string]string{"gpg.format": "x509"}, nil, "/h"},
		"config broken":  {signArgs, nil, map[string]int{"gpg.format": 128}, "/h"},
		"no -S":          {[]string{"commit", "--no-gpg-sign", "-m", "x"}, nil, nil, "/h"},
		"not commit":     {[]string{"log", "-S", "x"}, nil, nil, "/h"},
		"no helper":      {signArgs, nil, nil, ""},
		"-S in message":  {[]string{"commit", "--no-gpg-sign", "-m", "-S"}, nil, nil, "/h"},
		"-S before verb": {[]string{"-S", "status"}, nil, nil, "/h"},
	} {
		g, _, _ := newGuard()
		g.Helper = func() string { return tc.helper }
		run, _ := g.Begin()
		f := &fakeGit{config: tc.config, fail: tc.fail}
		_, _ = run.Runner(f).Run(context.Background(), "/w", nil, "git", tc.args...)
		last := f.calls[len(f.calls)-1]
		if !slices.Equal(last.args, tc.args) || slices.ContainsFunc(last.env, func(s string) bool { return strings.HasPrefix(s, ProgramEnv+"=") }) {
			t.Errorf("%s: last call %+v", name, last)
		}
		run.End()
	}
}

func TestCommitTreeSigningIsWrapped(t *testing.T) {
	if !signs([]string{"-c", "i18n.commitEncoding=UTF-8", "commit-tree", "-S", "-F", "m", "abc"}) {
		t.Fatal("commit-tree -S not recognised")
	}
}

func TestFailedWithoutPromptsIsNotACardProblem(t *testing.T) {
	g, _, r := newGuard()
	run, _ := g.Begin()
	defer run.End()
	if err := run.Failed(); err != nil || len(r.reqs) != 0 {
		t.Fatalf("err %v reqs %v", err, r.reqs)
	}
}

func TestFailedClassifiesWhatTheWrapperSaw(t *testing.T) {
	for name, tc := range map[string]struct {
		events []pinunlock.Event
		want   actions.Kind
	}{
		"pin prompt":       {[]pinunlock.Event{pinunlock.EventGetPIN}, actions.PINNeeded},
		"insert card":      {[]pinunlock.Event{pinunlock.EventConfirm}, actions.CardMissing},
		"card then pin":    {[]pinunlock.Event{pinunlock.EventConfirm, pinunlock.EventGetPIN}, actions.PINNeeded},
		"degraded timeout": {[]pinunlock.Event{pinunlock.EventTimeout}, actions.PINNeeded},
	} {
		g, h, r := newGuard()
		run, _ := g.Begin()
		for _, ev := range tc.events {
			h.Answer(run.run.Handle(), ev, "")
		}
		err := run.Failed()
		var ne *actions.NeededError
		if !errors.As(err, &ne) || ne.Kind != tc.want || len(r.reqs) != 1 || r.reqs[0].DedupKey != cardDedupKey || r.reqs[0].Kind != tc.want {
			t.Errorf("%s: err %v reqs %+v", name, err, r.reqs)
		}
		run.End()
	}
}

func TestKindChangeReplacesTheOpenCardAction(t *testing.T) {
	g, h, r := newGuard()
	raise := func(ev pinunlock.Event) {
		run, _ := g.Begin()
		defer run.End()
		h.Answer(run.run.Handle(), ev, "")
		_ = run.Failed()
	}
	raise(pinunlock.EventGetPIN)
	raise(pinunlock.EventGetPIN)
	raise(pinunlock.EventConfirm)
	if len(r.reqs) != 3 || r.reqs[0].Replace || r.reqs[1].Replace || !r.reqs[2].Replace {
		t.Fatalf("reqs %+v", r.reqs)
	}
}

func TestRaiseFailureStillFailsTheCall(t *testing.T) {
	g, h, r := newGuard()
	r.err = actions.ErrTooMany
	run, _ := g.Begin()
	defer run.End()
	h.Answer(run.run.Handle(), pinunlock.EventGetPIN, "")
	if err := run.Failed(); err == nil || !errors.Is(err, actions.ErrTooMany) {
		t.Fatalf("err %v", err)
	}
}

func TestNilGuardIsANoOp(t *testing.T) {
	var g *Guard
	run, err := g.Begin()
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeGit{}
	if run.Runner(f) != gitexec.Runner(f) || run.Failed() != nil {
		t.Fatal("nil guard changed the run")
	}
	run.End()
}
