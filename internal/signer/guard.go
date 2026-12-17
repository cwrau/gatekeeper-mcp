package signer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/phonesign"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

const cardDedupKey = "card"

type Raiser interface {
	Raise(actions.Request) (actions.Action, bool, error)
	Lookup(id string) (actions.Action, bool)
}

type Phone interface {
	Sign(ctx context.Context, c phonesign.Call) (phonesign.Result, error)
}

type Guard struct {
	Handles *pinunlock.Handles
	Actions Raiser
	Helper  func() string
	Phone   Phone

	mu   sync.Mutex
	last string

	rmu  sync.Mutex
	runs map[string]*Run
}

type RunOptions struct {
	Ctx   phonesign.Context
	Batch *phonesign.Batch
	Index int
}

type Run struct {
	g      *Guard
	run    *pinunlock.Run
	opts   RunOptions
	ctx    context.Context
	cancel context.CancelFunc

	mu        sync.Mutex
	phoneErr  error
	phoneDone bool
}

func (g *Guard) Begin() (*Run, error) { return g.BeginWith(RunOptions{}) }

func (g *Guard) BeginWith(o RunOptions) (*Run, error) {
	if g == nil || g.Handles == nil {
		return &Run{}, nil
	}
	r, err := g.Handles.Begin()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	run := &Run{g: g, run: r, opts: o, ctx: ctx, cancel: cancel}
	g.rmu.Lock()
	if g.runs == nil {
		g.runs = map[string]*Run{}
	}
	g.runs[r.Handle()] = run
	g.rmu.Unlock()
	return run, nil
}

func (r *Run) End() {
	if r.run == nil {
		return
	}
	r.g.rmu.Lock()
	delete(r.g.runs, r.run.Handle())
	r.g.rmu.Unlock()
	r.cancel()
	r.run.End()
}

func (g *Guard) Sign(ctx context.Context, handle, key string, payload []byte) pinunlock.SignAnswer {
	fallback := pinunlock.SignAnswer{Fallback: true}
	g.rmu.Lock()
	r := g.runs[handle]
	g.rmu.Unlock()
	if r == nil || g.Phone == nil {
		return fallback
	}
	if seen := r.run.Seen(); !seen.Confirm || seen.GetPIN {
		return fallback
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(r.ctx, cancel)
	defer stop()
	res, err := g.Phone.Sign(ctx, phonesign.Call{KeyArg: key, Payload: payload, Ctx: r.opts.Ctx, Batch: r.opts.Batch, Index: r.opts.Index})
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case errors.Is(err, phonesign.ErrNotApplicable):
		return fallback
	case err != nil:
		r.phoneErr = err
		slog.Warn("phone signing failed", "error", err)
		return pinunlock.SignAnswer{Error: err.Error()}
	}
	r.phoneDone = true
	slog.Info("commit signed on the phone", "device", res.Device, "request", res.RequestID)
	return pinunlock.SignAnswer{Armor: res.Armor, Status: res.Status}
}

func (r *Run) Runner(base gitexec.Runner) gitexec.Runner {
	if r.run == nil {
		return base
	}
	helper := ""
	if r.g.Helper != nil {
		helper = r.g.Helper()
	}
	return &runner{base: base, env: r.run.Env(), helper: helper}
}

func (r *Run) Failed() error {
	if r.run == nil {
		return nil
	}
	r.mu.Lock()
	phoneErr, phoneDone := r.phoneErr, r.phoneDone
	r.mu.Unlock()
	switch {
	case phoneErr != nil:
		return fmt.Errorf("signing on the phone was not completed: %w", phoneErr)
	case phoneDone:
		return nil
	}
	seen := r.run.Seen()
	if !seen.Any() {
		return nil
	}
	kind := actions.PINNeeded
	if seen.Confirm && !seen.GetPIN {
		kind = actions.CardMissing
	}
	return r.g.raise(kind)
}

func (g *Guard) raise(kind actions.Kind) error {
	if g.Actions == nil {
		return &actions.NeededError{Kind: kind, Summary: "the signing key needs the user"}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	replace := false
	if prev, ok := g.Actions.Lookup(g.last); ok && prev.Kind != kind {
		replace = true
	}
	a, _, err := g.Actions.Raise(actions.Request{Kind: kind, DedupKey: cardDedupKey, Replace: replace})
	if err != nil {
		slog.Warn("raising the card action failed", "kind", kind, "error", err)
		return fmt.Errorf("the signing key needs the user, but notifying the user failed: %w", err)
	}
	g.last = a.ID
	return a.Needed()
}

type runner struct {
	base   gitexec.Runner
	env    string
	helper string
}

func (r *runner) Run(ctx context.Context, dir string, env []string, name string, args ...string) (gitexec.Result, error) {
	env = append(slices.Clone(env), r.env)
	if name == "git" && r.helper != "" && signs(args) {
		if prog, ok := r.openpgpProgram(ctx, dir, env, args); ok {
			args = append([]string{"-c", "gpg.openpgp.program=" + r.helper}, args...)
			env = append(env, ProgramEnv+"="+prog)
		}
	}
	return r.base.Run(ctx, dir, env, name, args...)
}

func signs(args []string) bool {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-c":
			i++
		case strings.HasPrefix(a, "-"):
		default:
			return (a == "commit" || a == "commit-tree") && signFlag(args[i+1:])
		}
	}
	return false
}

func signFlag(args []string) bool {
	for _, a := range args {
		switch {
		case a == "-S":
			return true
		case a == "-m", a == "-F", !strings.HasPrefix(a, "-"):
			return false
		}
	}
	return false
}

func globalOptions(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-c" && i+1 < len(args) {
			out = append(out, args[i], args[i+1])
			i++
			continue
		}
		if !strings.HasPrefix(args[i], "-") {
			break
		}
	}
	return out
}

var errNoValue = errors.New("no value")

func (r *runner) config(ctx context.Context, dir string, env, opts []string, key string) (string, error) {
	res, err := r.base.Run(ctx, dir, env, "git", append(slices.Clone(opts), "config", "--get", key)...)
	switch {
	case err != nil:
		return "", err
	case res.ExitCode == 1:
		return "", errNoValue
	case res.ExitCode != 0:
		return "", fmt.Errorf("git config --get %s: exit %d", key, res.ExitCode)
	}
	return strings.TrimSuffix(res.Stdout, "\n"), nil
}

func (r *runner) openpgpProgram(ctx context.Context, dir string, env, args []string) (string, bool) {
	opts := globalOptions(args)
	format, err := r.config(ctx, dir, env, opts, "gpg.format")
	if (err != nil && !errors.Is(err, errNoValue)) || (format != "" && format != "openpgp") {
		return "", false
	}
	for _, key := range []string{"gpg.openpgp.program", "gpg.program"} {
		v, err := r.config(ctx, dir, env, opts, key)
		switch {
		case err == nil && v != "":
			return v, true
		case err != nil && !errors.Is(err, errNoValue):
			return "", false
		}
	}
	return "gpg", true
}
