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
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

const cardDedupKey = "card"

type Raiser interface {
	Raise(actions.Request) (actions.Action, bool, error)
	Lookup(id string) (actions.Action, bool)
}

type Guard struct {
	Handles *pinunlock.Handles
	Actions Raiser
	Helper  func() string

	mu   sync.Mutex
	last string
}

type Run struct {
	g   *Guard
	run *pinunlock.Run
}

func (g *Guard) Begin() (*Run, error) {
	if g == nil || g.Handles == nil {
		return &Run{}, nil
	}
	r, err := g.Handles.Begin()
	if err != nil {
		return nil, err
	}
	return &Run{g: g, run: r}, nil
}

func (r *Run) End() {
	if r.run != nil {
		r.run.End()
	}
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
