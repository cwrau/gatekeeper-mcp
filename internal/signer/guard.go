package signer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/phonesign"
	"github.com/cwrau/gatekeeper-mcp/internal/pinremote"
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

type PINUnlocker interface {
	Unlock(ctx context.Context, c pinremote.Call) ([]byte, string, error)
	Report(id, state string, used bool, triesAfter int)
}

type Guard struct {
	Handles *pinunlock.Handles
	Actions Raiser
	Helper  func() string
	Phone   Phone
	PIN     PINUnlocker
	Tries   func(ctx context.Context, serial string) (int, error)
	Who     func(pid int) Who
	Now     func() time.Time

	mu    sync.Mutex
	last  string
	quiet map[string]time.Time

	rmu     sync.Mutex
	runs    map[string]*Run
	retries map[string]*retry
}

type retry struct {
	parent *Run
	run    *pinunlock.Run
	id     string
	serial string
}

const (
	triesTimeout = 15 * time.Second
	QuietFor     = time.Hour
	maxQuiet     = 256
)

var errQuiet = errors.New("the card PIN was asked for on the phone within the last hour and not entered")

type RunOptions struct {
	Ctx        phonesign.Context
	Batch      *phonesign.Batch
	Index      int
	QuietGroup string
}

type Who struct {
	Label string
	Group string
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
	unlocking bool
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
	var left []*retry
	for h, rt := range r.g.retries {
		if rt.parent == r {
			left = append(left, rt)
			delete(r.g.retries, h)
		}
	}
	r.g.rmu.Unlock()
	for _, rt := range left {
		used := rt.run.Seen().Handed
		rt.run.End()
		r.g.PIN.Report(rt.id, pinremote.StateFailed, used, -1)
	}
	r.cancel()
	r.run.End()
}

func (g *Guard) Sign(ctx context.Context, handle, key string, payload []byte) pinunlock.SignAnswer {
	g.rmu.Lock()
	r := g.runs[handle]
	g.rmu.Unlock()
	if r == nil {
		return pinunlock.SignAnswer{Fallback: true}
	}
	switch seen := r.run.Seen(); {
	case seen.GetPIN:
		return g.unlock(ctx, r, seen.Serial, key, payload)
	case seen.Confirm:
		return g.phoneSign(ctx, r, key, payload)
	}
	return pinunlock.SignAnswer{Fallback: true}
}

func (g *Guard) unlock(ctx context.Context, r *Run, serial, key string, payload []byte) pinunlock.SignAnswer {
	fallback := pinunlock.SignAnswer{Fallback: true}
	if g.PIN == nil || g.Handles == nil {
		return fallback
	}
	r.mu.Lock()
	if r.unlocking {
		r.mu.Unlock()
		return fallback
	}
	if q := r.opts.QuietGroup; q != "" && g.isQuiet(q) {
		r.mu.Unlock()
		return pinunlock.SignAnswer{Error: errQuiet.Error()}
	}
	r.unlocking = true
	r.mu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(r.ctx, cancel)
	defer stop()
	pin, id, err := g.PIN.Unlock(ctx, pinremote.Call{KeyArg: key, Payload: payload, Serial: serial, Ctx: r.opts.Ctx, Batch: r.opts.Batch, Index: r.opts.Index})
	defer clear(pin)
	if errors.Is(err, pinremote.ErrNotApplicable) {
		r.mu.Lock()
		r.unlocking = false
		r.mu.Unlock()
		slog.Info("the PIN cannot be asked on the phone", "reason", err)
		return pinunlock.SignAnswer{Fallback: true, Note: err.Error()}
	}
	handle := ""
	if err == nil {
		handle, err = g.retry(r, id, pin, serial)
	}
	if err != nil {
		if q := r.opts.QuietGroup; q != "" {
			g.hush(q)
		}
		r.mu.Lock()
		r.phoneErr = err
		r.mu.Unlock()
		slog.Warn("unlocking the card from the phone failed", "error", err)
		return pinunlock.SignAnswer{Error: err.Error()}
	}
	return pinunlock.SignAnswer{Retry: handle}
}

func (g *Guard) triesLeft(serial string) int {
	if g.Tries == nil {
		return -1
	}
	ctx, cancel := context.WithTimeout(context.Background(), triesTimeout)
	defer cancel()
	t, err := g.Tries(ctx, serial)
	if err != nil {
		return -1
	}
	return t
}

func (g *Guard) retry(r *Run, id string, pin []byte, serial string) (string, error) {
	if t := g.triesLeft(serial); t < pinremote.MinTries {
		g.PIN.Report(id, pinremote.StateFailed, false, t)
		return "", fmt.Errorf("the card PIN was not used: the card has %d PIN tries left or they could not be read", t)
	}
	nr, err := g.Handles.Begin()
	if err == nil {
		if err = nr.Offer(pin, serial, pinunlock.MaxPINTTL); err != nil {
			nr.End()
		}
	}
	if err != nil {
		g.PIN.Report(id, pinremote.StateFailed, false, -1)
		return "", fmt.Errorf("handing the PIN to gpg: %w", err)
	}
	g.rmu.Lock()
	defer g.rmu.Unlock()
	if g.runs[r.run.Handle()] != r {
		nr.End()
		g.PIN.Report(id, pinremote.StateFailed, false, -1)
		return "", errors.New("the signing run ended")
	}
	if g.retries == nil {
		g.retries = map[string]*retry{}
	}
	g.retries[nr.Handle()] = &retry{parent: r, run: nr, id: id, serial: serial}
	return nr.Handle(), nil
}

func (g *Guard) Result(handle string, res pinunlock.Result) {
	g.rmu.Lock()
	rt := g.retries[handle]
	delete(g.retries, handle)
	g.rmu.Unlock()
	if rt == nil {
		return
	}
	used := rt.run.Seen().Handed
	rt.run.End()
	state := pinremote.StateFailed
	switch {
	case res.OK:
		state = pinremote.StateUnlocked
	case res.BadPIN:
		state = pinremote.StateWrongPIN
	}
	r := rt.parent
	r.mu.Lock()
	switch state {
	case pinremote.StateUnlocked:
		r.phoneDone = true
		if q := r.opts.QuietGroup; q != "" {
			g.wake(q)
		}
	case pinremote.StateWrongPIN:
		r.phoneErr = errors.New("the card refused the PIN entered on the phone")
	default:
		r.phoneErr = errors.New("gpg failed to sign with the PIN entered on the phone")
	}
	r.mu.Unlock()
	go func() { g.PIN.Report(rt.id, state, used, g.triesLeft(rt.serial)) }()
}

func (g *Guard) phoneSign(ctx context.Context, r *Run, key string, payload []byte) pinunlock.SignAnswer {
	fallback := pinunlock.SignAnswer{Fallback: true}
	if g.Phone == nil {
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
		slog.Info("the signature cannot be made on the phone", "reason", err)
		return fallback
	case err != nil:
		r.phoneErr = err
		slog.Warn("phone signing failed", "error", err)
		return pinunlock.SignAnswer{Error: err.Error()}
	}
	r.phoneDone = true
	what := "commit"
	if _, e, err := phonesign.ParsePayload(payload); err == nil && e.Kind == phonesign.KindTag {
		what = phonesign.KindTag
	}
	slog.Info(what+" signed on the phone", "device", res.Device, "request", res.RequestID)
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

func (g *Guard) Need(kind actions.Kind) error { return g.raise(kind) }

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
		case err == nil && filepath.Base(v) == HelperName:
			return "gpg", true
		case err == nil && v != "":
			return v, true
		case err != nil && !errors.Is(err, errNoValue):
			return "", false
		}
	}
	return "gpg", true
}

func (g *Guard) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func (g *Guard) isQuiet(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	until, ok := g.quiet[key]
	if ok && !g.now().Before(until) {
		delete(g.quiet, key)
		return false
	}
	return ok
}

func (g *Guard) hush(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if g.quiet == nil {
		g.quiet = map[string]time.Time{}
	}
	if len(g.quiet) >= maxQuiet {
		for k, until := range g.quiet {
			if !now.Before(until) {
				delete(g.quiet, k)
			}
		}
	}
	g.quiet[key] = now.Add(QuietFor)
}

func (g *Guard) wake(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.quiet, key)
}

func (g *Guard) Open(pid int) (string, func(), error) {
	var who Who
	if g != nil && g.Who != nil {
		who = g.Who(pid)
	}
	ctx := phonesign.Context{Session: who.Label}
	if cwd, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/cwd"); err == nil {
		ctx.Repo = cwd
	}
	run, err := g.BeginWith(RunOptions{Ctx: ctx, QuietGroup: who.Group})
	if err != nil {
		return "", nil, err
	}
	if run.run == nil {
		return "", nil, errors.New("signing runs are not available")
	}
	return run.run.Handle(), run.End, nil
}
