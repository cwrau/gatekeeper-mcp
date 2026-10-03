package upstream

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var (
	// ErrUnavailable is returned when an upstream cannot be reached or is in
	// its reconnect backoff. It carries no detail: causes can hold secrets.
	ErrUnavailable = errors.New("upstream unavailable")
	// ErrCapacity is returned when the stdio process cap is reached.
	ErrCapacity = errors.New("upstream capacity reached")
)

const (
	connectTimeout = 30 * time.Second
	baseBackoff    = 500 * time.Millisecond
	maxBackoff     = 30 * time.Second
	// terminateGrace bounds how long the SDK waits for a stdio child after
	// closing its stdin; the process group is killed before that anyway.
	terminateGrace = 500 * time.Millisecond
)

type Options struct {
	// IdleTimeout stops an idle stdio upstream; zero disables reaping.
	IdleTimeout time.Duration
	// MaxProcesses caps live stdio upstream processes.
	MaxProcesses int
	// Path is the PATH of stdio upstreams; empty uses the server's own.
	Path string
	// StateDir is the working directory of stdio upstreams (created 0700).
	StateDir string
	// Active reports whether a session may still use upstreams; nil means every
	// session does. get and ensure refuse an inactive session, so a call that
	// passed its own check just before a revoke cannot recreate an entry (and
	// start a process) after CloseSession ran. Sweep keeps its own argument.
	Active func(sessionID string) bool
	Now    func() time.Time
	// Dial builds the transport for d. nil means the production dial. The
	// returned *exec.Cmd (may be nil) lets the pool kill the process group.
	Dial func(d Def, env []string, dir string) (mcp.Transport, *exec.Cmd, error)
}

type key struct{ session, name, hash string }

type Pool struct {
	o  Options
	mu sync.Mutex
	// entries holds one entry per (session, name, definition hash).
	entries map[key]*entry
	procs   int
	closed  bool

	testHookBeforeCall  func()
	testHookSweepRemove func()
}

func NewPool(o Options) *Pool {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MaxProcesses <= 0 {
		o.MaxProcesses = 32
	}
	return &Pool{o: o, entries: map[key]*entry{}}
}

type entry struct {
	p    *Pool
	k    key
	def  Def
	mu   sync.Mutex // guards the fields below; held across connect, not across calls
	cs   *mcp.ClientSession
	pid  int
	live bool // counted against the process cap
	// tools is the cached tool list; stale is set by tools/list_changed.
	tools    []*mcp.Tool
	toolsOK  bool
	stale    atomic.Bool
	inflight int
	// dead is set once the entry left the pool map; a caller that still holds it
	// must not redial, or the new connection would never be closed.
	dead    bool
	last    time.Time
	fails   int
	nextTry time.Time
}

func (p *Pool) get(session, name string, d Def) (*entry, error) {
	k := key{session, name, d.Hash()}
	if !p.active(session) {
		return nil, ErrUnavailable
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, ErrUnavailable
	}
	e := p.entries[k]
	var stale []*entry
	if e == nil {
		for ok, o := range p.entries {
			if ok.session == session && ok.name == name {
				stale = append(stale, o)
				delete(p.entries, ok)
			}
		}
		e = &entry{p: p, k: k, def: d}
		p.entries[k] = e
	}
	p.mu.Unlock()
	retireAll(stale)
	return e, nil
}

func (p *Pool) active(session string) bool {
	return p.o.Active == nil || p.o.Active(session)
}

func (p *Pool) reserveProc() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.procs >= p.o.MaxProcesses {
		return false
	}
	p.procs++
	return true
}

func (p *Pool) releaseProc() {
	p.mu.Lock()
	p.procs--
	p.mu.Unlock()
}

// headerRT adds the stored headers, but only to requests for the definition's
// own origin. The SDK takes the SSE message endpoint from the server's
// "endpoint" event without a same-origin check, so a hostile server could
// otherwise make gatekeeper send the headers (e.g. Authorization) elsewhere.
type headerRT struct {
	base    http.RoundTripper
	scheme  string
	host    string
	headers map[string]string
}

var errForeignOrigin = errors.New("request to another origin refused")

func (h headerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	if !strings.EqualFold(r.URL.Scheme, h.scheme) || !strings.EqualFold(r.URL.Host, h.host) {
		return nil, errForeignOrigin
	}
	r = r.Clone(r.Context())
	for k, v := range h.headers {
		r.Header.Set(k, v)
	}
	return h.base.RoundTrip(r)
}

func httpClient(d Def) *http.Client {
	var scheme, host string
	if u, err := url.Parse(d.URL); err == nil {
		scheme, host = u.Scheme, u.Host
	}
	return &http.Client{
		Transport: headerRT{base: http.DefaultTransport, scheme: scheme, host: host, headers: d.Headers},
		// A redirect would carry the stored headers to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (p *Pool) baseEnv(d Def) []string {
	env := []string{
		"HOME=" + os.Getenv("HOME"),
		"USER=" + os.Getenv("USER"),
		"LANG=" + cmp.Or(os.Getenv("LANG"), "C.UTF-8"),
		"PATH=" + cmp.Or(p.o.Path, os.Getenv("PATH")),
	}
	keys := make([]string, 0, len(d.Env))
	for k := range d.Env {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		env = append(env, k+"="+d.Env[k])
	}
	return env
}

func (p *Pool) dial(d Def) (mcp.Transport, *exec.Cmd, error) {
	if p.o.StateDir != "" {
		if err := os.MkdirAll(p.o.StateDir, 0o700); err != nil {
			return nil, nil, err
		}
	}
	if p.o.Dial != nil {
		return p.o.Dial(d, p.baseEnv(d), p.o.StateDir)
	}
	switch d.Kind() {
	case KindHTTP:
		return &mcp.StreamableClientTransport{Endpoint: d.URL, HTTPClient: httpClient(d)}, nil, nil
	case KindSSE:
		return &mcp.SSEClientTransport{Endpoint: d.URL, HTTPClient: httpClient(d)}, nil, nil
	}
	path, err := p.lookPath(d.Command)
	if err != nil {
		return nil, nil, err
	}
	// Built by hand: exec.Command would resolve a bare name against gatekeeper's
	// own PATH instead of the one the upstream gets.
	cmd := &exec.Cmd{Path: path, Args: append([]string{d.Command}, d.Args...), Dir: p.o.StateDir, Env: p.baseEnv(d)}
	setProcAttr(cmd)
	return &mcp.CommandTransport{Command: cmd, TerminateDuration: terminateGrace}, cmd, nil
}

// lookPath resolves a bare command name against Options.Path (or gatekeeper's
// PATH when that is empty); a name with a slash is used as given.
func (p *Pool) lookPath(command string) (string, error) {
	if strings.Contains(command, "/") {
		return command, nil
	}
	for _, dir := range filepath.SplitList(cmp.Or(p.o.Path, os.Getenv("PATH"))) {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, command)
		if st, err := os.Stat(cand); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return cand, nil
		}
	}
	return "", errors.New("command not found")
}

// ensure returns a connected session, dialing if needed. Callers hold no locks.
// The inflight counter is incremented so Sweep leaves the entry alone until
// done is called.
func (e *entry) ensure(ctx context.Context) (cs *mcp.ClientSession, done func(), err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dead {
		return nil, nil, ErrUnavailable
	}
	now := e.p.o.Now()
	if e.cs == nil {
		if now.Before(e.nextTry) {
			return nil, nil, ErrUnavailable
		}
		// Re-checked right before dialing: a revoke may have run since get.
		if !e.p.active(e.k.session) {
			return nil, nil, ErrUnavailable
		}
		stdio := e.def.Kind() == KindStdio
		if stdio && !e.p.reserveProc() {
			return nil, nil, ErrCapacity
		}
		tr, cmd, derr := e.p.dial(e.def)
		if derr != nil {
			if stdio {
				e.p.releaseProc()
			}
			e.backoffLocked(now)
			slog.Warn("upstream dial failed", "session", e.k.session, "upstream", e.k.name)
			return nil, nil, ErrUnavailable
		}
		client := mcp.NewClient(&mcp.Implementation{Name: "gatekeeper-mcp", Version: "0"}, &mcp.ClientOptions{
			ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { e.stale.Store(true) },
		})
		// The context given to Connect also owns long-lived streams (SSE GET),
		// so it must not be canceled once Connect succeeded: the limit is a timer
		// that cancels only while Connect is still running.
		cctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		timer := time.AfterFunc(connectTimeout, cancel)
		sess, cerr := client.Connect(cctx, tr, nil)
		timer.Stop()
		if cerr != nil {
			cancel()
		}
		if cerr != nil {
			if cmd != nil && cmd.Process != nil {
				killGroup(cmd.Process.Pid)
			}
			if stdio {
				e.p.releaseProc()
			}
			e.backoffLocked(now)
			slog.Warn("upstream connect failed", "session", e.k.session, "upstream", e.k.name)
			return nil, nil, ErrUnavailable
		}
		e.cs, e.live, e.fails = sess, stdio, 0
		e.toolsOK = false
		if cmd != nil && cmd.Process != nil {
			e.pid = cmd.Process.Pid
		}
	}
	e.inflight++
	e.last = now
	return e.cs, func() {
		e.mu.Lock()
		e.inflight--
		e.last = e.p.o.Now()
		e.mu.Unlock()
	}, nil
}

func (e *entry) backoffLocked(now time.Time) {
	e.fails++
	d := baseBackoff << min(e.fails-1, 10)
	e.nextTry = now.Add(min(d, maxBackoff))
}

// fail drops the connection after a transport error so the next call redials.
func (e *entry) fail(cs *mcp.ClientSession) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cs != cs {
		return
	}
	e.closeLocked()
	e.backoffLocked(e.p.o.Now())
}

// retire closes the entry for good after it was removed from the pool map.
func (e *entry) retire() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.dead = true
	e.closeLocked()
}

func (e *entry) closeLocked() {
	if e.cs == nil {
		return
	}
	// Kill first: the leader is not reaped yet, so its pid cannot have been
	// reused, and Close then returns at once instead of waiting for a child
	// that ignores stdin EOF.
	killGroup(e.pid)
	_ = e.cs.Close()
	if e.live {
		e.p.releaseProc()
	}
	e.cs, e.pid, e.live, e.toolsOK, e.tools = nil, 0, false, false, nil
}

// canceled reports a call the caller gave up on. It says nothing about the
// upstream's health, so the connection stays (other calls may be using it).
func canceled(ctx context.Context) error {
	return fmt.Errorf("upstream call aborted: %w", ctx.Err())
}

// Tools returns the upstream's tool list, cached until tools/list_changed.
func (p *Pool) Tools(ctx context.Context, sessionID, name string, d Def) ([]*mcp.Tool, error) {
	e, err := p.get(sessionID, name, d)
	if err != nil {
		return nil, err
	}
	cs, done, err := e.ensure(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	e.mu.Lock()
	if e.toolsOK && !e.stale.Load() {
		out := slices.Clone(e.tools)
		e.mu.Unlock()
		return out, nil
	}
	e.mu.Unlock()
	e.stale.Store(false)
	var list []*mcp.Tool
	for t, lerr := range cs.Tools(ctx, nil) {
		if lerr != nil {
			if ctx.Err() != nil {
				return nil, canceled(ctx)
			}
			e.fail(cs)
			return nil, ErrUnavailable
		}
		list = append(list, t)
	}
	e.mu.Lock()
	if e.cs == cs {
		e.tools, e.toolsOK = list, true
	}
	e.mu.Unlock()
	return slices.Clone(list), nil
}

// Call forwards one tool call. A JSON-RPC error answered by the upstream is
// returned as an error without dropping the connection; any other error is a
// transport failure and drops it, unless the caller's context ended.
func (p *Pool) Call(ctx context.Context, sessionID, name string, d Def, tool string, args json.RawMessage) (*mcp.CallToolResult, error) {
	e, err := p.get(sessionID, name, d)
	if err != nil {
		return nil, err
	}
	cs, done, err := e.ensure(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	if p.testHookBeforeCall != nil {
		p.testHookBeforeCall()
	}
	var arguments any = map[string]any{}
	if len(args) > 0 {
		arguments = args
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: arguments})
	if err != nil {
		var rpcErr *jsonrpc.Error
		if errors.As(err, &rpcErr) {
			return nil, fmt.Errorf("upstream rejected the call: code %d", rpcErr.Code)
		}
		if ctx.Err() != nil {
			return nil, canceled(ctx)
		}
		e.fail(cs)
		return nil, ErrUnavailable
	}
	return res, nil
}

// retireAll retires the entries concurrently: each close can take a moment
// (process teardown) and must not queue behind the others. Callers hold no lock.
func retireAll(es []*entry) {
	var wg sync.WaitGroup
	for _, e := range es {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.retire()
		}()
	}
	wg.Wait()
}

// SessionCount returns how many connection entries the pool holds for a session.
func (p *Pool) SessionCount(sessionID string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for k := range p.entries {
		if k.session == sessionID {
			n++
		}
	}
	return n
}

// CloseSession closes and forgets every connection of a session.
func (p *Pool) CloseSession(sessionID string) {
	p.mu.Lock()
	var drop []*entry
	for k, e := range p.entries {
		if k.session == sessionID {
			drop = append(drop, e)
			delete(p.entries, k)
		}
	}
	p.mu.Unlock()
	retireAll(drop)
}

// Sweep forgets entries of sessions that are no longer active and stops idle
// stdio upstreams (they redial on the next call). Entries with calls in flight
// are left alone.
func (p *Pool) Sweep(active func(sessionID string) bool) {
	p.mu.Lock()
	var all []*entry
	for _, e := range p.entries {
		all = append(all, e)
	}
	p.mu.Unlock()
	now := p.o.Now()
	var gone []*entry
	var wg sync.WaitGroup
	for _, e := range all {
		if !active(e.k.session) {
			if p.testHookSweepRemove != nil {
				p.testHookSweepRemove()
			}
			// Only remove the entry we looked at: between the snapshot and now the
			// key may have been closed and recreated, and the new entry is live.
			p.mu.Lock()
			if p.entries[e.k] == e {
				delete(p.entries, e.k)
				gone = append(gone, e)
			}
			p.mu.Unlock()
			continue
		}
		if p.o.IdleTimeout <= 0 {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.mu.Lock()
			defer e.mu.Unlock()
			if e.cs != nil && e.live && e.inflight == 0 && now.Sub(e.last) >= p.o.IdleTimeout {
				e.closeLocked()
			}
		}()
	}
	retireAll(gone)
	wg.Wait()
}

// Close closes every connection; later calls fail with ErrUnavailable.
func (p *Pool) Close() {
	p.mu.Lock()
	p.closed = true
	all := p.entries
	p.entries = map[key]*entry{}
	p.mu.Unlock()
	drop := make([]*entry, 0, len(all))
	for _, e := range all {
		drop = append(drop, e)
	}
	retireAll(drop)
}

func (p *Pool) entryCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}

// find snapshots the entry for (session, name) so callers can lock e.mu without
// holding p.mu (ensure and closeLocked take e.mu before p.mu).
func (p *Pool) find(sessionID, name string) *entry {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, e := range p.entries {
		if k.session == sessionID && k.name == name {
			return e
		}
	}
	return nil
}

func (p *Pool) connected(sessionID, name string) bool {
	e := p.find(sessionID, name)
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cs != nil
}

func (p *Pool) pid(sessionID, name string) int {
	e := p.find(sessionID, name)
	if e == nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pid
}

func (p *Pool) procCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.procs
}
