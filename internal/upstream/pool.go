package upstream

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"slices"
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
	Now      func() time.Time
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

	testHookBeforeCall func()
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
	for _, s := range stale {
		s.retire()
	}
	return e, nil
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

type headerRT struct {
	base    http.RoundTripper
	headers map[string]string
}

func (h headerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range h.headers {
		r.Header.Set(k, v)
	}
	return h.base.RoundTrip(r)
}

func httpClient(headers map[string]string) *http.Client {
	return &http.Client{
		Transport: headerRT{base: http.DefaultTransport, headers: headers},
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
		return &mcp.StreamableClientTransport{Endpoint: d.URL, HTTPClient: httpClient(d.Headers)}, nil, nil
	case KindSSE:
		return &mcp.SSEClientTransport{Endpoint: d.URL, HTTPClient: httpClient(d.Headers)}, nil, nil
	}
	cmd := exec.Command(d.Command, d.Args...)
	cmd.Dir = p.o.StateDir
	cmd.Env = p.baseEnv(d)
	setProcAttr(cmd)
	return &mcp.CommandTransport{Command: cmd}, cmd, nil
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
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), connectTimeout)
		sess, cerr := client.Connect(cctx, tr, nil)
		cancel()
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
	_ = e.cs.Close()
	killGroup(e.pid)
	if e.live {
		e.p.releaseProc()
	}
	e.cs, e.pid, e.live, e.toolsOK, e.tools = nil, 0, false, false, nil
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
// transport failure and drops it.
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
		e.fail(cs)
		return nil, ErrUnavailable
	}
	return res, nil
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
	for _, e := range drop {
		e.retire()
	}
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
	for _, e := range all {
		if !active(e.k.session) {
			p.mu.Lock()
			delete(p.entries, e.k)
			p.mu.Unlock()
			e.retire()
			continue
		}
		if p.o.IdleTimeout <= 0 {
			continue
		}
		e.mu.Lock()
		if e.cs != nil && e.live && e.inflight == 0 && now.Sub(e.last) >= p.o.IdleTimeout {
			e.closeLocked()
		}
		e.mu.Unlock()
	}
}

// Close closes every connection; later calls fail with ErrUnavailable.
func (p *Pool) Close() {
	p.mu.Lock()
	p.closed = true
	all := p.entries
	p.entries = map[key]*entry{}
	p.mu.Unlock()
	for _, e := range all {
		e.retire()
	}
}

func (p *Pool) entryCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}

func (p *Pool) connected(sessionID, name string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, e := range p.entries {
		if k.session == sessionID && k.name == name {
			e.mu.Lock()
			c := e.cs != nil
			e.mu.Unlock()
			return c
		}
	}
	return false
}

func (p *Pool) pid(sessionID, name string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, e := range p.entries {
		if k.session == sessionID && k.name == name {
			e.mu.Lock()
			pid := e.pid
			e.mu.Unlock()
			return pid
		}
	}
	return 0
}
