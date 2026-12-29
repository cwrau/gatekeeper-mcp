package upstream

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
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

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var (
	// ErrUnavailable is returned when an upstream cannot be reached or is in
	// its reconnect backoff. It carries no detail: causes can hold secrets.
	ErrUnavailable = errors.New("upstream unavailable")
	// ErrCapacity is returned when the stdio process cap is reached.
	ErrCapacity = errors.New("upstream capacity reached")
	// ErrChanged is returned for a definition the session's set no longer has.
	ErrChanged        = errors.New("upstream changed")
	ErrResultTooLarge = errors.New("result is larger than 4 MiB")
)

const MaxResultBytes = 4 << 20

const (
	connectTimeout = 30 * time.Second
	baseBackoff    = 500 * time.Millisecond
	maxBackoff     = 30 * time.Second
	terminateGrace = 500 * time.Millisecond
)

type Options struct {
	// IdleTimeout stops an idle stdio upstream; zero disables reaping.
	IdleTimeout time.Duration
	// MaxProcesses caps live stdio upstream processes.
	MaxProcesses int
	// Path is the PATH of stdio upstreams; empty uses the server's own.
	Path string
	// StateDir holds one working directory per session, <StateDir>/<session
	// id>, for that session's stdio upstreams: state they write relative to
	// their cwd (memory files, browser profiles, package caches) must not leak
	// between sessions. Both levels are created 0700 on the first dial; a
	// session's directory is removed with CloseSession and when Sweep drops the
	// session. Empty leaves stdio upstreams in gatekeeper's own cwd.
	StateDir string
	// Active reports whether a session may still use upstreams; nil means every
	// session does. get and ensure refuse an inactive session, so a call that
	// passed its own check just before a revoke cannot recreate an entry (and
	// start a process) after CloseSession ran. Sweep keeps its own argument.
	Active     func(sessionID string) bool
	Group      func(sessionID string) (group string, ok bool)
	GroupLimit func(group string) int
	Now        func() time.Time
	ExtraEnv   []string
	// Dial builds the transport for d. nil means the production dial. dir is the
	// session's working directory for a stdio upstream, empty otherwise. The
	// returned *exec.Cmd (may be nil) lets the pool kill the process group.
	Dial          func(d Def, env []string, dir string) (mcp.Transport, *exec.Cmd, error)
	Transport     http.RoundTripper
	OAuth         OAuth
	ToolCache     ToolCache
	ToolWatcher   ToolWatcher
	OnFailing     func(name, class string, done func(delivered bool))
	TokenCommands map[string][]string
	MayUse        func(url, name string) bool
	URLs          map[string]string
}

type key struct{ session, name, hash string }

type Pool struct {
	o  Options
	mu sync.Mutex
	// entries holds one entry per (session, name, definition hash).
	entries map[key]*entry
	procs   int
	closed  bool

	remoteProcs int
	groupProcs  map[string]int

	valid map[string]map[string]string

	health health
	tokens map[string]*tokenSource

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
	return &Pool{o: o, tokens: newTokenSources(o.TokenCommands), entries: map[key]*entry{}, groupProcs: map[string]int{}, valid: map[string]map[string]string{}}
}

// SetValid records the session's current (name, definition hash) set without
// closing anything: from then on get refuses any other definition. RetireExcept
// records it too; calling SetValid first closes the window before the
// (possibly slow, backgrounded) retire runs.
func (p *Pool) SetValid(sessionID string, kept map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.setValidLocked(sessionID, kept)
}

func (p *Pool) setValidLocked(sessionID string, kept map[string]string) {
	p.valid[sessionID] = maps.Clone(kept)
	if p.valid[sessionID] == nil {
		p.valid[sessionID] = map[string]string{}
	}
}

type entry struct {
	p    *Pool
	k    key
	def  Def
	mu   sync.Mutex // guards the fields below; held across connect, not across calls
	cs   *mcp.ClientSession
	g    *sizeGuard
	pid  int
	live bool // counted against the process cap
	grp  string
	// tools is the cached tool list; stale is set by tools/list_changed.
	tools    []*mcp.Tool
	toolsOK  bool
	stale    atomic.Bool
	inflight int
	// dead is set once the entry left the pool map; a caller that still holds it
	// must not redial, or the new connection would never be closed.
	dead        bool
	last        time.Time
	fails       int
	nextTry     time.Time
	auth        authState
	fault       fault
	why         error
	sessionless bool
}

func (p *Pool) get(session, name string, d Def) (*entry, error) {
	k := key{session, name, d.Hash()}
	if !p.active(session) {
		return nil, ErrUnavailable
	}
	resolved := p.Resolve(session, name, d)
	if err := p.checkLoginName(name, resolved); err != nil {
		return nil, err
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, ErrUnavailable
	}
	if v, ok := p.valid[session]; ok && v[name] != k.hash {
		p.mu.Unlock()
		return nil, ErrChanged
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
		e = &entry{p: p, k: k, def: resolved}
		p.entries[k] = e
	}
	p.mu.Unlock()
	retireAll(stale)
	return e, nil
}

func (p *Pool) active(session string) bool {
	return p.o.Active == nil || p.o.Active(session)
}

func (p *Pool) reserveProc(session string) (string, bool) {
	var group string
	if p.o.Group != nil {
		var ok bool
		if group, ok = p.o.Group(session); !ok {
			return "", false
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.procs >= p.o.MaxProcesses {
		return "", false
	}
	if group != "" {
		limit := 0
		if p.o.GroupLimit != nil {
			limit = p.o.GroupLimit(group)
		}
		if p.groupProcs[group] >= limit || p.remoteProcs >= p.o.MaxProcesses-max(1, p.o.MaxProcesses/4) {
			return "", false
		}
		p.groupProcs[group]++
		p.remoteProcs++
	}
	p.procs++
	return group, true
}

func (p *Pool) releaseProc(group string) {
	p.mu.Lock()
	p.procs--
	if group != "" {
		p.remoteProcs--
		if p.groupProcs[group]--; p.groupProcs[group] <= 0 {
			delete(p.groupProcs, group)
		}
	}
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
	guard   *sizeGuard
	fault   *fault
	sse     bool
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
	resp, err := h.base.RoundTrip(r)
	h.fault.observe(r, resp, err, h.sse)
	if err == nil {
		limitResponse(resp, h.guard)
	}
	return resp, err
}

func (p *Pool) httpClient(e *entry, g *sizeGuard) *http.Client {
	d := e.def
	var scheme, host string
	if u, err := url.Parse(d.URL); err == nil {
		scheme, host = u.Scheme, u.Host
	}
	base := p.o.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	headers, src := d.Headers, p.tokenSourceFor(d)
	if src != nil {
		headers = maps.Clone(headers)
		maps.DeleteFunc(headers, func(k, _ string) bool { return strings.EqualFold(k, "Authorization") })
	}
	var rt http.RoundTripper = headerRT{base: base, scheme: scheme, host: host, headers: headers, guard: g, fault: &e.fault, sse: d.Kind() == KindSSE}
	if src != nil {
		rt = tokenRT{base: rt, url: d.URL, src: src, fault: &e.fault}
	} else if p.o.OAuth != nil && d.AuthMode() != AuthNone {
		rt = oauthRT{base: rt, o: p.o.OAuth, target: d.OAuthTarget(e.k.name), state: &e.auth}
	}
	return &http.Client{
		Transport: rt,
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
	env = append(env, p.o.ExtraEnv...)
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

// validSessionID reports whether id is a plain session id: lowercase hex, which
// is what the session store generates. It is checked before the id becomes part
// of a path, so no id can address a directory outside StateDir.
func validSessionID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// sessionDir returns the working directory of a session's stdio upstreams,
// creating it (and StateDir) 0700. Chmod follows MkdirAll because MkdirAll
// leaves an existing directory's mode alone and honors the umask on a new one.
// The error carries no detail; the caller maps it to ErrUnavailable.
func (p *Pool) sessionDir(session string) (string, error) {
	if p.o.StateDir == "" {
		return "", nil
	}
	if !validSessionID(session) {
		return "", errors.New("invalid session id")
	}
	dir := filepath.Join(p.o.StateDir, session)
	for _, d := range []string{p.o.StateDir, dir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return "", err
		}
		if err := os.Chmod(d, 0o700); err != nil { //nolint:gosec // directory needs the search bit, 0700 is owner-only
			return "", err
		}
	}
	return dir, nil
}

// removeSessionDir deletes a session's working directory after its processes
// were killed. An invalid id never reaches the filesystem.
func (p *Pool) removeSessionDir(session string) {
	if p.o.StateDir == "" || !validSessionID(session) {
		return
	}
	if err := os.RemoveAll(filepath.Join(p.o.StateDir, session)); err != nil {
		slog.Warn("removing the session working directory failed", "session_id", session)
	}
}

func (p *Pool) dial(e *entry, g *sizeGuard) (mcp.Transport, *exec.Cmd, error) {
	session, d := e.k.session, e.def
	var dir string
	if d.Kind() == KindStdio {
		var err error
		if dir, err = p.sessionDir(session); err != nil {
			return nil, nil, err
		}
	}
	if p.o.Dial != nil {
		return p.o.Dial(d, p.baseEnv(d), dir)
	}
	switch d.Kind() {
	case KindHTTP:
		return &mcp.StreamableClientTransport{Endpoint: d.URL, HTTPClient: p.httpClient(e, g)}, nil, nil
	case KindSSE:
		return &mcp.SSEClientTransport{Endpoint: d.URL, HTTPClient: p.httpClient(e, g)}, nil, nil
	}
	path, err := p.lookPath(d.Command)
	if err != nil {
		return nil, nil, err
	}
	// Built by hand: exec.Command would resolve a bare name against gatekeeper's
	// own PATH instead of the one the upstream gets.
	cmd := &exec.Cmd{Path: path, Args: append([]string{d.Command}, d.Args...), Dir: dir, Env: p.baseEnv(d)}
	setProcAttr(cmd)
	return &cmdTransport{cmd: cmd, g: g}, cmd, nil
}

// lookPath resolves a bare command name against Options.Path (or gatekeeper's
// PATH when that is empty); a name with a slash is used as given. Relative PATH
// entries are skipped: the process starts in the session directory, so "." would
// be checked here against gatekeeper's cwd but resolved there against another.
func (p *Pool) lookPath(command string) (string, error) {
	if strings.Contains(command, "/") {
		return command, nil
	}
	for _, dir := range filepath.SplitList(cmp.Or(p.o.Path, os.Getenv("PATH"))) {
		if !filepath.IsAbs(dir) {
			continue
		}
		cand := filepath.Join(dir, command)
		if st, err := os.Stat(cand); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 { //nolint:gosec // command has no slash so cand stays inside the PATH entry, stat only probes like exec.LookPath
			return cand, nil
		}
	}
	return "", errCommandNotFound
}

// ensure returns a connected session, dialing if needed. Callers hold no locks.
// The inflight counter is incremented so Sweep leaves the entry alone until
// done is called.
func (e *entry) ensure(ctx context.Context) (cs *mcp.ClientSession, g *sizeGuard, done func(), err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dead {
		return nil, nil, nil, ErrUnavailable
	}
	now := e.p.o.Now()
	if e.cs == nil {
		if now.Before(e.nextTry) {
			return nil, nil, nil, cmp.Or(e.why, ErrUnavailable)
		}
		// Re-checked right before dialing: a revoke may have run since get.
		if !e.sessionless && !e.p.active(e.k.session) {
			return nil, nil, nil, ErrUnavailable
		}
		stdio := e.def.Kind() == KindStdio
		var grp string
		if stdio {
			var ok bool
			if grp, ok = e.p.reserveProc(e.k.session); !ok {
				return nil, nil, nil, ErrCapacity
			}
		}
		_, _ = e.auth.take()
		e.fault.reset()
		guard := &sizeGuard{}
		tr, cmd, derr := e.p.dial(e, guard)
		if derr != nil {
			if stdio {
				e.p.releaseProc(grp)
			}
			e.backoffLocked(now)
			e.failed("upstream dial failed", errorClass(derr), false)
			return nil, nil, nil, ErrUnavailable
		}
		client := mcp.NewClient(&mcp.Implementation{Name: "gatekeeper-mcp", Version: "0"}, &mcp.ClientOptions{
			ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {
				e.stale.Store(true)
				if w := e.p.o.ToolWatcher; w != nil {
					w.UpstreamChanged(e.k.session, e.k.name)
				}
			},
		})
		// The context given to Connect also owns long-lived streams (SSE GET),
		// so it must not be canceled once Connect succeeded: the limit is a timer
		// that cancels only while Connect is still running.
		cctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		timer := time.AfterFunc(connectTimeout, cancel)
		sess, cerr := client.Connect(cctx, tr, nil)
		timedOut := !timer.Stop()
		if cerr != nil {
			cancel()
		}
		if cerr != nil {
			if cmd != nil && cmd.Process != nil {
				killGroup(cmd.Process.Pid)
			}
			if stdio {
				e.p.releaseProc(grp)
			}
			if aerr, ok := e.auth.take(); ok {
				slog.Info("upstream needs its OAuth login", "session_id", e.k.session, "upstream", e.k.name)
				aerr.unsent = true
				return nil, nil, nil, aerr
			}
			e.backoffLocked(now)
			class := e.fault.classify(cerr)
			if timedOut {
				class = "timeout"
			}
			e.failed("upstream connect failed", class, false)
			e.why = unavailable(class)
			return nil, nil, nil, e.why
		}
		e.why = nil
		e.cs, e.g, e.live, e.fails, e.grp = sess, guard, stdio, 0, grp
		e.toolsOK = false
		if cmd != nil && cmd.Process != nil {
			e.pid = cmd.Process.Pid
		}
	}
	e.inflight++
	e.last = now
	return e.cs, e.g, func() {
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
func (e *entry) fail(ctx context.Context, cs *mcp.ClientSession, g *sizeGuard, call *authState) error {
	oversized := g.tripped.Load()
	aerr, refused := call.take()
	if !refused {
		aerr, refused = e.auth.take()
		aerr.unsent = false
	}
	if !oversized && !refused && ctx.Err() != nil {
		return canceled(ctx)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cs == cs && (oversized || !aerr.scope || e.inflight <= 1) {
		e.closeLocked()
		if !oversized && !refused {
			e.backoffLocked(e.p.o.Now())
		}
	}
	if oversized && g.reported.CompareAndSwap(false, true) {
		slog.Warn("upstream message larger than the limit", "session_id", e.k.session, "upstream", e.k.name, "limit_bytes", maxMessageBytes)
		return ErrResultTooLarge
	}
	if refused {
		return aerr
	}
	return ErrUnavailable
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
		e.p.releaseProc(e.grp)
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
	return e.listTools(ctx)
}

func (e *entry) listTools(ctx context.Context) ([]*mcp.Tool, error) {
	p, d := e.p, e.def
	cs, g, done, err := e.ensure(ctx)
	if err != nil {
		return p.toolsOnAuthError(d, err)
	}
	defer done()
	ctx, call := withCallAuth(ctx)
	e.mu.Lock()
	if e.toolsOK && !e.stale.Load() {
		out := slices.Clone(e.tools)
		e.mu.Unlock()
		return out, nil
	}
	e.mu.Unlock()
	e.stale.Store(false)
	e.fault.reset()
	var list []*mcp.Tool
	for t, lerr := range cs.Tools(ctx, nil) {
		if lerr != nil {
			if code, ok := answered(lerr); ok && !call.refused() && !g.tripped.Load() && ctx.Err() == nil {
				e.failed("upstream tools/list failed", e.fault.classify(lerr), true)
				return nil, rejected(code)
			}
			ferr := e.fail(ctx, cs, g, call)
			if errors.Is(ferr, ErrUnavailable) && !e.retired() {
				class := e.fault.classify(lerr)
				e.failed("upstream tools/list failed", class, true)
				ferr = unavailable(class)
				e.remember(ferr)
			}
			return p.toolsOnAuthError(d, ferr)
		}
		list = append(list, t)
	}
	e.mu.Lock()
	if e.cs == cs {
		e.tools, e.toolsOK = list, true
	}
	e.mu.Unlock()
	e.worked(true)
	p.cacheTools(d, list)
	return slices.Clone(list), nil
}

func (p *Pool) toolsOnAuthError(d Def, err error) ([]*mcp.Tool, error) {
	if IsAuthError(err) {
		if list, ok := p.cachedTools(d); ok {
			return list, nil
		}
	}
	return nil, err
}

// Call forwards one tool call. A JSON-RPC error answered by the upstream is
// returned as an error without dropping the connection; any other error is a
// transport failure and drops it, unless the caller's context ended.
func (p *Pool) Call(ctx context.Context, sessionID, name string, d Def, tool string, args json.RawMessage) (*mcp.CallToolResult, error) {
	e, err := p.get(sessionID, name, d)
	if err != nil {
		return nil, err
	}
	cs, g, done, err := e.ensure(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	ctx, call := withCallAuth(ctx)
	if p.testHookBeforeCall != nil {
		p.testHookBeforeCall()
	}
	var arguments any = map[string]any{}
	if len(args) > 0 {
		arguments = args
	}
	e.fault.reset()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: arguments})
	if err != nil {
		if code, ok := answered(err); ok && !call.refused() {
			e.worked(false)
			return nil, rejected(code)
		}
		ferr := e.fail(ctx, cs, g, call)
		if errors.Is(ferr, ErrUnavailable) && !e.retired() {
			class := e.fault.classify(err)
			e.failed("upstream tools/call failed", class, false)
			ferr = unavailable(class)
			e.remember(ferr)
		}
		return nil, ferr
	}
	e.worked(false)
	return res, nil
}

func rejected(code int64) error {
	return fmt.Errorf("upstream rejected the call: code %d", code)
}

// retireAll retires the entries concurrently: each close can take a moment
// (process teardown) and must not queue behind the others. Callers hold no lock.
func retireAll(es []*entry) {
	var wg sync.WaitGroup
	for _, e := range es {
		wg.Go(func() {
			e.retire()
		})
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
	delete(p.valid, sessionID)
	var drop []*entry
	for k, e := range p.entries {
		if k.session == sessionID {
			drop = append(drop, e)
			delete(p.entries, k)
		}
	}
	p.mu.Unlock()
	retireAll(drop)
	p.removeSessionDir(sessionID)
}

// RetireExcept closes and forgets the session's entries whose (name, definition
// hash) is not in kept, so an upstream that was removed or changed stops, and
// its process with its old secrets goes away, when the session's set is
// replaced. Entries in kept stay connected. Closing follows CloseSession: the
// entries leave the map first and are closed concurrently with no pool lock held.
// The session's working directory stays, the session continues.
func (p *Pool) RetireExcept(sessionID string, kept map[string]string) {
	p.mu.Lock()
	p.setValidLocked(sessionID, kept)
	var drop []*entry
	for k, e := range p.entries {
		if k.session == sessionID && kept[k.name] != k.hash {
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
		wg.Go(func() {
			e.mu.Lock()
			defer e.mu.Unlock()
			if e.cs != nil && e.live && e.inflight == 0 && now.Sub(e.last) >= p.o.IdleTimeout {
				e.closeLocked()
			}
		})
	}
	retireAll(gone)
	wg.Wait()
	removed := map[string]bool{}
	for _, e := range gone {
		if !removed[e.k.session] {
			removed[e.k.session] = true
			p.removeSessionDir(e.k.session)
			p.mu.Lock()
			delete(p.valid, e.k.session)
			p.mu.Unlock()
		}
	}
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
