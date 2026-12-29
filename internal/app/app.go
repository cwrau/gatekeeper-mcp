// Package app wires the gatekeeper components into the long-running serve
// command: the MCP listener for the sandbox, the loopback approval page, the
// admin unix socket, config reloads, the shadow-dir janitor and an orderly
// shutdown. It adds no policy of its own; every decision stays in the packages
// it wires.
package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/browserrelay"
	"github.com/cwrau/gatekeeper-mcp/internal/devices"
	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/hostlink"
	"github.com/cwrau/gatekeeper-mcp/internal/mcpserver"
	"github.com/cwrau/gatekeeper-mcp/internal/oauth"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/rules"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/tools"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
	"github.com/cwrau/gatekeeper-mcp/internal/web"
)

const (
	shutdownTimeout = 10 * time.Second
	// cancelMargin is how long servers wait after the gate canceled running
	// actions (at the end of the grace period) for their handlers to finish.
	cancelMargin = 2 * time.Second
	// inflightWait bounds the wait for handlers still running after the
	// servers were stopped (for example an action that ignores cancellation).
	inflightWait = 5 * time.Second
	// sweepAge must exceed the longest git run (gate.DefaultRunTimeout).
	sweepAge      = time.Hour
	sweepInterval = time.Hour
	alertTimeout  = 30 * time.Second
	maxAlerts     = 8

	oauthProbeTimeout = 30 * time.Second
	// upstreamSweepInterval is how often expired sessions are purged and idle
	// stdio upstreams stopped.
	upstreamSweepInterval = time.Minute
)

// Addrs are the addresses actually bound, so callers can use port 0.
type Addrs struct {
	MCP, Web, AdminSocket string
	Hosts                 string
}

// Options configures RunWith. Zero values select the production behavior.
type Options struct {
	ConfigPath string
	// Forges defaults to GitHub (gh) and GitLab (glab) through forge.OSRunner.
	Forges map[string]forge.Forge
	// Facts defaults to a forge.Gatherer over gh and glab (forge.OSRunner). A
	// reload calls its Reset method, if it has one, to drop cached facts.
	Facts forge.FactSource
	// Git defaults to gitexec.OSRunner.
	Git gitexec.Runner
	// Notifier defaults to approval.ExecNotifier running the config's notify_command.
	Notifier approval.Notifier
	// Ready, if set, is called once all listeners are bound and served.
	Ready func(Addrs)
	// Reload, if set, triggers config reloads instead of SIGHUP.
	Reload <-chan struct{}
	// Reloaded, if set, is called after every reload attempt with its result.
	Reloaded func(error)
	// Listen, if set, replaces the config's listen addresses at startup (the
	// config validation rejects port 0; tests bind port 0 through this).
	// Empty fields keep the configured value.
	Listen *Addrs
	// ShutdownTimeout is the grace period running actions get at shutdown
	// before they are canceled (zero: 10 s).
	ShutdownTimeout time.Duration
	BrowserOpen     func(ctx context.Context, argv []string, url, identity string) error
	DevicePush      devices.Pusher
}

// Run serves with the production defaults until ctx is canceled. SIGHUP
// reloads the config.
func Run(ctx context.Context, configPath string) error {
	return RunWith(ctx, Options{ConfigPath: configPath})
}

type app struct {
	o   Options
	cfg atomic.Pointer[policy.Config]
	// eff is cfg with the remembered rules layered on it; publishMu orders
	// its updates.
	eff       atomic.Pointer[policy.Config]
	publishMu sync.Mutex
	rules     *rules.Service
	sessions  *session.Store
	pool      *upstream.Pool
	oauth     *oauth.Manager
	mgr       *approval.Manager

	toolNotify *mcpserver.ToolNotifier
	actions    *actions.Registry
	notifier   approval.Notifier
	facts      forge.FactSource
	hostlink   *hostlink.Server
	scratch    *scratch.Manager
	web        *web.Server
	relay      *browserrelay.Relay
	devices    *devices.Service

	alertSem chan struct{}
	bgMu     sync.Mutex
	bgClosed bool
	bg       sync.WaitGroup
	bgCtx    context.Context
	bgCancel context.CancelFunc
}

func (a *app) policy() *policy.Config {
	if cfg := a.eff.Load(); cfg != nil {
		return cfg
	}
	return a.cfg.Load()
}

func (a *app) publishPolicy() {
	a.publishMu.Lock()
	defer a.publishMu.Unlock()
	cfg := a.cfg.Load()
	if a.rules != nil {
		cfg = a.rules.Apply(cfg)
	}
	a.eff.Store(cfg)
}

// RunWith serves until ctx is canceled and then shuts down: the listeners stop
// accepting, request contexts are canceled (blocked approval waits end),
// running actions get the shutdown grace period before the gate cancels them,
// in-flight handlers and notifiers are awaited (bounded), and the audit log is
// closed last. A clean shutdown returns nil. A startup or serve error is
// returned after everything started so far has been released.
func RunWith(ctx context.Context, o Options) (err error) {
	// First, so a SIGHUP right after start (systemctl reload) is queued for
	// the reload loop instead of terminating the process.
	var hup chan os.Signal
	if o.Reload == nil {
		hup = make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		defer signal.Stop(hup)
	}
	grace := cmp.Or(o.ShutdownTimeout, shutdownTimeout)
	cfg, err := policy.Load(o.ConfigPath)
	if err != nil {
		return err
	}
	cfgPath, err := filepath.Abs(o.ConfigPath)
	if err != nil {
		return err
	}
	a := &app{o: o, alertSem: make(chan struct{}, maxAlerts)}
	a.cfg.Store(cfg)
	a.publishPolicy()
	a.bgCtx, a.bgCancel = context.WithCancel(context.Background())

	if a.sessions, err = session.Open(cfg.StateDB); err != nil {
		return err
	}
	defer func() {
		if cerr := a.sessions.Close(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("close session store: %w", cerr))
		}
	}()
	if n, ierr := a.sessions.ImportLegacy(cfg.SessionsPath); ierr != nil {
		return fmt.Errorf("import legacy sessions: %w", ierr)
	} else if n > 0 {
		slog.Info("imported legacy sessions", "count", n, "renamed_to", cfg.SessionsPath+".imported")
	}
	al, err := audit.Open(cfg.AuditPath)
	if err != nil {
		return err
	}
	a.notifier = o.Notifier
	if a.notifier == nil {
		a.notifier = approval.ExecNotifier{Argv: slices.Clone(cfg.NotifyCommand)}
	}
	a.mgr = approval.NewManager(cfg.Approval.Timeout, cfg.NotifyBase(), a.notifier)
	if err := a.mgr.SetNotifyURLTemplate(cfg.Approval.NotifyURLTemplate); err != nil {
		// policy.Load validated it already; refuse to start rather than notify with a wrong URL.
		_ = a.mgr.Close()
		_ = al.Close()
		return err
	}
	a.actions = actions.New(a.mgr, a.notifier, a.actionURL)
	g := &gate.Gate{
		Policy: a.policy, Approval: a.mgr, Notifier: a.notifier, Audit: al, Active: a.sessions.Active,
		ToolCallsPerMinute: int(cfg.Limits.ToolCallsPerMinute), Tier2PerMinute: int(cfg.Limits.Tier2RequestsPerMinute),
	}
	a.limitGate(g)
	a.rules = &rules.Service{Store: a.sessions, Approvals: a.mgr, Audit: al, Config: a.cfg.Load, Changed: a.publishPolicy, Title: a.aoeTitle(cfg)}
	a.rules.Prune()
	a.publishPolicy()
	g.Offer = func(c *policy.Config, r gate.Request, d policy.Decision) any {
		return a.rules.NewOffer(c, r.Session, r.Action, d)
	}
	g.Used = a.rules.Used
	// Created after the audit log opened, so every return from here on closes
	// it (an earlier return has no pool to leak).
	a.toolNotify = mcpserver.NewToolNotifier()
	a.oauth = newOAuth(cfg.Web.Origin, a.sessions, a.actions, al, a.toolNotify.UpstreamURLChanged, oauthClients(cfg), mayUse(cfg, a.sessions), cfg.UpstreamURLs)
	warnUnusableLogins(cfg, a.sessions)
	a.pool = upstream.NewPool(a.poolOptions(cfg))
	// Runs on every return. The pool closes after the background closers it
	// was handed to (stopBackground waits for them) and before the audit log
	// and the session db, which nothing it triggers may find closed. The
	// deferred session store Close above runs after this func.
	defer func() {
		g.Close()
		err = errors.Join(err, a.actions.Stop(), a.mgr.Close())
		a.stopBackground()
		a.pool.Close()
		if cerr := al.Close(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("close audit log: %w", cerr))
		}
	}()

	git := o.Git
	if git == nil {
		git = gitexec.OSRunner{}
	}
	forges := o.Forges
	if forges == nil {
		forges = map[string]forge.Forge{
			"github": forge.GitHub{R: forge.OSRunner{}},
			"gitlab": forge.GitLab{R: forge.OSRunner{}},
		}
	}
	a.facts = o.Facts
	if a.facts == nil {
		a.facts = forge.NewGatherer(forge.OSRunner{})
	}
	deps := &tools.Deps{
		Gate: g, Policy: a.policy, Git: git, Forges: forges, Facts: a.facts, Sign: true, LoginWait: a.actions.Wait, OnTamper: a.onTamper, AllRoots: a.allRoots,
	}

	listen := Addrs{MCP: cfg.Listen.MCP, Web: cfg.Listen.Web, AdminSocket: cfg.Listen.AdminSocket, Hosts: cfg.Listen.Hosts}
	if ov := o.Listen; ov != nil {
		listen.MCP = cmp.Or(ov.MCP, listen.MCP)
		listen.Web = cmp.Or(ov.Web, listen.Web)
		listen.AdminSocket = cmp.Or(ov.AdminSocket, listen.AdminSocket)
		listen.Hosts = cmp.Or(ov.Hosts, listen.Hosts)
	}
	var lns []net.Listener
	closeListeners := func() error {
		var errs []error
		for _, ln := range lns {
			errs = append(errs, ln.Close())
		}
		return errors.Join(errs...)
	}
	mcpLn, err := net.Listen("tcp", listen.MCP)
	if err != nil {
		return fmt.Errorf("listen mcp: %w", err)
	}
	lns = append(lns, mcpLn)
	webLn, err := listenLoopback(listen.Web)
	if err != nil {
		return errors.Join(fmt.Errorf("listen web: %w", err), closeListeners())
	}
	lns = append(lns, webLn)
	adminLn, err := admin.Listen(listen.AdminSocket)
	if err != nil {
		return errors.Join(fmt.Errorf("listen admin: %w", err), closeListeners())
	}
	lns = append(lns, adminLn)
	push := o.DevicePush
	if push == nil {
		push = devices.NewWebPush()
	}
	card := a.cardGPG()
	phone := a.newPhoneSigner(al, card)
	pin := a.newPINUnlock(al, card, phone)
	devOpts := devices.Options{
		Store: a.sessions, Relay: a.deviceRelay, Origin: cfg.Web.Origin, Audit: al, Push: push,
		ClientIPHeader: cfg.Approval.ClientIPHeader, Phone: phone, Approvals: a.mgr, Rules: a.rules, PIN: pin, AoE: a.aoeSessions(cfg),
		CardNames: func() map[string]string { return a.policy().Signing.CardNames },
	}
	if a.oauth != nil {
		devOpts.Logins = a.oauth
	}
	a.devices = devices.New(devOpts)
	defer a.devices.Stop()
	defer phone.Stop()
	defer pin.Stop()
	deps.Phone = phone
	devs := a.devices
	a.actions.RouteToDevices(func(k actions.Kind) bool {
		return (k == actions.BrowserLogin || k == actions.DeviceCode || k == actions.PhoneSign || k == actions.PINUnlock) && devs.PushReachable()
	})
	a.mgr.RouteToDevices(devs.ApprovalReachable, func() { devs.Wake(true) })
	defer a.mgr.RouteToDevices(nil, nil)
	relay, err := a.startBrowserRelay(cfg, al)
	if err != nil {
		return errors.Join(err, closeListeners())
	}
	if relay != nil {
		defer func() {
			if cerr := relay.close(); cerr != nil {
				err = errors.Join(err, fmt.Errorf("close browser relay: %w", cerr))
			}
		}()
	}

	guard, closePinentry := a.startSigning(listen.AdminSocket, phone, pin, card)
	defer func() {
		if cerr := closePinentry(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("close pinentry socket: %w", cerr))
		}
	}()
	deps.Signing = guard
	closeSSHAgent := a.startSSHAgent(listen.AdminSocket, os.Getenv("SSH_AUTH_SOCK"), al, pin, guard)
	defer func() {
		if cerr := closeSSHAgent(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("close ssh agent socket: %w", cerr))
		}
	}()

	// Before any git runs: leftovers of an earlier process are removed.
	a.sweep()

	reqCtx, cancelRequests := context.WithCancel(context.Background())
	defer cancelRequests()
	base := func(net.Listener) context.Context { return reqCtx }
	track := &inflight{}
	mcpSrv := mcpServer(track.wrap(mcpserver.Handler(deps, a.sessions, mcpserver.WithUpstreams(a.pool), mcpserver.WithToolNotifier(a.toolNotify))), base)
	webCfg := web.Config{
		Origin: cfg.Web.Origin, SessionIdle: cfg.Web.SessionIdle, SessionMax: cfg.Web.SessionMax,
		ClientIPHeader: cfg.Approval.ClientIPHeader, RateLimit: int(cfg.Approval.RateLimit), ActionDetail: a.actionDetail,
		ActionClosed: a.actionClosed, Devices: a.devices, AoE: a.aoeSessions(cfg), Rules: a.rules,
	}
	if a.oauth != nil {
		webCfg.OAuth = a.oauth
	}
	a.web, err = web.New(webCfg, a.mgr, a.sessions)
	if err != nil {
		return errors.Join(fmt.Errorf("web listener: %w", err), closeListeners())
	}
	webSrv := webServer(track.wrap(a.web), base)
	roots := forbiddenRoots(listen.AdminSocket, cfg.SessionsPath, cfg.StateDB, cfg.AuditPath, cfgPath)
	adminSrv := adminServer(a.adminAPI(roots, []string{upstreamDir(cfg)}), base)

	servers := []*http.Server{mcpSrv, webSrv, adminSrv}
	addrs := Addrs{MCP: mcpLn.Addr().String(), Web: webLn.Addr().String(), AdminSocket: listen.AdminSocket}
	if listen.Hosts != "" {
		hl, herr := a.startHostLink(cfg, deps, listen.Hosts, base, track)
		if herr != nil {
			return errors.Join(herr, closeListeners())
		}
		a.hostlink = hl.server
		defer func() {
			if cerr := hl.close(inflightWait); cerr != nil {
				err = errors.Join(err, fmt.Errorf("close hostlink: %w", cerr))
			}
		}()
		lns = append(lns, hl.ln)
		servers = append(servers, hl.srv)
		addrs.Hosts = hl.ln.Addr().String()
	}
	errc := make(chan error, len(servers))
	fresh := make([]*newConns, len(servers))
	for i, s := range servers {
		fresh[i] = trackNewConns(s)
		go func(s *http.Server, ln net.Listener) { errc <- s.Serve(ln) }(s, lns[i])
	}
	slog.Info("gatekeeper listening", "mcp", addrs.MCP, "web", addrs.Web, "admin_socket", addrs.AdminSocket)

	loopCtx, stopLoops := context.WithCancel(context.Background())
	var loops sync.WaitGroup
	loops.Add(3)
	go func() { defer loops.Done(); a.sweepLoop(loopCtx) }()
	go func() { defer loops.Done(); a.reloadLoop(loopCtx, hup) }()
	go func() { defer loops.Done(); a.upstreamLoop(loopCtx) }()
	if o.Ready != nil {
		o.Ready(addrs)
	}

	var serveErr error
	select {
	case <-ctx.Done():
	case serr := <-errc:
		// Nothing has called Shutdown yet, so even ErrServerClosed is unexpected.
		serveErr = fmt.Errorf("server stopped unexpectedly: %w", serr)
	}
	stopLoops()
	cancelRequests()
	// Running actions are detached from their requests: they get the grace
	// period, then the gate cancels them and the servers wait cancelMargin more.
	closeGate := time.AfterFunc(grace, g.Close)
	shutdownErr := shutdown(servers, fresh, grace+cancelMargin)
	if !track.closeAndWait(inflightWait) {
		shutdownErr = errors.Join(shutdownErr, fmt.Errorf("handlers still running %s after shutdown", inflightWait))
	}
	closeGate.Stop()
	loops.Wait()
	slog.Info("gatekeeper stopped")
	return errors.Join(serveErr, shutdownErr)
}

// inflight counts running MCP and approval handlers so shutdown can wait for
// them (http.Server.Shutdown gives up at its deadline, the handlers do not).
type inflight struct {
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func (t *inflight) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			http.Error(w, "shutting down", http.StatusServiceUnavailable)
			return
		}
		t.wg.Add(1)
		t.mu.Unlock()
		defer t.wg.Done()
		h.ServeHTTP(w, r)
	})
}

// closeAndWait refuses new handlers and waits up to d for running ones.
func (t *inflight) closeAndWait(d time.Duration) bool {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	done := make(chan struct{})
	go func() { t.wg.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// upstreamDir holds the per-session working directories of the stdio upstreams
// (<upstreamDir>/<session id>). A sandbox that could write there would plant
// files (.npmrc, node_modules/.bin, ...) that the host-side upstream processes
// pick up, so it is a forbidden tree (nothing inside it may be mapped), unlike
// the directories of gatekeeper's files, which are only forbidden as a whole.
func upstreamDir(cfg *policy.Config) string {
	return filepath.Join(filepath.Dir(cfg.StateDB), "upstream")
}

// poolOptions builds the upstream pool's options. Active ties the pool to the
// session store, so a call racing a revoke cannot recreate an entry.
func (a *app) poolOptions(cfg *policy.Config) upstream.Options {
	o := upstream.Options{
		IdleTimeout:   *cfg.Upstreams.IdleTimeout,
		MaxProcesses:  int(cfg.Upstreams.MaxProcesses),
		Path:          cfg.Upstreams.Path,
		StateDir:      upstreamDir(cfg),
		Active:        a.sessions.Active,
		Group:         a.sessionHost,
		GroupLimit:    func(host string) int { return hostProcessLimit(a.policy(), host) },
		ExtraEnv:      browserEnv(cfg),
		TokenCommands: cfg.TokenCommands,
		MayUse:        mayUse(cfg, a.sessions),
		URLs:          cfg.UpstreamURLs,
		OnFailing: func(name, class string, done func(bool)) {
			a.alertThen(approval.Notification{Kind: "alert", Summary: fmt.Sprintf("upstream %.64q keeps failing: %s", name, class)}, done)
		},
	}
	if a.toolNotify != nil {
		o.ToolWatcher = a.toolNotify
	}
	if a.oauth != nil {
		o.OAuth, o.ToolCache = a.oauth, a.sessions
	}
	return o
}

func loginTargets(store *session.Store, urls map[string]string, resource string, may func(url, name string) bool) []oauth.Upstream {
	defs, err := store.UpstreamDefinitions()
	if err != nil {
		slog.Warn("reading the upstream definitions for a login failed", "error", err)
		return nil
	}
	var out []oauth.Upstream
	for _, s := range defs {
		d, err := upstream.ParseDef(s.Definition)
		if err == nil {
			d = upstream.ResolveURL(urls, s.Name, d)
		}
		if err != nil || d.URL != resource || d.AuthMode() == upstream.AuthNone || !may(resource, s.Name) {
			continue
		}
		out = append(out, d.OAuthTarget(s.Name))
	}
	return out
}

func newOAuth(origin string, store *session.Store, acts *actions.Registry, al *audit.Log, onLogin func(string), clients func(string) (oauth.Client, bool), may func(url, name string) bool, urls map[string]string) *oauth.Manager {
	if origin == "" {
		return nil
	}
	m, err := oauth.New(oauth.Config{Origin: origin, Store: store, Actions: acts, Audit: al, OnLogin: onLogin, Clients: clients, MayUse: may, Targets: func(resource string) []oauth.Upstream { return loginTargets(store, urls, resource, may) }, Aliases: aliases(urls)})
	if err != nil {
		slog.Warn("OAuth logins of upstreams are off", "error", err)
		return nil
	}
	return m
}

func oauthClients(cfg *policy.Config) func(string) (oauth.Client, bool) {
	byURL := map[string]oauth.Client{}
	for resource, c := range cfg.OAuthClients {
		byURL[strings.TrimSuffix(resource, "/")] = oauth.Client{ID: c.ClientID, Secret: c.ClientSecret, Scope: c.Scope}
	}
	return func(resource string) (oauth.Client, bool) {
		c, ok := byURL[strings.TrimSuffix(resource, "/")]
		return c, ok
	}
}

// adminAPI is the admin API as served: revoking a session closes its upstreams,
// and replacing its upstream set stops the ones the new set no longer has.
func (a *app) adminAPI(roots, trees []string) *admin.API {
	api := &admin.API{
		Sessions: a.sessions, Approvals: a.mgr, ForbiddenRoots: roots, ForbiddenTrees: trees,
		DynamicForbidden: a.dynamicForbidden, OnRevoke: a.onRevoke, OnUpstreamsSet: a.onUpstreamsSet,
		PruneHostScratch: a.pruneHostScratch, ApprovalURL: a.approvalURL, ActionURL: a.actionURL, Web: a.web,
		Devices: a.devices, Rules: a.rules,
		AoETools: func(ctx context.Context, name, kind, url string) ([]admin.AoETool, error) {
			return a.listAoETools(ctx, a.policy(), name, kind, url)
		},
	}
	if a.oauth != nil {
		api.OAuth = a.oauth
	}
	return api
}

// hookGuardTimeout bounds the host config read of one registration.
const hookGuardTimeout = 5 * time.Second

// hookRoots are the directories the host's git hooks run code from. They are read at every
// registration (the host config can change while gatekeeper runs) and only while git_hooks is
// host, because with none gatekeeper adds no hooks. An error refuses the registration. The
// directories of gh and glab are added with git_https: true, whatever git_hooks says.
func (a *app) hookRoots() ([]string, error) {
	cfg := a.policy()
	if cfg == nil {
		return nil, nil
	}
	var roots []string
	if cfg.GitHTTPS {
		roots = gitexec.HTTPSGuardPaths()
	}
	if cfg.GitHooks != policy.GitHooksHost {
		return roots, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), hookGuardTimeout)
	defer cancel()
	hooks, err := gitexec.HostHookGuardPaths(ctx)
	if err != nil {
		return nil, err
	}
	return append(roots, hooks...), nil
}

// forbiddenRoots are the paths no session may map or contain: the
// gatekeeper's own socket, state and config directories and the host user's
// git, ssh and forge credentials. It is a guard rail, not a complete list:
// the integrator must keep every other credential store out of the sandbox.
func forbiddenRoots(socket, sessions, stateDB, auditPath, configPath string) []string {
	roots := []string{filepath.Dir(socket), filepath.Dir(sessions), filepath.Dir(stateDB), filepath.Dir(auditPath), filepath.Dir(configPath)}
	if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
		roots = append(roots, filepath.Join(home, ".gitconfig"), filepath.Join(home, ".ssh"))
	}
	if dir, err := os.UserConfigDir(); err == nil && filepath.IsAbs(dir) {
		for _, n := range []string{"git", "gh", "glab-cli"} {
			roots = append(roots, filepath.Join(dir, n))
		}
	}
	return roots
}

func adminServer(api *admin.API, base func(net.Listener) context.Context) *http.Server {
	s := api.Server()
	s.ErrorLog = serverLog("admin")
	s.BaseContext = base
	return s
}

// mcpServer has no write timeout and no read timeout: a tool call may block
// for the whole approval timeout, and a read deadline firing meanwhile would
// cancel the request.
func mcpServer(h http.Handler, base func(net.Listener) context.Context) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          serverLog("mcp"),
		BaseContext:       base,
	}
}

func webServer(h http.Handler, base func(net.Listener) context.Context) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          serverLog("web"),
		BaseContext:       base,
	}
}

// shutdown stops all servers concurrently, forcing those that do not finish in time.
func shutdown(servers []*http.Server, fresh []*newConns, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	errs := make([]error, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Go(func() {
			stop := make(chan struct{})
			defer close(stop)
			go fresh[i].closeUntil(stop)
			if err := s.Shutdown(ctx); err != nil {
				errs[i] = errors.Join(fmt.Errorf("shutdown: %w", err), s.Close())
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

const newConnSweep = 50 * time.Millisecond

type newConns struct {
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func trackNewConns(s *http.Server) *newConns {
	n := &newConns{conns: map[net.Conn]struct{}{}}
	prev := s.ConnState
	s.ConnState = func(c net.Conn, st http.ConnState) {
		n.mu.Lock()
		if st == http.StateNew {
			n.conns[c] = struct{}{}
		} else {
			delete(n.conns, c)
		}
		n.mu.Unlock()
		if prev != nil {
			prev(c, st)
		}
	}
	return n
}

func (n *newConns) closeAll() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for c := range n.conns {
		_ = c.Close()
		delete(n.conns, c)
	}
}

func (n *newConns) closeUntil(stop <-chan struct{}) {
	t := time.NewTicker(newConnSweep)
	defer t.Stop()
	for {
		n.closeAll()
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

// listenLoopback binds the approval listener. localhost is bound as
// 127.0.0.1 explicitly, never through name resolution, and the bound address
// is re-checked to be loopback.
func listenLoopback(addr string) (net.Listener, error) {
	bind, err := loopbackBindAddr(addr)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", bind)
	if err != nil {
		return nil, err
	}
	if tcp, ok := ln.Addr().(*net.TCPAddr); !ok || !tcp.IP.IsLoopback() {
		return nil, errors.Join(fmt.Errorf("bound %s, which is not loopback", ln.Addr()), ln.Close())
	}
	return ln, nil
}

// loopbackBindAddr maps localhost to 127.0.0.1 and refuses anything but a
// loopback IP literal.
func loopbackBindAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("%q is not a loopback address", addr)
	}
	return net.JoinHostPort(host, port), nil
}

// serverLog is the http.Server error log. net/http error lines can carry
// request details, so their text is dropped and only the event is logged.
func serverLog(name string) *log.Logger {
	return log.New(serverLogWriter(name), "", 0)
}

type serverLogWriter string

func (w serverLogWriter) Write(p []byte) (int, error) {
	slog.Warn("http server error (details suppressed)", "server", string(w))
	return len(p), nil
}

// restartOnly lists the settings a reload cannot apply to the running process.
func restartOnly(prev, next *policy.Config) []string {
	var out []string
	for _, f := range []struct {
		name    string
		changed bool
	}{
		{"listen.mcp", prev.Listen.MCP != next.Listen.MCP},
		{"listen.web", prev.Listen.Web != next.Listen.Web},
		{"web.origin", prev.Web.Origin != next.Web.Origin},
		{"web.session_idle", prev.Web.SessionIdle != next.Web.SessionIdle},
		{"web.session_max", prev.Web.SessionMax != next.Web.SessionMax},
		{"aoe.origin", prev.AoE.Origin != next.AoE.Origin},
		{"listen.admin_socket", prev.Listen.AdminSocket != next.Listen.AdminSocket},
		{"listen.hosts", prev.Listen.Hosts != next.Listen.Hosts},
		{"audit_path", prev.AuditPath != next.AuditPath},
		{"sessions_path", prev.SessionsPath != next.SessionsPath},
		{"state_db", prev.StateDB != next.StateDB},
		{"upstreams.idle_timeout", !durPtrEqual(prev.Upstreams.IdleTimeout, next.Upstreams.IdleTimeout)},
		{"upstreams.max_processes", prev.Upstreams.MaxProcesses != next.Upstreams.MaxProcesses},
		{"upstreams.path", prev.Upstreams.Path != next.Upstreams.Path},
		{"oauth_clients", !maps.Equal(prev.OAuthClients, next.OAuthClients)},
		{"upstream_names", !maps.Equal(prev.UpstreamNames, next.UpstreamNames)},
		{"upstream_urls", !maps.Equal(prev.UpstreamURLs, next.UpstreamURLs)},
		{"token_commands", !maps.EqualFunc(prev.TokenCommands, next.TokenCommands, slices.Equal)},
		{"notify_command", !slices.Equal(prev.NotifyCommand, next.NotifyCommand)},
		{"approval.timeout", prev.Approval.Timeout != next.Approval.Timeout},
		{"approval.base_url", prev.Approval.BaseURL != next.Approval.BaseURL},
		{"approval.notify_url_template", prev.Approval.NotifyURLTemplate != next.Approval.NotifyURLTemplate},
		{"approval.client_ip_header", prev.Approval.ClientIPHeader != next.Approval.ClientIPHeader},
		{"approval.rate_limit", prev.Approval.RateLimit != next.Approval.RateLimit},
		{"limits.tool_calls_per_minute", prev.Limits.ToolCallsPerMinute != next.Limits.ToolCallsPerMinute},
		{"limits.tier2_requests_per_minute", prev.Limits.Tier2RequestsPerMinute != next.Limits.Tier2RequestsPerMinute},
		{"browser_relay.origins (on/off)", prev.BrowserRelay.Enabled() != next.BrowserRelay.Enabled()},
		{"browser_relay.socket", prev.BrowserRelay.Socket != next.BrowserRelay.Socket},
		{"browser_relay.helper", prev.BrowserRelay.Helper != next.BrowserRelay.Helper},
	} {
		if f.changed {
			out = append(out, f.name)
		}
	}
	return out
}

// reload swaps in the config file's current content; an invalid file keeps
// the previous config. Rules and repo_config_allow apply to the next tool
// call, and the cached forge facts are dropped; the settings listed by
// restartOnly need a restart (only their names are logged, never values).
func (a *app) reload() error {
	next, err := policy.Load(a.o.ConfigPath)
	if err != nil {
		slog.Error("config reload failed, keeping the previous config", "error", err)
		return err
	}
	if changed := restartOnly(a.cfg.Load(), next); len(changed) > 0 {
		slog.Warn("config reloaded, but these settings only take effect after a restart", "settings", strings.Join(changed, ","))
	}
	a.cfg.Store(next)
	a.publishPolicy()
	if r, ok := a.facts.(interface{ Reset() }); ok {
		r.Reset()
	}
	slog.Info("config reloaded")
	return nil
}

// reloadLoop reloads on a.o.Reload or, without it, on hup (SIGHUP).
func (a *app) reloadLoop(ctx context.Context, hup <-chan os.Signal) {
	trigger := a.o.Reload
	sig := hup
	for {
		select {
		case <-ctx.Done():
			return
		case <-trigger:
		case <-sig:
		}
		err := a.reload()
		if a.o.Reloaded != nil {
			a.o.Reloaded(err)
		}
	}
}

// sweep removes stale shadow dirs under every base the stored sessions can use.
// Errors are logged, never fatal.
func (a *app) sweep() {
	for _, base := range tools.ShadowBases(a.sessions.List()) {
		if err := gitexec.SweepShadows(base, sweepAge); err != nil {
			slog.Warn("shadow sweep failed", "base", base, "error", err)
		}
	}
}

func (a *app) sweepLoop(ctx context.Context) {
	t := time.NewTicker(sweepInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.sweep()
		}
	}
}

// upstreamLoop purges expired sessions and stops idle or orphaned upstreams.
func (a *app) upstreamLoop(ctx context.Context) {
	t := time.NewTicker(upstreamSweepInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.sweepUpstreams()
		}
	}
}

// sweepUpstreams purges expired sessions and stops idle or orphaned upstreams.
func (a *app) sweepUpstreams() {
	ids, err := a.sessions.PurgeExpired()
	if err != nil {
		slog.Warn("purging expired sessions failed", "error", err)
	}
	// Sweep(Active) already forgets these sessions' entries, but leaves entries
	// with calls in flight alone; CloseSession ends those at once too.
	for _, id := range ids {
		a.pool.CloseSession(id)
	}
	a.pool.Sweep(a.sessions.Active)
	a.rules.Prune()
}

// onRevoke closes a revoked session's upstream connections and kills its stdio
// process groups. Closing can wait for process kills, so it runs in the
// background: the admin response must not wait for it (net/http flushes only
// when the handler returns). Shutdown waits for it.
func (a *app) onRevoke(id string) {
	// Dropped after shutdown began: the pool is closed right after anyway.
	if a.hostlink != nil {
		a.hostlink.CancelSession(id)
	}
	a.goBackground(func() {
		a.rules.Prune()
		a.pool.CloseSession(id)
	})
}

// onHostSessionRevoked is the revoke of a host session by its own host: the
// admin path cancels pending approvals itself, so this one must as well.
func (a *app) onHostSessionRevoked(id string) {
	a.mgr.CancelSession(id)
	a.onRevoke(id)
}

// onUpstreamsSet stops the session's upstreams that the replaced set removed or
// changed, so an old stdio process (with its old secrets) does not outlive the
// set that defined it. Background for the same reason as onRevoke.
func (a *app) onUpstreamsSet(id string, kept map[string]string) {
	a.pool.SetValid(id, kept)
	a.goBackground(func() {
		a.pool.RetireExcept(id, kept)
		a.probeOAuth(id)
	})
}

func (a *app) probeOAuth(id string) {
	if a.oauth == nil {
		return
	}
	ups, err := a.sessions.Upstreams(id)
	if err != nil {
		return
	}
	for _, u := range ups {
		d, err := upstream.ParseDef(u.Definition)
		if err != nil || d.AuthMode() == upstream.AuthNone {
			continue
		}
		ctx, cancel := context.WithTimeout(a.bgCtx, oauthProbeTimeout)
		_, _ = a.pool.Tools(ctx, id, u.Name, d)
		cancel()
	}
}

// goBackground runs f tracked by stopBackground and reports whether it was
// started (false once shutdown began).
func (a *app) goBackground(f func()) bool {
	a.bgMu.Lock()
	if a.bgClosed {
		a.bgMu.Unlock()
		return false
	}
	a.bg.Add(1)
	a.bgMu.Unlock()
	go func() {
		defer a.bg.Done()
		f()
	}()
	return true
}

// onTamper revokes the session whose repository changed while in use, cancels
// its pending approvals and alerts the human.
func (a *app) onTamper(sess session.Session, reason string) {
	ok, err := a.sessions.Revoke(sess.ID)
	canceled := a.mgr.CancelSession(sess.ID)
	var summary string
	switch {
	case err != nil:
		slog.Error("tampering detected, revoking the session FAILED", "session_id", sess.ID, "session_label", sess.Label, "error", err)
		summary = fmt.Sprintf("session %s could NOT be revoked, revoke it manually: %s", sess.Label, reason)
	case !ok:
		slog.Warn("tampering detected, session was already revoked", "session_id", sess.ID, "session_label", sess.Label)
		summary = fmt.Sprintf("session %s revoked: %s", sess.Label, reason)
	default:
		slog.Warn("tampering detected, session revoked", "session_id", sess.ID, "session_label", sess.Label,
			"canceled_approvals", canceled, "reason", reason)
		summary = fmt.Sprintf("session %s revoked: %s", sess.Label, reason)
	}
	if err == nil {
		// Also when it was already revoked: entries may still be there.
		a.onRevoke(sess.ID)
	}
	// No approval id: this alert belongs to no approval.
	a.alert(approval.Notification{Kind: "alert", Summary: summary})
}

// alert sends n in the background, at most maxAlerts at a time (more are
// dropped and logged); shutdown cancels and waits for them.
func (a *app) alert(n approval.Notification) { a.alertThen(n, func(bool) {}) }

func (a *app) alertThen(n approval.Notification, done func(delivered bool)) {
	select {
	case a.alertSem <- struct{}{}:
	default:
		slog.Warn("alert notification dropped: too many in flight", "id", n.ID)
		done(false)
		return
	}
	started := a.goBackground(func() {
		defer func() { <-a.alertSem }()
		delivered := false
		defer func() { done(delivered) }()
		defer func() {
			if p := recover(); p != nil {
				slog.Error("alert notifier panicked", "id", n.ID, "panic_type", fmt.Sprintf("%T", p))
			}
		}()
		ctx, cancel := context.WithTimeout(a.bgCtx, alertTimeout)
		defer cancel()
		if err := a.notifier.Notify(ctx, n); err != nil {
			slog.Warn("alert notification failed", "id", n.ID, "error", err)
			return
		}
		delivered = true
	})
	if !started {
		<-a.alertSem
		slog.Warn("alert notification dropped: shutting down", "id", n.ID)
		done(false)
	}
}

func (a *app) stopBackground() {
	a.bgMu.Lock()
	a.bgClosed = true
	a.bgMu.Unlock()
	a.bgCancel()
	a.bg.Wait()
}

func durPtrEqual(a, b *time.Duration) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (a *app) approvalURL(id string) string {
	if a.web == nil {
		return ""
	}
	return a.web.ApprovalURL(id)
}

func (a *app) actionURL(id string) string {
	if a.web == nil {
		return ""
	}
	return a.web.ActionURL(id)
}

func (a *app) actionClosed(id string) (string, string, bool) {
	if a.actions == nil {
		return "", "", false
	}
	c, ok := a.actions.Closed(id)
	return string(c.Outcome), c.Next, ok
}

func (a *app) aoeTitle(cfg *policy.Config) func(label string) string {
	sessions := a.aoeSessions(cfg)
	return func(label string) string {
		if s := sessions.Find(label); s != nil {
			return s.Title
		}
		return ""
	}
}
