package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostlink"
	"github.com/cwrau/gatekeeper-mcp/internal/mcpserver"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
	"github.com/cwrau/gatekeeper-mcp/internal/tools"
)

func stateDir(cfg *policy.Config) string { return filepath.Dir(cfg.StateDB) }

func scratchConfig(cfg *policy.Config, host string) scratch.Config {
	h := cfg.RemoteHosts[host]
	if h.MaxUploadMiB == 0 {
		h.MaxUploadMiB = policy.DefaultMaxUploadMiB
	}
	if h.MaxDiffKiB == 0 {
		h.MaxDiffKiB = policy.DefaultMaxDiffKiB
	}
	if h.MaxRepos == 0 {
		h.MaxRepos = policy.DefaultMaxRepos
	}
	c := scratch.Config{
		Dir:            h.ScratchDir,
		MaxUploadBytes: int64(h.MaxUploadMiB) << 20,
		MaxDiffBytes:   int64(h.MaxDiffKiB) << 10,
		MaxRepos:       int(h.MaxRepos),
	}
	if c.Dir == "" {
		c.Dir = filepath.Join(stateDir(cfg), "scratch")
	}
	for _, r := range h.ScratchRules {
		c.Rules = append(c.Rules, scratch.Rule{Match: r.Regexp(), Dir: r.Dir})
	}
	return c
}

func hostProcessLimit(cfg *policy.Config, host string) int {
	if cfg != nil {
		if n := int(cfg.RemoteHosts[host].MaxProcesses); n > 0 {
			return n
		}
	}
	return policy.DefaultMaxHostProcesses
}

func (a *app) sessionHost(id string) (string, bool) {
	s, ok := a.sessions.Get(id)
	return s.Host, ok
}

func scratchDirs(cfg *policy.Config) []string {
	dirs := []string{filepath.Join(stateDir(cfg), "scratch")}
	for _, h := range cfg.RemoteHosts {
		if h.ScratchDir != "" {
			dirs = append(dirs, h.ScratchDir)
		}
		for _, r := range h.ScratchRules {
			dirs = append(dirs, r.Dir)
		}
	}
	return dirs
}

func hostlinkDir(cfg *policy.Config) string { return filepath.Join(stateDir(cfg), "hostlink") }

func diffDir(cfg *policy.Config) string { return filepath.Join(stateDir(cfg), "diffs") }

func hostTrees(cfg *policy.Config) []string {
	if cfg == nil || cfg.StateDB == "" {
		return nil
	}
	return append(scratchDirs(cfg), hostlinkDir(cfg), diffDir(cfg))
}

func (a *app) dynamicForbidden() ([]string, error) {
	hooks, err := a.hookRoots()
	if err != nil {
		return nil, err
	}
	return append(hooks, hostTrees(a.policy())...), nil
}

func (a *app) allRoots() []string { return mcpserver.HostRoots(a.sessions) }

type hostLink struct {
	scratch *scratch.Manager
	server  *hostlink.Server
	srv     *http.Server
	ln      net.Listener
}

func (a *app) startHostLink(cfg *policy.Config, deps *tools.Deps, addr string, base func(net.Listener) context.Context, track *inflight) (*hostLink, error) {
	dir := stateDir(cfg)
	mgr, err := scratch.NewManager(dir, func(host string) (scratch.Config, bool) {
		return scratchConfig(a.policy(), host), true
	})
	if err != nil {
		return nil, fmt.Errorf("scratch repositories: %w", err)
	}
	deps.Scratch = mgr
	deps.DiffDir = diffDir(cfg)
	srv, err := hostlink.New(hostlink.Options{
		Store: a.sessions, Committer: deps, PRs: deps, Upstreams: mcpserver.NewUpstreams(deps, a.sessions, a.pool),
		OnRevoke: a.onHostSessionRevoked, Scratch: mgr, UploadDir: filepath.Join(hostlinkDir(cfg), "uploads"),
		ClientIPHeader: cfg.Approval.ClientIPHeader,
		Limits: func(host string) hostlink.HostLimits {
			h := a.policy().RemoteHosts[host]
			return hostlink.HostLimits{
				MaxUploadBytes: scratchConfig(a.policy(), host).MaxUploadBytes,
				SessionTTL:     h.SessionTTL,
				MaxSessions:    int(h.MaxSessions),
			}
		},
		ApprovalTimeout: func() time.Duration { return cfg.Approval.Timeout },
		Profile:         func(host string) string { return a.policy().RemoteHosts[host].Profile },
	})
	if err != nil {
		return nil, errors.Join(err, mgr.Close())
	}
	ln, err := listenLoopback(addr)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("listen hosts: %w", err), srv.Shutdown(context.Background()), mgr.Close())
	}
	hs := &http.Server{
		Handler:           track.wrap(srv.Handler()),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          serverLog("hosts"),
		BaseContext:       base,
	}
	slog.Info("hostlink listening", "hosts", ln.Addr().String())
	return &hostLink{scratch: mgr, server: srv, srv: hs, ln: ln}, nil
}

func (h *hostLink) close(timeout time.Duration) error {
	return closeHostLink(h.server, h.scratch, timeout)
}

type shutdowner interface{ Shutdown(context.Context) error }

func closeHostLink(server shutdowner, db interface{ Close() error }, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		return fmt.Errorf("hostlink calls still running, scratch database left open: %w", err)
	}
	return db.Close()
}
