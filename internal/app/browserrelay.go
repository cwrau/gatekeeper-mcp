package app

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/browserrelay"
	"github.com/cwrau/gatekeeper-mcp/internal/devices"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
)

const portOwnerDepth = 0

func helperPath(cfg *policy.Config) string {
	if cfg.BrowserRelay.Helper != "" {
		return cfg.BrowserRelay.Helper
	}
	if filepath.IsAbs(os.Args[0]) {
		return filepath.Join(filepath.Dir(os.Args[0]), browserrelay.HelperName)
	}
	if p, err := exec.LookPath(browserrelay.HelperName); err == nil && filepath.IsAbs(p) {
		return p
	}
	exe, err := os.Executable()
	if err != nil {
		return browserrelay.HelperName
	}
	return filepath.Join(filepath.Dir(exe), browserrelay.HelperName)
}

func checkHelper(p string) error {
	fi, err := os.Stat(p)
	if err != nil {
		return fmt.Errorf("browser relay helper %q: %w (link it with ln -s gatekeeper %s, or set browser_relay.helper)", p, err, browserrelay.HelperName)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("browser relay helper %q is not an executable file", p)
	}
	return nil
}

func browserEnv(cfg *policy.Config) []string {
	if !cfg.BrowserRelay.Enabled() {
		return nil
	}
	return browserrelay.StdioEnv(helperPath(cfg), cfg.BrowserRelay.Socket)
}

type relayRunner struct {
	relay  *browserrelay.Relay
	server *browserrelay.Server
	done   chan error
	close  func() error
}

func (a *app) startBrowserRelay(cfg *policy.Config, al *audit.Log) (*relayRunner, error) {
	if !cfg.BrowserRelay.Enabled() {
		return nil, nil
	}
	if err := checkHelper(helperPath(cfg)); err != nil {
		return nil, err
	}
	ln, err := admin.Listen(cfg.BrowserRelay.Socket)
	if err != nil {
		return nil, fmt.Errorf("listen browser relay socket: %w", err)
	}
	a.relay = browserrelay.New(browserrelay.Options{
		Settings: func() browserrelay.Settings {
			c := a.policy()
			return browserrelay.Settings{Origins: slices.Clone(c.BrowserRelay.Origins), Opener: slices.Clone(c.BrowserRelay.LocalOpener)}
		},
		Actions: wakeRaiser{Raiser: a.actions, wake: func() { a.devices.Wake(false) }}, Audit: al, Phone: a.devices,
		Procs: browserrelay.LinuxProcs{Depth: portOwnerDepth}, Open: a.o.BrowserOpen,
	})
	r := &relayRunner{relay: a.relay, server: browserrelay.NewServer(a.relay), done: make(chan error, 1)}
	go func() { r.done <- r.server.Serve(ln) }()
	r.close = func() error {
		err := ln.Close()
		r.server.Close()
		r.relay.Stop()
		if serr := <-r.done; serr != nil {
			err = errors.Join(err, serr)
		}
		return err
	}
	slog.Info("browser login relay listening", "socket", cfg.BrowserRelay.Socket)
	return r, nil
}

func (a *app) actionDetail(id string) (string, string) {
	if a.relay == nil {
		return "", ""
	}
	return a.relay.Detail(id)
}

type wakeRaiser struct {
	browserrelay.Raiser
	wake func()
}

func (w wakeRaiser) Raise(req actions.Request) (actions.Action, bool, error) {
	a, created, err := w.Raiser.Raise(req)
	if err == nil && created {
		go w.wake()
	}
	return a, created, err
}

func (w wakeRaiser) Close(id string, o actions.Outcome) bool {
	ok := w.Raiser.Close(id, o)
	if ok {
		go w.wake()
	}
	return ok
}

func (a *app) deviceRelay() devices.Relay {
	if a.relay == nil {
		return nil
	}
	return a.relay
}
