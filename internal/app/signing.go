package app

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/phonesign"
	"github.com/cwrau/gatekeeper-mcp/internal/pinremote"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
	"github.com/cwrau/gatekeeper-mcp/internal/signer"
	"github.com/cwrau/gatekeeper-mcp/internal/sshagent"
	"github.com/cwrau/gatekeeper-mcp/internal/terminalpin"
)

const phoneWaitBound = 9*time.Minute + 30*time.Second

func siblingExecutable(name string) string {
	var candidates []string
	if filepath.IsAbs(os.Args[0]) {
		candidates = append(candidates, filepath.Join(filepath.Dir(os.Args[0]), name))
	}
	if p, err := exec.LookPath(name); err == nil && filepath.IsAbs(p) {
		candidates = append(candidates, p)
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), name))
	}
	for _, p := range candidates {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 { //nolint:gosec // candidates are the binary's own directory and PATH, never request input
			return p
		}
	}
	return ""
}

func pinentrySocket(adminSocket string) string {
	return filepath.Join(filepath.Dir(adminSocket), "pinentry.sock")
}

func sshAgentSocket(adminSocket string) string {
	return filepath.Join(filepath.Dir(adminSocket), "ssh-agent.sock")
}

func knownHostsFiles() []string {
	files := []string{"/etc/ssh/ssh_known_hosts"}
	if home, err := os.UserHomeDir(); err == nil {
		files = append([]string{filepath.Join(home, ".ssh", "known_hosts"), filepath.Join(home, ".ssh", "known_hosts2")}, files...)
	}
	return files
}

func sameFile(a, b string) bool {
	if a == b {
		return true
	}
	fa, err1 := os.Stat(a) //nolint:gosec // the path is gatekeeper's own SSH_AUTH_SOCK, never request input
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}

func (a *app) startSSHAgent(adminSocket, upstream string, al *audit.Log, pin *pinremote.Service, guard *signer.Guard) func() error {
	none := func() error { return nil }
	if !a.policy().Signing.PhoneEnabled() {
		return none
	}
	sock := sshAgentSocket(adminSocket)
	if !filepath.IsAbs(upstream) || sameFile(upstream, sock) {
		slog.Warn("ssh agent socket not available: SSH_AUTH_SOCK of gatekeeper must be the path of your own ssh agent", "ssh_auth_sock", upstream)
		return none
	}
	ln, err := admin.Listen(sock)
	if err != nil {
		slog.Error("ssh agent socket not available: programs pointed at it cannot log in with the card", "socket", sock, "error", err)
		return none
	}
	srv := sshagent.NewServer(sshagent.New(sshagent.Options{
		Upstream: upstream, Enabled: func() bool { return a.policy().Signing.PhoneEnabled() }, Handles: guard.Handles, PIN: pin, Tries: guard.Tries, Need: guard.Need,
		Audit: deviceAudit(al, "ssh agent"), KnownHosts: knownHostsFiles(),
	}))
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	slog.Info("ssh agent socket listening", "socket", sock, "upstream", upstream)
	return func() error {
		err := ln.Close()
		srv.Close()
		return errors.Join(err, <-done)
	}
}

type signRaiser struct {
	*actions.Registry
	wake func(push bool)
}

func (s signRaiser) Raise(req actions.Request) (actions.Action, bool, error) {
	a, created, err := s.Registry.Raise(req)
	if err == nil && created && s.wake != nil {
		go s.wake(!a.Quiet)
	}
	return a, created, err
}

type pinentryRunner struct {
	server *pinunlock.Server
	done   chan error
	close  func() error
}

func (a *app) cardGPG() *phonesign.GPG {
	return &phonesign.GPG{CardKeys: func() []string { return a.policy().Signing.CardKeys }}
}

func deviceAudit(al *audit.Log, what string) func(audit.Record) {
	return func(r audit.Record) {
		r.Time, r.Phase = time.Now(), "device"
		if err := al.Write(r); err != nil {
			slog.Warn(what+" audit write failed", "error", err)
		}
	}
}

func (a *app) newPINUnlock(al *audit.Log, g *phonesign.GPG, phone *phonesign.Service) *pinremote.Service {
	return pinremote.New(pinremote.Options{
		Key: a.sessions.PINSealKey, Rotate: a.sessions.RotatePINSealKey,
		Keys: g.Keys, Tries: g.PINTries, Describe: phone.Describe,
		Reachable: func() bool { return a.devices != nil && a.devices.ApprovalReachable() },
		Wake: func() {
			if a.devices != nil {
				a.devices.Wake(true)
			}
		},
		Actions: a.actions,
		Audit:   deviceAudit(al, "PIN unlock"),
		Timeout: func() time.Duration { return a.policy().Signing.PhoneTimeout },
	})
}

func (a *app) newPhoneSigner(al *audit.Log, g *phonesign.GPG) *phonesign.Service {
	return phonesign.New(phonesign.Options{
		Keys: g.Keys, Verify: g.Verify,
		Reachable: func() bool { return a.devices != nil && a.devices.PushReachable() },
		Wake: func() {
			if a.devices != nil {
				a.devices.Wake(true)
			}
		},
		Actions: a.actions,
		Audit:   deviceAudit(al, "phone signing"),
		Timeout: func() time.Duration { return a.policy().Signing.PhoneTimeout },
	})
}

func callerOf(pid int) signer.Who {
	c := sshagent.CallerOf(pid)
	w := signer.Who{Label: c.Name}
	if c.Service {
		w.Group = c.Group()
	}
	return w
}

func (a *app) startSigning(adminSocket string, phone *phonesign.Service, pin *pinremote.Service, g *phonesign.GPG) (*signer.Guard, func() error) {
	handles := pinunlock.NewHandles()
	helper := siblingExecutable(signer.HelperName)
	if helper == "" {
		slog.Warn("signing helper not found next to the binary: gpg runs without the 60 s bound (link it with ln -s gatekeeper " + signer.HelperName + ")")
	}
	guard := &signer.Guard{
		Handles: handles, Actions: signRaiser{Registry: a.actions, wake: a.devices.Wake},
		Helper: func() string { return helper }, Phone: phone, PIN: pin, Tries: g.PINTries, Who: callerOf,
	}
	sock := pinentrySocket(adminSocket)
	ln, err := admin.Listen(sock)
	if err != nil {
		slog.Error("pinentry wrapper socket not available: card and PIN prompts of signing runs are cancelled without a human action", "socket", sock, "error", err)
		return guard, func() error { return nil }
	}
	r := &pinentryRunner{server: pinunlock.NewServer(handles), done: make(chan error, 1)}
	r.server.SetSigner(guard, phoneWaitBound)
	r.server.SetPrompter(&terminalpin.Prompter{
		Enabled: func() bool { return a.policy().Signing.PhoneEnabled() }, Self: os.Getpid(), Look: terminalpin.Look, AgentPID: terminalpin.AgentPID,
		Unlock: pin.UnlockTerminal, Tries: g.PINTries, Report: pin.Report,
		Proof: func(ctx context.Context, serial string, signs int) (bool, error) {
			run, err := handles.Begin()
			if err != nil {
				return false, err
			}
			defer run.End()
			return g.PINProof(ctx, serial, signs, run.Env())
		},
		VerifyWanted: pin.VerifyWanted, Verified: pin.Verified,
		Verify: func(ctx context.Context, serial string, pin []byte) (bool, error) {
			return g.VerifyPIN(ctx, handles, serial, pin)
		},
	}, phoneWaitBound)
	go func() { r.done <- r.server.Serve(ln) }()
	r.close = func() error {
		err := ln.Close()
		r.server.Close()
		if serr := <-r.done; serr != nil {
			err = errors.Join(err, serr)
		}
		return err
	}
	slog.Info("pinentry wrapper socket listening", "socket", sock)
	return guard, r.close
}
