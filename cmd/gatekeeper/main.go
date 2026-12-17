package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/app"
	"github.com/cwrau/gatekeeper-mcp/internal/browserrelay"
	"github.com/cwrau/gatekeeper-mcp/internal/cli"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
	"github.com/cwrau/gatekeeper-mcp/internal/signer"
)

func main() {
	if filepath.Base(os.Args[0]) == browserrelay.HelperName {
		os.Exit(browserrelay.RunHelper(browserrelay.HelperEnv{Args: os.Args[1:], Environ: os.Environ(), Stderr: os.Stderr}))
	}
	if filepath.Base(os.Args[0]) == pinunlock.WrapperName {
		os.Exit(runPinentry(os.Args[1:]))
	}
	if filepath.Base(os.Args[0]) == signer.HelperName {
		self, err := os.Executable()
		if err != nil {
			self = os.Args[0]
		}
		os.Exit(signer.RunHelper(signer.HelperEnv{
			Args: os.Args[1:], Environ: os.Environ(), Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Self: self,
		}))
	}
	if len(os.Args) > 1 && os.Args[1] == "pinentry" {
		os.Exit(runPinentry(os.Args[2:]))
	}
	os.Exit(cli.Run(os.Args[1:], cli.Env{
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv,
		Interactive: interactive,
		Dial:        func(socket string) cli.Client { return admin.NewUnixClient(socket) },
		Serve:       serve,
		Command:     runCommand,
		Environ:     userEnviron,
	}))
}

func runPinentry(args []string) int {
	self, err := os.Executable()
	if err != nil {
		self = os.Args[0]
	}
	return pinunlock.RunWrapper(pinunlock.WrapperEnv{
		Args: args, Environ: os.Environ(), Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
		Self: self, Exec: syscall.Exec, Dial: pinunlock.DialSocket, PID: os.Getpid(),
	})
}

// interactive: the prompt reads stdin and the facts go to stderr.
func interactive() bool { return cli.IsTerminal(os.Stdin.Fd()) && cli.IsTerminal(os.Stderr.Fd()) }

// serve runs the server until SIGINT or SIGTERM; SIGHUP reloads the config.
func serve(configPath string) error {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return app.Run(ctx, configPath)
}

func runCommand(name string, args []string, stdin io.Reader, stdout, stderr io.Writer, env []string) (int, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.Env = stdin, stdout, stderr, env
	err := cmd.Run()
	if ee, ok := errors.AsType[*exec.ExitError](err); ok && ee.ExitCode() >= 0 {
		return ee.ExitCode(), nil
	}
	return 0, err
}

func userEnviron() []string {
	env := os.Environ()
	if os.Getenv("GPG_TTY") == "" && cli.IsTerminal(os.Stdin.Fd()) {
		if tty, err := os.Readlink("/proc/self/fd/0"); err == nil && filepath.IsAbs(tty) {
			env = append(env, "GPG_TTY="+tty)
		}
	}
	return env
}
