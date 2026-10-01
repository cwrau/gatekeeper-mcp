package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/app"
	"github.com/cwrau/gatekeeper-mcp/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], cli.Env{
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv,
		Interactive: interactive,
		Dial:        func(socket string) cli.Client { return admin.NewUnixClient(socket) },
		Serve:       serve,
	}))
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
