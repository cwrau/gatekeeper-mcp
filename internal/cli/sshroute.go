package cli

import (
	"net"
	"path/filepath"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/agentid"
)

const routeTimeout = time.Second

func sshRoute(args []string, env Env) int {
	fs := newFlags("ssh-route")
	socket := fs.String("socket", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return Run(nil, env)
	}
	if *socket == "" {
		dir := env.Getenv("XDG_RUNTIME_DIR")
		if dir == "" {
			return ExitError
		}
		*socket = filepath.Join(dir, "gatekeeper", "ssh-agent.sock")
	}
	if env.Environ == nil || !agentid.Self(env.Environ()) {
		return ExitError
	}
	c, err := net.DialTimeout("unix", *socket, routeTimeout)
	if err != nil {
		return ExitError
	}
	_ = c.Close()
	return ExitOK
}
