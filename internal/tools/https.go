package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

var errHTTPSDetect = errors.New("git_https is on, but the forge of this remote could not be determined; try again later")

var httpsCLIs = map[string]string{"github": gitexec.HTTPSHelperGH, "gitlab": gitexec.HTTPSHelperGlab}

// httpsRepo returns repo routed for the network calls to rawURL. With git_https off it is repo
// unchanged. With it on, the remote's host (port dropped) goes through the forge detection the
// PR tools use: a host gh or glab is logged in to gets that CLI (gitexec then refuses ssh for it,
// a non-default port included), a host neither is logged in to keeps the plain ssh/https path, and
// any other detection failure refuses the call, so an outage never silently falls back to ssh.
// rawURL is the remote URL the policy already decided on; nothing else of the agent's input
// reaches the detection.
func (d *Deps) httpsRepo(ctx context.Context, cfg *policy.Config, repo gitexec.Repo, rawURL string) (gitexec.Repo, error) {
	repo.HTTPS = nil
	if !cfg.GitHTTPS {
		return repo, nil
	}
	info, err := remote.Parse(rawURL)
	if err != nil {
		return repo, fmt.Errorf("%w: %w", errHTTPSDetect, err)
	}
	if d.Facts == nil {
		return repo, fmt.Errorf("%w: no forge detection configured", errHTTPSDetect)
	}
	host, _, _ := strings.Cut(info.Host, ":")
	name, err := d.Facts.Forge(ctx, host)
	switch {
	case errors.Is(err, forge.ErrNoLogin):
		return repo, nil
	case err != nil:
		return repo, fmt.Errorf("%w: %w", errHTTPSDetect, err)
	}
	cli, ok := httpsCLIs[name]
	if !ok {
		return repo, fmt.Errorf("%w: unknown forge %q for %s", errHTTPSDetect, name, host)
	}
	repo.HTTPS = map[string]string{host: cli}
	return repo, nil
}
