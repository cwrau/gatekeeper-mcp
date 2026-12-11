package gitexec

import (
	"context"
	"fmt"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
)

func RemoteDefaultBranch(ctx context.Context, r Runner, repo Repo, url string) (string, error) {
	url, route, argErr := repo.routeURL(url)
	res, err := runRemote(ctx, r, repo, route, []string{"ls-remote", "--symref", "--", url, "HEAD"}, argErr)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("%w: ls-remote exit %d: %s", ErrRemote, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	branch := ""
	for _, line := range strings.Split(strings.TrimSuffix(res.Stdout, "\n"), "\n") {
		target, name, ok := strings.Cut(line, "\t")
		if !ok || name != "HEAD" {
			continue
		}
		ref, isSymref := strings.CutPrefix(target, "ref: ")
		if !isSymref {
			continue
		}
		b, isHead := strings.CutPrefix(ref, "refs/heads/")
		if !isHead || branch != "" || b == "HEAD" || gitsafe.ValidRef(b) != nil {
			return "", fmt.Errorf("%w: unexpected ls-remote output", ErrRemote)
		}
		branch = b
	}
	return branch, nil
}
