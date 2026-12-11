package gitexec

import (
	"context"
	"fmt"

	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
)

func FetchPruned(ctx context.Context, r Runner, repo Repo, url, remoteName string) (Result, error) {
	url, route, argErr := repo.routeURL(url)
	if err := gitsafe.ValidRemoteName(remoteName); err != nil {
		argErr = fmt.Errorf("%w: %w", ErrInvalidArgument, err)
	}
	spec := "+refs/heads/*:refs/remotes/" + remoteName + "/*"
	return runRemote(ctx, r, repo, route, networkFetchArgs("fetch", "--prune", "--no-recurse-submodules", "--no-tags", "--", url, spec), argErr)
}
