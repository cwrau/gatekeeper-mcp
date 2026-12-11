package gitexec

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
)

const maxFetchBranches = 8

var ErrNoRemoteBranch = errors.New("the remote has no such branch")

func checkFetchBranches(branches []string) error {
	if len(branches) == 0 || len(branches) > maxFetchBranches {
		return fmt.Errorf("%w: between 1 and %d branches are required", ErrInvalidArgument, maxFetchBranches)
	}
	for i, b := range branches {
		if err := gitsafe.ValidRef(b); err != nil || b == "HEAD" || strings.HasPrefix(b, "refs/") {
			return fmt.Errorf("%w: branch %q", ErrInvalidArgument, b)
		}
		if slices.Contains(branches[:i], b) {
			return fmt.Errorf("%w: repeated branch %q", ErrInvalidArgument, b)
		}
	}
	return nil
}

func FetchBranches(ctx context.Context, r Runner, repo Repo, url, remoteName string, branches []string) (Result, error) {
	url, route, argErr := repo.routeURL(url)
	if err := gitsafe.ValidRemoteName(remoteName); err != nil {
		argErr = fmt.Errorf("%w: %w", ErrInvalidArgument, err)
	}
	if err := checkFetchBranches(branches); err != nil {
		argErr = err
	}
	args := networkFetchArgs("fetch", "--no-recurse-submodules", "--no-tags", "--", url)
	for _, b := range branches {
		args = append(args, "+refs/heads/"+b+":refs/remotes/"+remoteName+"/"+b)
	}
	res, err := runRemote(ctx, envRunner{Runner: r, extra: []string{"LC_ALL=C"}}, repo, route, args, argErr)
	if err == nil && res.ExitCode != 0 && strings.Contains(res.Stderr, "couldn't find remote ref") {
		err = ErrNoRemoteBranch
	}
	return res, err
}
