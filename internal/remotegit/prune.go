package remotegit

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
)

const MaxBranchNames = 1000

var (
	ErrInvalidBranchList = errors.New("invalid branch list")
	ErrPrune             = errors.New("could not remove stale tracking refs")
)

func CheckBranchList(branches []string) error {
	if len(branches) > MaxBranchNames {
		return fmt.Errorf("%w: %d names, max %d", ErrInvalidBranchList, len(branches), MaxBranchNames)
	}
	seen := make(map[string]bool, len(branches))
	for _, b := range branches {
		if err := gitsafe.ValidRef(b); err != nil || b == "HEAD" || strings.HasPrefix(b, "refs/") {
			return fmt.Errorf("%w: unusable branch name", ErrInvalidBranchList)
		}
		if seen[b] {
			return fmt.Errorf("%w: repeated branch name", ErrInvalidBranchList)
		}
		seen[b] = true
	}
	return nil
}

func PruneTracking(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, remoteName string, keep []string) error {
	if err := gitsafe.ValidRemoteName(remoteName); err != nil || strings.HasSuffix(remoteName, ".") {
		return fmt.Errorf("%w: invalid remote name", ErrInvalidArgument)
	}
	if err := CheckBranchList(keep); err != nil {
		return err
	}
	prefix := "refs/remotes/" + remoteName + "/"
	refs, err := trackingRefs(ctx, r, repo, prefix)
	if err != nil {
		return err
	}
	var errs []error
	for ref := range refs {
		name := strings.TrimPrefix(ref, prefix)
		if name == "" || name == "HEAD" || slices.Contains(keep, name) {
			continue
		}
		if _, err := git(ctx, r, repo, gitexec.HardenedOpts{}, "update-ref", "--no-deref", "-d", ref); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: %w", ErrPrune, errors.Join(errs...))
	}
	return nil
}
