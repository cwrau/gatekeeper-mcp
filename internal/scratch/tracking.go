package scratch

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
)

func trackingRef(remoteName, branch string) (string, error) {
	if err := gitsafe.ValidRemoteName(remoteName); err != nil {
		return "", err
	}
	if err := gitsafe.ValidRef(branch); err != nil || strings.HasPrefix(branch, "refs/") || branch == "HEAD" {
		return "", fmt.Errorf("invalid branch name %q", branch)
	}
	return "refs/remotes/" + remoteName + "/" + branch, nil
}

func (r *Repo) commitTip(ctx context.Context, ref string) (string, bool, error) {
	out, err := r.git(ctx, runOpts{}, "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	if err != nil {
		var ge *gitError
		if errors.As(err, &ge) && ge.code == 1 {
			return "", false, nil
		}
		return "", false, err
	}
	sha := strings.TrimSpace(string(out))
	if err := checkSHA("tracking tip", sha); err != nil {
		return "", false, err
	}
	return sha, true, nil
}

func (r *Repo) TrackingTips(ctx context.Context, remoteName string, branches []string) ([]string, error) {
	refs := make([]string, 0, len(branches))
	for _, b := range branches {
		ref, err := trackingRef(remoteName, b)
		if err != nil {
			return nil, err
		}
		refs = append(refs, ref)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m.touch(r.Dir)
	var tips []string
	for _, ref := range refs {
		sha, ok, err := r.commitTip(ctx, ref)
		if err != nil {
			return nil, err
		}
		if ok {
			tips = append(tips, sha)
		}
	}
	return tips, nil
}

func (r *Repo) SetTracking(ctx context.Context, remoteName, branch, sha string) error {
	ref, err := trackingRef(remoteName, branch)
	if err != nil {
		return err
	}
	if err := checkSHA("tracking tip", sha); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m.touch(r.Dir)
	kind, err := r.ObjectKind(ctx, sha)
	if err != nil {
		return err
	}
	if kind != "commit" {
		return fmt.Errorf("object %s is a %s, not a commit", sha, kind)
	}
	if _, err := r.git(ctx, runOpts{}, "update-ref", "--no-deref", ref, sha); err != nil {
		return fmt.Errorf("set tracking ref: %w", err)
	}
	return nil
}
