package remoteproxy

import (
	"context"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remotegit"
)

type GitOps interface {
	Haves(ctx context.Context, repo gitexec.Repo, limit int) ([]string, error)
	BundleTip(ctx context.Context, repo gitexec.Repo, tip string, have []string, out string) error
	ReadTip(ctx context.Context, repo gitexec.Repo, branch string) (string, error)
	AdoptResigned(ctx context.Context, repo gitexec.Repo, branch, oldTip string, res []hostproto.ResignedCommit, newTip string) error
	ImportFetched(ctx context.Context, repo gitexec.Repo, bundlePath, remoteName string) error
	PruneTracking(ctx context.Context, repo gitexec.Repo, remoteName string, keep []string) error
}

type realOps struct {
	git          gitexec.Runner
	verify       remotegit.Verifier
	requireLimit bool
}

func (c *Committer) ops() GitOps {
	if c.Ops != nil {
		return c.Ops
	}
	return realOps{git: c.Git, verify: c.Verify, requireLimit: c.RequireMemLimit}
}

func (o realOps) Haves(ctx context.Context, repo gitexec.Repo, limit int) ([]string, error) {
	return remotegit.Haves(ctx, o.git, repo, limit)
}

func (o realOps) BundleTip(ctx context.Context, repo gitexec.Repo, tip string, have []string, out string) error {
	return remotegit.BundleTip(ctx, o.git, repo, tip, have, out)
}

func (o realOps) ReadTip(ctx context.Context, repo gitexec.Repo, branch string) (string, error) {
	return remotegit.ReadTip(ctx, o.git, repo, branch)
}

func (o realOps) AdoptResigned(ctx context.Context, repo gitexec.Repo, branch, oldTip string, res []hostproto.ResignedCommit, newTip string) error {
	if o.verify.Enabled() {
		return remotegit.AdoptResignedVerified(ctx, o.git, repo, branch, oldTip, res, newTip, o.verify)
	}
	return remotegit.AdoptResigned(ctx, o.git, repo, branch, oldTip, res, newTip)
}

func (o realOps) PruneTracking(ctx context.Context, repo gitexec.Repo, remoteName string, keep []string) error {
	return remotegit.PruneTracking(ctx, o.git, repo, remoteName, keep)
}

func (o realOps) ImportFetched(ctx context.Context, repo gitexec.Repo, bundlePath, remoteName string) error {
	return remotegit.ImportFetchedWith(ctx, o.git, repo, bundlePath, remoteName, remotegit.ImportOptions{RequireLimit: o.requireLimit})
}
