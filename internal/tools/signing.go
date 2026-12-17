package tools

import (
	"context"
	"errors"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/phonesign"
	"github.com/cwrau/gatekeeper-mcp/internal/signer"
)

func signFailure(text string, err error) error {
	if ne, ok := errors.AsType[*actions.NeededError](err); ok {
		return public(text+": "+ne.Error(), err)
	}
	return public(text, err)
}

func (d *Deps) commit(ctx context.Context, repo gitexec.Repo, message string, o signer.RunOptions) (gitexec.Result, error) {
	if !d.Sign {
		return gitexec.Commit(ctx, d.Git, repo, message, false)
	}
	run, err := d.Signing.BeginWith(o)
	if err != nil {
		return gitexec.Result{}, err
	}
	defer run.End()
	res, err := gitexec.Commit(ctx, run.Runner(d.Git), repo, message, true)
	if err != nil || res.ExitCode != 0 {
		if nerr := run.Failed(); nerr != nil {
			return res, nerr
		}
	}
	return res, err
}

func (d *Deps) changesOf(repo gitexec.Repo, o gitexec.ChangesOpts) func(context.Context, string, string) (phonesign.Changes, error) {
	return func(ctx context.Context, from, to string) (phonesign.Changes, error) {
		c, err := gitexec.ChangedFiles(ctx, d.Git, repo, from, to, phonesign.MaxFiles, o)
		if err != nil {
			return phonesign.Changes{}, err
		}
		out := phonesign.Changes{FileCount: c.FileCount, Added: c.Added, Removed: c.Removed, Truncated: c.Truncated, Files: make([]phonesign.FileChange, len(c.Files))}
		for i, f := range c.Files {
			out.Files[i] = phonesign.FileChange{Path: f.Path, Added: f.Added, Removed: f.Removed, Binary: f.Binary}
		}
		return out, nil
	}
}

func (d *Deps) commitTree(ctx context.Context, repo gitexec.Repo, in gitexec.CommitTreeInput, o signer.RunOptions) (string, error) {
	if !d.Sign {
		return gitexec.CommitTree(ctx, d.Git, repo, in, false)
	}
	run, err := d.Signing.BeginWith(o)
	if err != nil {
		return "", err
	}
	defer run.End()
	sha, err := gitexec.CommitTree(ctx, run.Runner(d.Git), repo, in, true)
	if err != nil {
		if nerr := run.Failed(); nerr != nil {
			return "", nerr
		}
	}
	return sha, err
}
