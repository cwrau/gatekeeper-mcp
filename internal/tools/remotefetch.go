package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const (
	maxFetchHave         = 256
	msgFetchFailed       = "the fetch failed"
	msgFetchTooLarge     = "the fetch result is too large"
	msgFetchUpToDate     = "Already up to date."
	msgFetchDone         = "Fetched."
	msgNoDownloadTarget  = "downloads are not enabled"
	msgFetchResultBroken = "could not store the fetch result"
)

func (d *Deps) RemoteFetch(ctx context.Context, sess session.Session, in hostproto.FetchArgs) (FetchResult, error) {
	const tool = "git_fetch"
	dt, ok := DownloadTargetFor(ctx)
	if !ok {
		return FetchResult{}, errors.New(msgNoDownloadTarget)
	}
	c, err := d.begin(sess, tool, "session_host", sess.Host, "repo_id", in.RepoID, "repo_url", remote.Display(in.RepoURL),
		"remote", in.Remote, "repo_path", in.RepoPath, "have", strconv.Itoa(len(in.Have)))
	if err != nil {
		return FetchResult{}, err
	}
	if err := validRemoteTarget(sess, in.RepoID, in.RepoURL, in.RepoPath, in.Remote); err != nil {
		return FetchResult{}, c.reject(err)
	}
	if len(in.Have) > maxFetchHave {
		return FetchResult{}, c.reject(inputErr("too many have ids (%d, max %d)", len(in.Have), maxFetchHave))
	}
	for _, h := range in.Have {
		if !isFullObjectID(h) {
			return FetchResult{}, c.reject(inputErr("have must be full lowercase object ids"))
		}
	}
	cfg, err := d.policy()
	if err != nil {
		return FetchResult{}, c.reject(err)
	}
	info, err := remote.Parse(in.RepoURL)
	if err != nil {
		return FetchResult{}, c.reject(inputErr("repo_url is not a supported remote URL"))
	}
	t := target{name: in.Remote, rawURL: in.RepoURL, info: info}
	newAction := func(ctx context.Context) policy.Action {
		return d.action(ctx, cfg, tool, sess, t, "", map[string]string{"repo_path": in.RepoPath, "remote": in.Remote})
	}
	factsFor := func(dec policy.Decision) map[string]string {
		return withPolicy(map[string]string{
			"session_host": sess.Host, "repo_id": in.RepoID, "repo_url": remote.Display(in.RepoURL), "repo": in.RepoPath,
			"remote": in.Remote, "url": t.url(), "have": strconv.Itoa(len(in.Have)),
		}, dec)
	}
	a := newAction(ctx)
	dec := cfg.Evaluate(a)
	if dec.Tier == policy.Deny || (d.Gate.Active != nil && !d.Gate.Active(sess.ID)) {
		_, err := c.do(ctx, cfg, gate.Request{
			Action: a,
			Desc:   approval.Desc{Tool: tool, Facts: factsFor(dec)},
			Run: func(context.Context) (gate.Output, error) {
				return gate.Output{}, errors.New("refused call reached its action")
			},
		})
		return FetchResult{}, err
	}
	if dec.Tier == policy.Tier2 {
		if err := c.tier2Room(); err != nil {
			return FetchResult{}, err
		}
	}
	env, release, err := c.openRemote(in.RepoID, in.RepoURL)
	if err != nil {
		return FetchResult{}, err
	}
	defer release()
	gr, err := d.httpsRepo(ctx, cfg, env.gitRepo(cfg, sess, nil, 40), in.RepoURL)
	if err != nil {
		return FetchResult{}, c.rejectErr(public(errHTTPSDetect.Error(), err))
	}
	var result FetchResult
	_, err = c.do(ctx, cfg, gate.Request{
		Action: a,
		Desc:   approval.Desc{Tool: tool, Facts: factsFor(dec)},
		Verify: func(ctx context.Context) (approval.Desc, error) {
			fresh := d.recheck(cfg, t, func() policy.Action { return newAction(ctx) })
			return approval.Desc{Tool: tool, Facts: factsFor(fresh)}, nil
		},
		Run: func(ctx context.Context) (gate.Output, error) {
			unlock, err := lockRemoteRepo(ctx, env.workTree)
			if err != nil {
				return gate.Output{}, public(msgRepoBusy, err)
			}
			defer unlock()
			res, err := d.runRemoteFetch(ctx, sess, env, gr, in, dt)
			if err != nil {
				return gate.Output{}, err
			}
			result = res
			return gate.Output{Stdout: res.Stdout}, nil
		},
	})
	if err != nil {
		return FetchResult{}, err
	}
	return result, nil
}

func (d *Deps) runRemoteFetch(ctx context.Context, sess session.Session, env remoteEnv, gr gitexec.Repo, in hostproto.FetchArgs, dt DownloadTarget) (_ FetchResult, err error) {
	defer func() { _ = env.repo.Unstage() }()
	lim, err := env.repo.BeginFetch(ctx, in.Remote, in.RepoURL)
	switch {
	case errors.Is(err, scratch.ErrQuotaExceeded):
		return FetchResult{}, public(msgQuota, err)
	case err != nil:
		return FetchResult{}, public(msgFetchFailed, err)
	}
	res, ferr, endErr := d.boundedFetch(ctx, sess, env.repo, in.Remote, lim, func(fctx context.Context, r gitexec.Runner) (gitexec.Result, error) {
		return gitexec.FetchPruned(fctx, r, gr, in.RepoURL, in.Remote)
	})
	if ferr == nil && res.ExitCode == 0 {
		defer func() {
			if err == nil {
				return
			}
			if derr := env.repo.DropRemoteTracking(context.WithoutCancel(ctx), in.Remote); derr != nil {
				slog.Warn("tracking refs of a refused fetch could not be removed", "host", sess.Host, "error", derr)
			}
		}()
	}
	switch {
	case errors.Is(endErr, scratch.ErrQuotaExceeded):
		return FetchResult{}, public(msgQuota, endErr)
	case endErr != nil:
		return FetchResult{}, public(msgFetchFailed, endErr)
	case errors.Is(ferr, scratch.ErrTooLarge):
		return FetchResult{}, public(msgFetchTooLarge, ferr)
	case ferr != nil:
		return FetchResult{}, public(msgFetchFailed, ferr)
	case res.ExitCode != 0:
		return FetchResult{}, public(msgFetchFailed, fmt.Errorf("%w: exit %d: %s", gate.ErrExitCode, res.ExitCode, res.Stderr))
	}
	branches, err := env.repo.RemoteBranches(ctx, in.Remote, hostproto.MaxBranches)
	switch {
	case errors.Is(err, scratch.ErrTooLarge):
		return FetchResult{}, public(msgFetchTooLarge, err)
	case err != nil:
		return FetchResult{}, public(msgFetchFailed, err)
	}
	err = env.repo.FetchedBundle(ctx, in.Remote, in.Have, dt.Path, dt.MaxBytes)
	switch {
	case errors.Is(err, scratch.ErrNothingToFetch):
		return FetchResult{Empty: true, Stdout: msgFetchUpToDate, Branches: branches}, nil
	case errors.Is(err, scratch.ErrQuotaExceeded):
		return FetchResult{}, public(msgQuota, err)
	case errors.Is(err, scratch.ErrTooLarge):
		return FetchResult{}, public(msgFetchTooLarge, err)
	case err != nil:
		return FetchResult{}, public(msgFetchFailed, err)
	}
	size, sum, err := hashFile(dt.Path)
	if err != nil {
		_ = os.Remove(dt.Path)
		return FetchResult{}, public(msgFetchResultBroken, err)
	}
	if size > dt.MaxBytes {
		_ = os.Remove(dt.Path)
		return FetchResult{}, public(msgFetchTooLarge, fmt.Errorf("bundle is %d bytes, limit %d", size, dt.MaxBytes))
	}
	return FetchResult{Path: dt.Path, Size: size, SHA256: sum, Stdout: msgFetchDone, Branches: branches}, nil
}

func hashFile(path string) (int64, string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, "", err
	}
	if !fi.Mode().IsRegular() {
		return 0, "", errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}
