package remoteproxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remotegit"
)

const (
	releaseTimeout   = 10 * time.Second
	downloadGoneText = "the download is no longer available, retry the fetch"
	pruneFailedText  = "branches deleted on the remote could not be removed from the local repository"
)

func (c *Committer) Fetch(ctx context.Context, sess Session, in FetchInput) (string, error) {
	text, repo, err := c.fetch(ctx, sess, in)
	if err != nil {
		var fixed fixedError
		if errors.As(err, &fixed) {
			return "", err
		}
		return "", relayError(sess.PathMap, repo.WorkTree, err, fetchTimeoutText)
	}
	return text, nil
}

func (c *Committer) haves(ctx context.Context, repo gitexec.Repo) ([]string, error) {
	all, err := c.ops().Haves(ctx, repo, maxHaves)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, min(len(all), maxHaves))
	for _, h := range validTips(repo, all) {
		if len(out) < maxHaves && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out, nil
}

func (c *Committer) releaseDownload(ctx context.Context, id string) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), releaseTimeout)
	defer cancel()
	_ = c.Link.DeleteDownload(rctx, id)
}

func (c *Committer) prune(ctx context.Context, repo gitexec.Repo, remote string, branches []string) error {
	if len(branches) == 0 {
		return nil
	}
	if err := c.ops().PruneTracking(ctx, repo, remote, branches); err != nil {
		return fixedError(pruneFailedText)
	}
	return nil
}

func (c *Committer) fetch(ctx context.Context, sess Session, in FetchInput) (string, gitexec.Repo, error) {
	repo, err := c.prepare(ctx, sess, in.RepoPath)
	if err != nil {
		return "", repo, err
	}
	url, err := c.remoteURL(repo, in.Remote)
	if err != nil {
		return "", repo, err
	}
	have, err := c.haves(ctx, repo)
	if err != nil {
		return "", repo, err
	}
	callID, deadline, err := c.Link.Call(ctx, sess.RemoteID, hostproto.ToolGitFetch, hostproto.FetchArgs{
		RepoID: RepoID(repo.CommonDir, c.Host), RepoURL: url, RepoPath: in.RepoPath, Remote: in.Remote, Have: have,
	})
	if err != nil {
		return "", repo, err
	}
	st, err := c.Link.Poll(ctx, callID, deadline)
	if err != nil {
		return "", repo, err
	}
	if st.State == hostproto.StateFailed {
		return "", repo, &remoteFailure{msg: st.Error, what: "the fetch"}
	}
	if st.Output == nil {
		return "", repo, fixedError(badFetchResultText)
	}
	if len(st.Output.Branches) > 0 && remotegit.CheckBranchList(st.Output.Branches) != nil {
		return "", repo, fixedError(badFetchResultText)
	}
	if st.Output.Download == nil {
		if err := c.prune(ctx, repo, in.Remote, st.Output.Branches); err != nil {
			return "", repo, err
		}
		return upToDateText, repo, nil
	}
	info := *st.Output.Download
	defer c.releaseDownload(ctx, info.ID)
	tmp, err := os.MkdirTemp(c.TempDir, "gk-remote-")
	if err != nil {
		return "", repo, errors.New("cannot create a temporary directory")
	}
	defer os.RemoveAll(tmp)
	bundle := filepath.Join(tmp, "fetch.bundle")
	if err := c.Link.Download(ctx, info, bundle); err != nil {
		var se *StatusError
		if errors.As(err, &se) && se.Code == http.StatusNotFound {
			return "", repo, fixedError(downloadGoneText)
		}
		return "", repo, err
	}
	if err := c.ops().ImportFetched(ctx, repo, bundle, in.Remote); err != nil {
		return "", repo, fixedError(importFailedText)
	}
	if err := c.prune(ctx, repo, in.Remote, st.Output.Branches); err != nil {
		return "", repo, err
	}
	if text := Scrub(sess.PathMap, repo.WorkTree, st.Output.Stdout); text != "" {
		return text, repo, nil
	}
	return fmt.Sprintf("Fetched all branches of %s into refs/remotes/%s/.", in.Remote, in.Remote), repo, nil
}
