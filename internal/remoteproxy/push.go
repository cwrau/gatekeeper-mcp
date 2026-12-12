package remoteproxy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remotegit"
)

const (
	ToolPush = hostproto.ToolGitPush

	maxResigned        = 50
	maxResignedObject  = 1 << 20
	maxResignedTotal   = 8 << 20
	maxHaves           = 256
	upToDateText       = "Already up to date."
	pushTimeoutText    = "main gatekeeper did not finish in time; the push may still complete there, check the remote branch before retrying"
	fetchTimeoutText   = "main gatekeeper did not finish in time; the fetch may still complete there, retry later"
	badPushResultText  = "main gatekeeper returned an invalid push result; the push may have happened, check the remote branch"
	adoptRejectedText  = "main gatekeeper returned re-signed commits that failed verification; the push may have happened, the local branch is unchanged"
	importFailedText   = "the fetched objects could not be imported; the local repository is unchanged"
	badFetchResultText = "main gatekeeper returned an invalid fetch result"
)

type PushInput struct {
	RepoPath string `json:"repo_path" jsonschema:"container path of the repository"`
	Remote   string `json:"remote" jsonschema:"name of a configured remote"`
	Branch   string `json:"branch" jsonschema:"local branch to push to the same-named remote branch"`
	Force    bool   `json:"force,omitempty" jsonschema:"force push (requires manual approval)"`
}

type FetchInput struct {
	RepoPath string `json:"repo_path" jsonschema:"container path of the repository"`
	Remote   string `json:"remote" jsonschema:"name of a configured remote"`
}

type branchMovedError struct{ tip string }

func (e *branchMovedError) Error() string {
	return fmt.Sprintf("the push happened, but the local branch moved while it ran; the remote branch now ends at %s: rebase your branch onto %s", e.tip, e.tip)
}

type fixedError string

func (e fixedError) Error() string { return string(e) }

func (c *Committer) Push(ctx context.Context, sess Session, in PushInput) (string, error) {
	text, repo, err := c.push(ctx, sess, in)
	if err != nil {
		var moved *branchMovedError
		var fixed fixedError
		switch {
		case errors.As(err, &moved), errors.As(err, &fixed):
			return "", err
		}
		return "", relayError(sess.PathMap, repo.WorkTree, err, pushTimeoutText)
	}
	return text, nil
}

func (c *Committer) push(ctx context.Context, sess Session, in PushInput) (string, gitexec.Repo, error) {
	if len(in.Branch) > maxNameBytes {
		return "", gitexec.Repo{}, fmt.Errorf("%w: branch is longer than %d bytes", errInput, maxNameBytes)
	}
	if err := gitsafe.ValidRef(in.Branch); err != nil {
		return "", gitexec.Repo{}, fmt.Errorf("%w: branch: %w", errInput, err)
	}
	repo, err := c.prepare(ctx, sess, in.RepoPath)
	if err != nil {
		return "", repo, err
	}
	url, err := c.remoteURL(repo, in.Remote)
	if err != nil {
		return "", repo, err
	}
	custom, err := c.customConfig(repo)
	if err != nil {
		return "", repo, err
	}
	tip, err := c.ops().ReadTip(ctx, repo, in.Branch)
	if err != nil {
		return "", repo, err
	}
	if !gitexec.ValidObjectID(tip) || len(tip) != repo.HexLen() {
		return "", repo, fmt.Errorf("%w: cannot resolve branch %s", errInput, in.Branch)
	}
	repoID := RepoID(repo.CommonDir, c.Host)
	tips, err := c.Link.Have(ctx, repoID, url)
	if err != nil {
		return "", repo, err
	}
	tmp, err := os.MkdirTemp(c.TempDir, "gk-remote-")
	if err != nil {
		return "", repo, errors.New("cannot create a temporary directory")
	}
	defer os.RemoveAll(tmp)
	have := validTips(repo, tips)
	var uploadID string
	if !slices.Contains(have, tip) {
		bundle := filepath.Join(tmp, "push.bundle")
		switch err := c.ops().BundleTip(ctx, repo, tip, have, bundle); {
		case errors.Is(err, remotegit.ErrNothingToBundle):
		case err != nil:
			return "", repo, err
		default:
			if uploadID, err = c.Link.Upload(ctx, repoID, url, bundle); err != nil {
				return "", repo, err
			}
			_ = os.Remove(bundle)
		}
	}
	callID, deadline, err := c.Link.Call(ctx, sess.RemoteID, ToolPush, hostproto.PushArgs{
		RepoID: repoID, RepoURL: url, UploadID: uploadID, RepoPath: in.RepoPath,
		Remote: in.Remote, Branch: in.Branch, Tip: tip, Force: in.Force, Config: custom,
	})
	if err != nil {
		return "", repo, err
	}
	st, err := c.Link.Poll(ctx, callID, deadline)
	if err != nil {
		return "", repo, err
	}
	if st.State == hostproto.StateFailed {
		return "", repo, &remoteFailure{msg: st.Error, what: "the push"}
	}
	if st.Output == nil || checkPushResult(repo, tip, st.Output) != nil {
		return "", repo, fixedError(badPushResultText)
	}
	out := st.Output
	text := Scrub(sess.PathMap, repo.WorkTree, out.Stdout)
	if len(out.Resigned) == 0 {
		return text, repo, nil
	}
	if err := c.ops().AdoptResigned(ctx, repo, in.Branch, tip, out.Resigned, out.NewTip); err != nil {
		if errors.Is(err, remotegit.ErrBranchMoved) {
			return "", repo, &branchMovedError{tip: out.NewTip}
		}
		return "", repo, fixedError(adoptRejectedText)
	}
	line := fmt.Sprintf("re-signed %d commit(s)", len(out.Resigned))
	if text == "" {
		return line, repo, nil
	}
	return text + "\n" + line, repo, nil
}

var errBadPushResult = errors.New("invalid push result")

func validID(repo gitexec.Repo, s string) bool {
	return gitexec.ValidObjectID(s) && len(s) == repo.HexLen()
}

func checkPushResult(repo gitexec.Repo, tip string, out *hostproto.CallOutput) error {
	if len(out.Resigned) == 0 {
		if out.NewTip != "" && out.NewTip != tip {
			return errBadPushResult
		}
		return nil
	}
	if len(out.Resigned) > maxResigned || !validID(repo, out.NewTip) {
		return errBadPushResult
	}
	total := 0
	olds := make(map[string]bool, len(out.Resigned))
	news := make(map[string]bool, len(out.Resigned))
	mapped := false
	for _, r := range out.Resigned {
		total += len(r.Object)
		if !validID(repo, r.Old) || !validID(repo, r.New) || len(r.Object) == 0 || len(r.Object) > maxResignedObject || total > maxResignedTotal {
			return errBadPushResult
		}
		if olds[r.Old] || news[r.New] {
			return errBadPushResult
		}
		olds[r.Old], news[r.New] = true, true
		if r.Old == tip {
			if r.New != out.NewTip {
				return errBadPushResult
			}
			mapped = true
		}
	}
	if !mapped {
		return errBadPushResult
	}
	return nil
}
