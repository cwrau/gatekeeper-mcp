package remoteproxy

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

const (
	maxNameBytes   = 256
	maxTitleRunes  = 256
	defaultRemote  = "origin"
	prFailureLabel = "the pull request call"
	prTimeoutText  = "main gatekeeper did not finish in time; the call may still complete there, check the pull request before retrying"
)

type PRCreateInput struct {
	RepoPath string `json:"repo_path" jsonschema:"container path of the repository"`
	Remote   string `json:"remote" jsonschema:"remote whose repository receives the PR/MR"`
	Title    string `json:"title" jsonschema:"PR/MR title"`
	Body     string `json:"body" jsonschema:"PR/MR description"`
	Base     string `json:"base" jsonschema:"target branch"`
	Head     string `json:"head" jsonschema:"source branch, or owner:branch for GitHub forks"`
	Draft    bool   `json:"draft,omitempty" jsonschema:"open as a draft"`
}

type PRCommentInput struct {
	RepoPath string `json:"repo_path" jsonschema:"container path of the repository"`
	Remote   string `json:"remote" jsonschema:"remote whose repository holds the PR/MR"`
	Number   int    `json:"number" jsonschema:"PR or MR number"`
	Body     string `json:"body" jsonschema:"comment text"`
}

type PRMergeInput struct {
	RepoPath string `json:"repo_path" jsonschema:"container path of the repository"`
	Remote   string `json:"remote" jsonschema:"remote whose repository holds the PR/MR"`
	Number   int    `json:"number" jsonschema:"PR or MR number"`
	Method   string `json:"method" jsonschema:"merge, squash or rebase"`
}

func checkField(field, s string, limit int) error {
	switch {
	case len(s) > limit:
		return fmt.Errorf("%w: %s is longer than %d bytes", errInput, field, limit)
	case !utf8.ValidString(s):
		return fmt.Errorf("%w: %s is not valid UTF-8", errInput, field)
	case strings.ContainsFunc(s, unicode.IsControl):
		return fmt.Errorf("%w: %s contains control characters", errInput, field)
	case strings.TrimSpace(s) == "":
		return fmt.Errorf("%w: %s must not be empty", errInput, field)
	}
	return nil
}

func checkBody(field, s string, required bool) error {
	switch {
	case len(s) > maxTextBytes:
		return fmt.Errorf("%w: %s is longer than %d bytes", errInput, field, maxTextBytes)
	case !utf8.ValidString(s):
		return fmt.Errorf("%w: %s is not valid UTF-8", errInput, field)
	case strings.ContainsRune(s, 0):
		return fmt.Errorf("%w: %s contains a NUL byte", errInput, field)
	case required && strings.TrimSpace(s) == "":
		return fmt.Errorf("%w: %s must not be empty", errInput, field)
	}
	return nil
}

func checkTitle(s string) error {
	if err := checkField("title", s, maxTitleRunes*utf8.UTFMax); err != nil {
		return err
	}
	if utf8.RuneCountInString(s) > maxTitleRunes {
		return fmt.Errorf("%w: title is longer than %d characters", errInput, maxTitleRunes)
	}
	return nil
}

func checkNumber(n int) error {
	if n <= 0 {
		return fmt.Errorf("%w: number must be positive", errInput)
	}
	return nil
}

func (c *Committer) remoteURL(repo gitexec.Repo, name string) (string, error) {
	if len(name) > maxNameBytes {
		return "", fmt.Errorf("%w: remote is longer than %d bytes", errInput, maxNameBytes)
	}
	if err := gitsafe.ValidRemoteName(name); err != nil {
		return "", fmt.Errorf("%w: remote: %w", errInput, err)
	}
	raw, ok := gitsafe.RemoteURLs(repo.Entries)[name]
	if !ok {
		return "", fmt.Errorf("remote %q is not configured", name)
	}
	if len(raw) > maxURLBytes || !utf8.ValidString(raw) || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("remote %q has an unsupported URL", name)
	}
	if _, err := remote.Parse(raw); err != nil {
		return "", fmt.Errorf("remote %q has an unsupported URL", name)
	}
	return remote.Display(raw), nil
}

func (c *Committer) forward(ctx context.Context, sess Session, path, remoteName, tool string, build func(url, remote string) any) (string, error) {
	name := cmp.Or(remoteName, defaultRemote)
	repo, err := c.prepare(ctx, sess, path)
	if err != nil {
		return "", relayError(sess.PathMap, repo.WorkTree, err, prTimeoutText)
	}
	raw, err := c.remoteURL(repo, name)
	if err != nil {
		return "", relayError(sess.PathMap, repo.WorkTree, err, prTimeoutText)
	}
	callID, deadline, err := c.Link.Call(ctx, sess.RemoteID, tool, build(raw, name))
	if err != nil {
		return "", relayError(sess.PathMap, repo.WorkTree, err, prTimeoutText)
	}
	st, err := c.Link.Poll(ctx, callID, deadline)
	if err != nil {
		return "", relayError(sess.PathMap, repo.WorkTree, err, prTimeoutText)
	}
	if st.State == hostproto.StateFailed {
		return "", relayError(sess.PathMap, repo.WorkTree, &remoteFailure{msg: st.Error, what: prFailureLabel}, prTimeoutText)
	}
	if st.Output == nil {
		return "", nil
	}
	return Scrub(sess.PathMap, repo.WorkTree, st.Output.Stdout), nil
}

func (c *Committer) PRCreate(ctx context.Context, sess Session, in PRCreateInput) (string, error) {
	for _, err := range []error{
		checkField("base", in.Base, maxNameBytes), checkField("head", in.Head, maxNameBytes),
		checkTitle(in.Title), checkBody("body", in.Body, false),
	} {
		if err != nil {
			return "", relayError(sess.PathMap, "", err, prTimeoutText)
		}
	}
	return c.forward(ctx, sess, in.RepoPath, in.Remote, hostproto.ToolPRCreate, func(url, name string) any {
		return hostproto.PRCreateArgs{
			RepoURL: url, RepoPath: in.RepoPath, Remote: name, Title: in.Title, Body: in.Body,
			Base: in.Base, Head: in.Head, Draft: in.Draft,
		}
	})
}

func (c *Committer) PRComment(ctx context.Context, sess Session, in PRCommentInput) (string, error) {
	for _, err := range []error{checkNumber(in.Number), checkBody("body", in.Body, true)} {
		if err != nil {
			return "", relayError(sess.PathMap, "", err, prTimeoutText)
		}
	}
	return c.forward(ctx, sess, in.RepoPath, in.Remote, hostproto.ToolPRComment, func(url, name string) any {
		return hostproto.PRCommentArgs{RepoURL: url, RepoPath: in.RepoPath, Remote: name, Number: in.Number, Body: in.Body}
	})
}

func (c *Committer) PRMerge(ctx context.Context, sess Session, in PRMergeInput) (string, error) {
	switch in.Method {
	case "merge", "squash", "rebase":
	default:
		return "", relayError(sess.PathMap, "", fmt.Errorf("%w: method must be merge, squash or rebase", errInput), prTimeoutText)
	}
	if err := checkNumber(in.Number); err != nil {
		return "", relayError(sess.PathMap, "", err, prTimeoutText)
	}
	return c.forward(ctx, sess, in.RepoPath, in.Remote, hostproto.ToolPRMerge, func(url, name string) any {
		return hostproto.PRMergeArgs{RepoURL: url, RepoPath: in.RepoPath, Remote: name, Number: in.Number, Method: in.Method}
	})
}
