package remoteproxy

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/pathmap"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
	"github.com/cwrau/gatekeeper-mcp/internal/remotegit"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const (
	ToolCommit    = "git_commit"
	shadowDirName = ".gatekeeper-shadow"
	maxTextBytes  = 16 << 10
	maxURLBytes   = 2048

	maxConfigEntries = 64
	maxConfigKey     = 256
	maxConfigValue   = 4 << 10
)

var (
	errInput       = errors.New("invalid input")
	errReachable   = errors.New("shadow directory would be reachable from the sandbox: map a narrower root")
	errBadResponse = errors.New("main gatekeeper returned an invalid commit")
)

type CommitInput struct {
	RepoPath string `json:"repo_path" jsonschema:"container path of the repository"`
	Message  string `json:"message" jsonschema:"commit message"`
}

type Link interface {
	Have(ctx context.Context, repoID, repoURL string) ([]string, error)
	Upload(ctx context.Context, repoID, repoURL, bundlePath string) (string, error)
	Call(ctx context.Context, session, tool string, args any) (string, time.Duration, error)
	Poll(ctx context.Context, callID string, deadline time.Duration) (hostproto.CallStatus, error)
	Download(ctx context.Context, info hostproto.DownloadInfo, dest string) error
	DeleteDownload(ctx context.Context, id string) error
}

type Committer struct {
	Host    string
	Link    Link
	Git     gitexec.Runner
	TempDir string
	Roots   func() []string
	Ops     GitOps

	ConfigAllow     []string
	Verify          remotegit.Verifier
	RequireMemLimit bool
}

func checkMessage(s string) error {
	switch {
	case len(s) > maxTextBytes:
		return fmt.Errorf("%w: message is longer than %d bytes", errInput, maxTextBytes)
	case !utf8.ValidString(s):
		return fmt.Errorf("%w: message is not valid UTF-8", errInput)
	case strings.ContainsRune(s, 0):
		return fmt.Errorf("%w: message contains a NUL byte", errInput)
	case strings.TrimSpace(s) == "":
		return fmt.Errorf("%w: message must not be empty", errInput)
	}
	return nil
}

func within(root, p string) bool {
	return p == root || strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/")
}

func shadowBase(pm []session.PathPair, others []string, root string) (string, error) {
	base := filepath.Join(filepath.Dir(root), shadowDirName)
	hosts := slices.Clone(others)
	for _, p := range pm {
		hosts = append(hosts, p.Host)
	}
	for _, h := range hosts {
		if !filepath.IsAbs(h) {
			return "", errors.New("mapped root is not absolute")
		}
		roots := []string{filepath.Clean(h)}
		if r, err := filepath.EvalSymlinks(h); err == nil {
			roots = append(roots, r)
		}
		for _, r := range roots {
			if within(r, base) || within(base, r) {
				return "", errReachable
			}
		}
	}
	return base, nil
}

func (c *Committer) prepare(ctx context.Context, sess Session, containerPath string) (gitexec.Repo, error) {
	if len(containerPath) > maxPathBytes {
		return gitexec.Repo{}, fmt.Errorf("%w: repo_path is too long", errInput)
	}
	hostRepo, err := pathmap.Resolve(sess.PathMap, containerPath)
	if err != nil {
		return gitexec.Repo{}, err
	}
	gitDir, commonDir, err := pathmap.GitDirs(sess.PathMap, hostRepo)
	if err != nil {
		return gitexec.Repo{}, err
	}
	root, err := pathmap.RootOf(sess.PathMap, commonDir)
	if err != nil {
		return gitexec.Repo{}, err
	}
	var others []string
	if c.Roots != nil {
		others = c.Roots()
	}
	base, err := shadowBase(sess.PathMap, others, root)
	if err != nil {
		return gitexec.Repo{}, err
	}
	entries, bare, err := gitsafe.LoadRepoConfigFull(ctx, gitDir, commonDir)
	if err != nil {
		return gitexec.Repo{}, err
	}
	if err := gitsafe.CheckConfig(entries, c.ConfigAllow); err != nil {
		return gitexec.Repo{}, err
	}
	mapped := slices.Clone(others)
	for _, p := range sess.PathMap {
		mapped = append(mapped, p.Host)
	}
	return gitexec.Repo{
		WorkTree: hostRepo, GitDir: gitDir, CommonDir: commonDir, Entries: entries,
		ShadowBase: base, Root: root, MappedRoots: mapped, BareEntries: bare,
	}, nil
}

func (c *Committer) customConfig(repo gitexec.Repo) (map[string]string, error) {
	idx := gitsafe.CopyableIndexes(repo.Entries, c.ConfigAllow)
	if len(idx) == 0 {
		return nil, nil
	}
	if len(idx) > maxConfigEntries {
		return nil, fmt.Errorf("%w: %d repository config keys to send, at most %d", errInput, len(idx), maxConfigEntries)
	}
	out := make(map[string]string, len(idx))
	for _, i := range idx {
		e := repo.Entries[i]
		if len(e.Key) > maxConfigKey || len(e.Value) > maxConfigValue {
			return nil, fmt.Errorf("%w: a repository config key to send is larger than %d (key) or %d (value) bytes", errInput, maxConfigKey, maxConfigValue)
		}
		v := e.Value
		if i < len(repo.BareEntries) && repo.BareEntries[i] {
			v = "true"
		}
		out[e.Key] = v
	}
	return out, nil
}

func RepoID(commonDir, host string) string {
	sum := sha256.Sum256([]byte(commonDir + "\x00" + host))
	return hex.EncodeToString(sum[:])[:32]
}

func validTips(repo gitexec.Repo, tips []string) []string {
	var out []string
	for _, t := range tips {
		if gitexec.ValidObjectID(t) && len(t) == repo.HexLen() {
			out = append(out, t)
		}
	}
	return out
}

func originURL(entries []gitsafe.Entry) string {
	u := gitsafe.RemoteURLs(entries)["origin"]
	if len(u) > maxURLBytes || !utf8.ValidString(u) || strings.IndexFunc(u, unicode.IsControl) >= 0 {
		return ""
	}
	if _, err := remote.Parse(u); err != nil {
		return ""
	}
	return remote.Display(u)
}

func (c *Committer) Commit(ctx context.Context, sess Session, in CommitInput) (string, error) {
	text, repo, err := c.commit(ctx, sess, in)
	if err != nil {
		return "", c.agentError(sess, repo, err)
	}
	return text, nil
}

func (c *Committer) commit(ctx context.Context, sess Session, in CommitInput) (string, gitexec.Repo, error) {
	if err := checkMessage(in.Message); err != nil {
		return "", gitexec.Repo{}, err
	}
	repo, err := c.prepare(ctx, sess, in.RepoPath)
	if err != nil {
		return "", repo, err
	}
	custom, err := c.customConfig(repo)
	if err != nil {
		return "", repo, err
	}
	snap, err := remotegit.Snapshot(ctx, c.Git, repo)
	if err != nil {
		return "", repo, err
	}
	repoID := RepoID(repo.CommonDir, c.Host)
	repoURL := originURL(repo.Entries)
	tips, err := c.Link.Have(ctx, repoID, repoURL)
	if err != nil {
		return "", repo, err
	}
	tmp, err := os.MkdirTemp(c.TempDir, "gk-remote-")
	if err != nil {
		return "", repo, errors.New("cannot create a temporary directory")
	}
	defer os.RemoveAll(tmp)
	bundle := filepath.Join(tmp, "commit.bundle")
	if err := remotegit.BuildBundle(ctx, c.Git, repo, snap, validTips(repo, tips), in.Message, bundle); err != nil {
		return "", repo, err
	}
	uploadID, err := c.Link.Upload(ctx, repoID, repoURL, bundle)
	if err != nil {
		return "", repo, err
	}
	_ = os.Remove(bundle)
	callID, deadline, err := c.Link.Call(ctx, sess.RemoteID, ToolCommit, hostproto.CommitArgs{
		RepoID: repoID, RepoURL: repoURL, UploadID: uploadID,
		Base: snap.Base, Tree: snap.Tree, Message: in.Message, Branch: snap.Branch, Config: custom,
	})
	if err != nil {
		return "", repo, err
	}
	st, err := c.Link.Poll(ctx, callID, deadline)
	if err != nil {
		return "", repo, err
	}
	if st.State == hostproto.StateFailed {
		return "", repo, &remoteFailure{msg: st.Error}
	}
	if st.Output == nil || len(st.Output.CommitObject) == 0 {
		return "", repo, errBadResponse
	}
	sha, err := remotegit.AdoptVerified(ctx, c.Git, repo, snap, st.Output.CommitObject, snap.Branch, c.Verify)
	if err != nil {
		return "", repo, err
	}
	return c.summary(ctx, repo, snap.Branch, sha, in.Message), repo, nil
}

type remoteFailure struct{ msg, what string }

func (e *remoteFailure) Error() string {
	if strings.TrimSpace(e.msg) == "" {
		return "main gatekeeper refused or failed " + cmp.Or(e.what, "the commit")
	}
	return "main gatekeeper: " + e.msg
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	if r := []rune(l); len(r) > 200 {
		l = string(r[:200])
	}
	return l
}

func (c *Committer) summary(ctx context.Context, repo gitexec.Repo, branch, sha, message string) string {
	text := fmt.Sprintf("[%s %s] %s", branch, sha[:min(len(sha), 12)], firstLine(message))
	res, err := gitexec.RunHardened(ctx, c.Git, repo, gitexec.HardenedOpts{}, "show", "--no-ext-diff", "--no-textconv", "--shortstat", "--format=", sha)
	if err == nil && res.ExitCode == 0 {
		if stat := strings.TrimSpace(res.Stdout); stat != "" && len(stat) < 256 {
			text += "\n" + stat
		}
	}
	return text
}

const commitTimeoutText = "main gatekeeper did not finish in time; the commit may still complete there, check the branch before retrying"

func (c *Committer) agentError(sess Session, repo gitexec.Repo, err error) error {
	if errors.Is(err, remotegit.ErrNothingToCommit) {
		return errors.New("nothing to commit: stage changes first")
	}
	return relayError(sess.PathMap, repo.WorkTree, err, commitTimeoutText)
}

func relayError(pm []session.PathPair, workTree string, err error, timeoutText string) error {
	var se *StatusError
	switch {
	case errors.Is(err, ErrUnreachable):
		return errors.New(ErrUnreachable.Error())
	case errors.Is(err, ErrPollTimeout):
		return errors.New(timeoutText)
	case errors.As(err, &se) && (se.Code == 401 || se.Code == 403):
		return errors.New("main gatekeeper refused this host or session (authentication failed)")
	case errors.As(err, &se) && se.Code == 404 && se.Message == hostproto.UnknownUpstreamText:
		return errors.New("upstream no longer available")
	case errors.As(err, &se) && se.Code == 404:
		return errors.New("main gatekeeper does not know this session; register it again")
	case errors.As(err, &se) && se.Message != "":
		return errors.New("main gatekeeper: " + Scrub(pm, workTree, se.Message))
	case errors.As(err, &se):
		return fmt.Errorf("main gatekeeper answered HTTP %d", se.Code)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	}
	return errors.New(Scrub(pm, workTree, err.Error()))
}
