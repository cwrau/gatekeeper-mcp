package remotegit

import (
	"context"
	"crypto/sha1" //nolint:gosec // SHA-1 repos define object ids as SHA-1, recompute must match git
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
)

const (
	MaxCommitObject = 1 << 20
	maxMessage      = 64 << 10
	maxHave         = 4096
	bundleRef       = "refs/heads/c0"
	emptyTreeSHA1   = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	emptyTreeSHA256 = "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
)

var (
	ErrNothingToCommit  = errors.New("nothing to commit: the index equals the base tree")
	ErrBranchMoved      = errors.New("branch moved")
	ErrInvalidCommit    = errors.New("invalid commit object")
	ErrIndexChanged     = errors.New("the index changed since the snapshot")
	ErrUnsigned         = errors.New("the commit object carries no signature")
	ErrUnsignedCommit   = fmt.Errorf("%w: %w", ErrInvalidCommit, ErrUnsigned)
	ErrSignatureInvalid = errors.New("the commit signature could not be verified")
	ErrInvalidArgument  = gitexec.ErrInvalidArgument
)

type Snap struct {
	Tree   string
	Base   string
	Branch string
}

func Snapshot(ctx context.Context, r gitexec.Runner, repo gitexec.Repo) (Snap, error) {
	branch, detached, err := gitexec.HeadBranch(repo)
	if err != nil {
		return Snap{}, err
	}
	if detached {
		return Snap{}, gitexec.ErrDetachedHead
	}
	base, err := gitexec.ResolveBranchTip(ctx, r, repo, branch)
	if errors.Is(err, gitexec.ErrUnknownBranch) {
		base, err = "", nil
	}
	if err != nil {
		return Snap{}, err
	}
	baseTree := emptyTreeSHA1
	if repo.HexLen() == 64 {
		baseTree = emptyTreeSHA256
	}
	if base != "" {
		out, err := git(ctx, r, repo, gitexec.HardenedOpts{}, "rev-parse", "--verify", "--quiet", "--end-of-options", base+"^{tree}")
		if err != nil {
			return Snap{}, err
		}
		if baseTree, err = objectID(repo, out); err != nil {
			return Snap{}, err
		}
	}
	tree, err := writeTree(ctx, r, repo, "")
	if err != nil {
		return Snap{}, err
	}
	if tree == baseTree {
		return Snap{}, ErrNothingToCommit
	}
	return Snap{Tree: tree, Base: base, Branch: branch}, nil
}

func writeTree(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, scratch string) (string, error) {
	out, err := git(ctx, r, repo, gitexec.HardenedOpts{Index: true, Scratch: scratch}, "write-tree")
	if err != nil {
		return "", err
	}
	return objectID(repo, out)
}

func BuildBundle(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, snap Snap, have []string, message string, out string) error {
	if err := checkSnap(repo, snap); err != nil {
		return err
	}
	switch {
	case strings.TrimSpace(message) == "":
		return fmt.Errorf("%w: empty commit message", ErrInvalidArgument)
	case strings.ContainsRune(message, 0):
		return fmt.Errorf("%w: commit message contains NUL", ErrInvalidArgument)
	case len(message) > maxMessage:
		return fmt.Errorf("%w: commit message too large (%d bytes, max %d)", ErrInvalidArgument, len(message), maxMessage)
	case out == "":
		return fmt.Errorf("%w: no output path", ErrInvalidArgument)
	case len(have) > maxHave:
		return fmt.Errorf("%w: too many have ids (%d, max %d)", ErrInvalidArgument, len(have), maxHave)
	}
	for _, h := range have {
		if !gitexec.ValidObjectID(h) || len(h) != repo.HexLen() {
			return fmt.Errorf("%w: have must hold full lowercase hex object ids", ErrInvalidArgument)
		}
	}
	scratch, cleanup, err := gitexec.NewScratch(repo)
	if err != nil {
		return err
	}
	err = buildBundle(ctx, r, repo, scratch, snap, have, message, out)
	return errors.Join(err, cleanup())
}

func buildBundle(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, scratch string, snap Snap, have []string, message, out string) error {
	tree, err := writeTree(ctx, r, repo, scratch)
	if err != nil {
		return err
	}
	if tree != snap.Tree {
		return ErrIndexChanged
	}
	known, err := existing(ctx, r, repo, scratch, have)
	if err != nil {
		return err
	}
	opts := gitexec.HardenedOpts{Scratch: scratch, Env: []string{
		"GIT_AUTHOR_NAME=gatekeeper", "GIT_AUTHOR_EMAIL=gatekeeper@localhost", "GIT_AUTHOR_DATE=1700000000 +0000",
		"GIT_COMMITTER_NAME=gatekeeper", "GIT_COMMITTER_EMAIL=gatekeeper@localhost", "GIT_COMMITTER_DATE=1700000000 +0000",
	}}
	args := []string{"commit-tree", "--no-gpg-sign", "-m", message}
	if snap.Base != "" {
		args = append(args, "-p", snap.Base)
	}
	cout, err := git(ctx, r, repo, opts, append(args, snap.Tree)...)
	if err != nil {
		return err
	}
	c0, err := objectID(repo, cout)
	if err != nil {
		return err
	}
	if _, err := git(ctx, r, repo, opts, "update-ref", bundleRef, c0); err != nil {
		return err
	}
	tmp := filepath.Join(scratch, "out.bundle")
	bargs := []string{"bundle", "create", "--quiet", tmp, bundleRef}
	for _, k := range known {
		bargs = append(bargs, "^"+k)
	}
	if _, err := git(ctx, r, repo, opts, bargs...); err != nil {
		return err
	}
	return place(repo, tmp, out)
}

func existing(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, scratch string, have []string) ([]string, error) {
	have = slices.Compact(slices.Sorted(slices.Values(have)))
	if len(have) == 0 {
		return nil, nil
	}
	out, err := git(ctx, r, repo, gitexec.HardenedOpts{Scratch: scratch}, append([]string{"rev-list", "--no-walk", "--ignore-missing"}, have...)...)
	if err != nil {
		return nil, err
	}
	var known []string
	for l := range strings.FieldsSeq(out) {
		if id, err := objectID(repo, l); err == nil && slices.Contains(have, id) {
			known = append(known, id)
		}
	}
	return known, nil
}

func place(repo gitexec.Repo, tmp, out string) error {
	if err := os.Chmod(tmp, 0o600); err != nil {
		return fmt.Errorf("chmod bundle: %s", repo.Scrub(err.Error()))
	}
	if err := os.Rename(tmp, out); err == nil {
		return nil
	}
	src, err := os.Open(tmp)
	if err != nil {
		return fmt.Errorf("open bundle: %s", repo.Scrub(err.Error()))
	}
	defer src.Close()
	dst, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create bundle: %s", repo.Scrub(err.Error()))
	}
	_, cerr := io.Copy(dst, src)
	if err := errors.Join(cerr, dst.Chmod(0o600), dst.Close()); err != nil {
		return fmt.Errorf("write bundle: %s", repo.Scrub(err.Error()))
	}
	return nil
}

type Verifier struct {
	GnuPGHome         string
	SSHAllowedSigners string
}

func (v Verifier) Enabled() bool { return v.GnuPGHome != "" || v.SSHAllowedSigners != "" }

func (v Verifier) args(sha string) ([]string, []string) {
	if v.SSHAllowedSigners != "" {
		return []string{"-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile=" + v.SSHAllowedSigners, "verify-commit", sha}, nil
	}
	return []string{"-c", "gpg.format=openpgp", "verify-commit", sha}, []string{"GNUPGHOME=" + v.GnuPGHome}
}

func Adopt(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, snap Snap, commitObject []byte, branch string) (string, error) {
	return AdoptVerified(ctx, r, repo, snap, commitObject, branch, Verifier{})
}

func AdoptVerified(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, snap Snap, commitObject []byte, branch string, verify Verifier) (string, error) {
	if err := checkSnap(repo, snap); err != nil {
		return "", err
	}
	if err := gitsafe.ValidRef(branch); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidArgument, err)
	}
	if branch != snap.Branch {
		return "", fmt.Errorf("%w: branch %q is not the snapshot branch", ErrInvalidArgument, branch)
	}
	if len(commitObject) > MaxCommitObject {
		return "", fmt.Errorf("%w: %d bytes, max %d", ErrInvalidCommit, len(commitObject), MaxCommitObject)
	}
	if err := checkCommit(snap, commitObject); err != nil {
		return "", err
	}
	want := recompute(repo, commitObject)

	scratch, cleanup, err := gitexec.NewScratch(repo)
	if err != nil {
		return "", err
	}
	sha, err := adopt(ctx, r, repo, scratch, snap, commitObject, branch, want, verify)
	return sha, errors.Join(err, cleanup())
}

func adopt(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, scratch string, snap Snap, obj []byte, branch, want string, verify Verifier) (string, error) {
	file := filepath.Join(scratch, "commit.obj")
	if err := os.WriteFile(file, obj, 0o600); err != nil {
		return "", fmt.Errorf("write commit object: %s", repo.Scrub(err.Error()))
	}
	out, err := git(ctx, r, repo, gitexec.HardenedOpts{}, "hash-object", "-t", "commit", "-w", "--", file)
	if err != nil {
		return "", err
	}
	got, err := objectID(repo, out)
	if err != nil {
		return "", err
	}
	if got != want {
		return "", fmt.Errorf("%w: git stored %s, expected %s", ErrInvalidCommit, got, want)
	}
	if verify.Enabled() {
		vargs, venv := verify.args(got)
		res, err := gitexec.RunHardened(ctx, r, repo, gitexec.HardenedOpts{Env: venv}, vargs...)
		if err != nil {
			return "", err
		}
		if res.ExitCode != 0 {
			return "", fmt.Errorf("%w: %s", ErrSignatureInvalid, firstLine(res.Stderr))
		}
	}
	old := snap.Base
	if old == "" {
		old = strings.Repeat("0", repo.HexLen())
	}
	res, err := gitexec.RunHardened(ctx, r, repo, gitexec.HardenedOpts{}, "update-ref", "--no-deref", "refs/heads/"+branch, got, old)
	if err != nil {
		return "", err
	}
	if res.ExitCode == 0 {
		return got, nil
	}
	tip, terr := gitexec.ResolveBranchTip(ctx, r, repo, branch)
	switch {
	case terr == nil && tip != snap.Base:
		return "", fmt.Errorf("%w: now at %s, expected %s; the signed commit %s exists", ErrBranchMoved, tip, orNone(snap.Base), got)
	case errors.Is(terr, gitexec.ErrUnknownBranch) && snap.Base != "":
		return "", fmt.Errorf("%w: the branch no longer exists; the signed commit %s exists", ErrBranchMoved, got)
	}
	return "", fmt.Errorf("update-ref failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr))
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func checkSnap(repo gitexec.Repo, snap Snap) error {
	if _, err := objectID(repo, snap.Tree); err != nil {
		return fmt.Errorf("%w: tree: %w", ErrInvalidArgument, err)
	}
	if snap.Base != "" {
		if _, err := objectID(repo, snap.Base); err != nil {
			return fmt.Errorf("%w: base: %w", ErrInvalidArgument, err)
		}
	}
	if err := gitsafe.ValidRef(snap.Branch); err != nil {
		return fmt.Errorf("%w: branch: %w", ErrInvalidArgument, err)
	}
	return nil
}

func checkCommit(snap Snap, obj []byte) error {
	header, _, ok := strings.Cut(string(obj), "\n\n")
	if !ok {
		return fmt.Errorf("%w: no header terminator", ErrInvalidCommit)
	}
	var trees, parents []string
	signed := false
	for line := range strings.SplitSeq(header, "\n") {
		if strings.HasPrefix(line, " ") {
			continue
		}
		key, val, _ := strings.Cut(line, " ")
		switch key {
		case "tree":
			trees = append(trees, val)
		case "parent":
			parents = append(parents, val)
		case "gpgsig", "gpgsig-sha256":
			signed = signed || strings.TrimSpace(val) != ""
		}
	}
	if !strings.HasPrefix(header, "tree ") || len(trees) != 1 || trees[0] != snap.Tree {
		return fmt.Errorf("%w: tree does not match the snapshot", ErrInvalidCommit)
	}
	switch {
	case snap.Base == "" && len(parents) != 0:
		return fmt.Errorf("%w: commit has a parent but the branch was unborn", ErrInvalidCommit)
	case snap.Base != "" && (len(parents) != 1 || parents[0] != snap.Base):
		return fmt.Errorf("%w: parent does not match the snapshot base", ErrInvalidCommit)
	}
	if !signed {
		return ErrUnsignedCommit
	}
	return nil
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	if r := []rune(l); len(r) > 200 {
		l = string(r[:200])
	}
	return l
}

func recompute(repo gitexec.Repo, obj []byte) string {
	h := sha1.New() //nolint:gosec // SHA-1 repos define object ids as SHA-1, recompute must match git
	if repo.HexLen() == 64 {
		h = sha256.New()
	}
	h.Write([]byte("commit " + strconv.Itoa(len(obj)) + "\x00"))
	h.Write(obj)
	return hex.EncodeToString(h.Sum(nil))
}

func objectID(repo gitexec.Repo, s string) (string, error) {
	s = strings.TrimSpace(s)
	if !gitexec.ValidObjectID(s) || len(s) != repo.HexLen() {
		return "", errors.New("not a full lowercase hex object id")
	}
	return s, nil
}

func git(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, opts gitexec.HardenedOpts, args ...string) (string, error) {
	res, err := gitexec.RunHardened(ctx, r, repo, opts, args...)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("git %s failed (exit %d): %s", args[0], res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return res.Stdout, nil
}
