package remotegit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

const (
	MaxResigned      = 50
	maxResignedTotal = 16 << 20
	defaultHaves     = 256
	haveCandidates   = 1024
)

var (
	ErrBadResign       = errors.New("invalid re-signed commit list")
	ErrNothingToBundle = errors.New("the tip is already reachable from the have commits")
)

func Haves(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, limit int) ([]string, error) {
	if limit <= 0 {
		limit = defaultHaves
	}
	limit = min(limit, maxHave)
	out, err := git(ctx, r, repo, gitexec.HardenedOpts{}, "for-each-ref", "--sort=-committerdate", "--format=%(objecttype) %(objectname)", "refs/heads", "refs/remotes")
	if err != nil {
		return nil, err
	}
	var ordered []string
	seen := map[string]bool{}
	add := func(id string) {
		if id, err := objectID(repo, id); err == nil && !seen[id] && len(ordered) < haveCandidates {
			seen[id] = true
			ordered = append(ordered, id)
		}
	}
	res, err := gitexec.RunHardened(ctx, r, repo, gitexec.HardenedOpts{}, "rev-parse", "--verify", "--quiet", "--end-of-options", "HEAD^{commit}")
	if err != nil {
		return nil, err
	}
	if res.ExitCode == 0 {
		add(res.Stdout)
	}
	for line := range strings.SplitSeq(out, "\n") {
		if kind, id, ok := strings.Cut(line, " "); ok && kind == "commit" {
			add(id)
		}
	}
	if len(ordered) == 0 {
		return nil, nil
	}
	ind, err := git(ctx, r, repo, gitexec.HardenedOpts{}, append([]string{"merge-base", "--independent"}, ordered...)...)
	if err != nil {
		return nil, err
	}
	keep := map[string]bool{}
	for l := range strings.FieldsSeq(ind) {
		if id, err := objectID(repo, l); err == nil {
			keep[id] = true
		}
	}
	var tips []string
	for _, id := range ordered {
		if keep[id] && len(tips) < limit {
			tips = append(tips, id)
		}
	}
	return tips, nil
}

func checkHaves(repo gitexec.Repo, have []string) error {
	if len(have) > maxHave {
		return fmt.Errorf("%w: too many have ids (%d, max %d)", ErrInvalidArgument, len(have), maxHave)
	}
	for _, h := range have {
		if !gitexec.ValidObjectID(h) || len(h) != repo.HexLen() {
			return fmt.Errorf("%w: have must hold full lowercase hex object ids", ErrInvalidArgument)
		}
	}
	return nil
}

func BundleTip(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, tip string, have []string, out string) error {
	if !gitexec.ValidObjectID(tip) || len(tip) != repo.HexLen() {
		return fmt.Errorf("%w: tip must be a full lowercase hex object id", ErrInvalidArgument)
	}
	if out == "" {
		return fmt.Errorf("%w: no output path", ErrInvalidArgument)
	}
	if err := checkHaves(repo, have); err != nil {
		return err
	}
	scratch, cleanup, err := gitexec.NewScratch(repo)
	if err != nil {
		return err
	}
	err = bundleTip(ctx, r, repo, scratch, tip, have, out)
	return errors.Join(err, cleanup())
}

func bundleTip(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, scratch, tip string, have []string, out string) error {
	opts := gitexec.HardenedOpts{Scratch: scratch}
	res, err := gitexec.RunHardened(ctx, r, repo, opts, "rev-parse", "--verify", "--quiet", "--end-of-options", tip+"^{commit}")
	if err != nil {
		return err
	}
	if id, ierr := objectID(repo, res.Stdout); res.ExitCode != 0 || ierr != nil || id != tip {
		return fmt.Errorf("%w: %s is not a commit of this repository", ErrInvalidArgument, tip)
	}
	known, err := existing(ctx, r, repo, scratch, have)
	if err != nil {
		return err
	}
	if len(known) > 0 {
		cnt, err := git(ctx, r, repo, opts, append([]string{"rev-list", "--count", tip, "--not"}, known...)...)
		if err != nil {
			return err
		}
		if strings.TrimSpace(cnt) == "0" {
			return ErrNothingToBundle
		}
	}
	if _, err := git(ctx, r, repo, opts, "update-ref", bundleRef, tip); err != nil {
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

func ReadTip(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, branch string) (string, error) {
	return gitexec.ResolveBranchTip(ctx, r, repo, branch)
}

func AdoptResigned(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, branch, oldTip string, res []hostproto.ResignedCommit, newTip string) error {
	return AdoptResignedVerified(ctx, r, repo, branch, oldTip, res, newTip, Verifier{})
}

type commitParts struct {
	tree    string
	parents []string
	author  string
	message []byte
}

func parseOldCommit(raw string) (commitParts, error) {
	head, msg, ok := strings.Cut(raw, "\n\n")
	if !ok {
		return commitParts{}, errors.New("no header terminator")
	}
	p := commitParts{message: []byte(msg)}
	haveTree := false
	for l := range strings.SplitSeq(head, "\n") {
		if strings.HasPrefix(l, " ") {
			continue
		}
		key, val, _ := strings.Cut(l, " ")
		switch key {
		case "tree":
			if !haveTree {
				p.tree, haveTree = val, true
			}
		case "parent":
			p.parents = append(p.parents, val)
		case "author":
			if p.author == "" {
				p.author = l
			}
		}
	}
	if !haveTree || p.author == "" {
		return commitParts{}, errors.New("no tree or author")
	}
	return p, nil
}

func parseResignedObject(obj []byte) (commitParts, error) {
	if bytes.IndexByte(obj, 0) >= 0 {
		return commitParts{}, fmt.Errorf("%w: NUL in the object", ErrInvalidCommit)
	}
	head, msg, ok := bytes.Cut(obj, []byte("\n\n"))
	if !ok {
		return commitParts{}, fmt.Errorf("%w: no header terminator", ErrInvalidCommit)
	}
	p := commitParts{message: msg}
	lines := strings.Split(string(head), "\n")
	i := 0
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "tree ") {
		return commitParts{}, fmt.Errorf("%w: no tree header first", ErrInvalidCommit)
	}
	p.tree = strings.TrimPrefix(lines[0], "tree ")
	i++
	for i < len(lines) && strings.HasPrefix(lines[i], "parent ") {
		p.parents = append(p.parents, strings.TrimPrefix(lines[i], "parent "))
		i++
	}
	if i >= len(lines) || !strings.HasPrefix(lines[i], "author ") {
		return commitParts{}, fmt.Errorf("%w: no author header after the parents", ErrInvalidCommit)
	}
	p.author = lines[i]
	i++
	if i >= len(lines) || !strings.HasPrefix(lines[i], "committer ") {
		return commitParts{}, fmt.Errorf("%w: no committer header after the author", ErrInvalidCommit)
	}
	i++
	if i == len(lines) {
		return commitParts{}, ErrUnsignedCommit
	}
	key, val, _ := strings.Cut(lines[i], " ")
	if key != "gpgsig" && key != "gpgsig-sha256" {
		return commitParts{}, fmt.Errorf("%w: unexpected header %q", ErrInvalidCommit, firstLine(key))
	}
	if strings.TrimSpace(val) == "" {
		return commitParts{}, ErrUnsignedCommit
	}
	for i++; i < len(lines); i++ {
		if !strings.HasPrefix(lines[i], " ") {
			return commitParts{}, fmt.Errorf("%w: header after the signature", ErrInvalidCommit)
		}
	}
	return p, nil
}

func validResignedID(repo gitexec.Repo, s string) bool {
	return gitexec.ValidObjectID(s) && len(s) == repo.HexLen()
}

func checkResignedList(repo gitexec.Repo, oldTip string, res []hostproto.ResignedCommit, newTip string) (olds map[string]int, err error) {
	if len(res) > MaxResigned {
		return nil, fmt.Errorf("%w: %d entries, max %d", ErrBadResign, len(res), MaxResigned)
	}
	olds = map[string]int{}
	news := map[string]int{}
	total := 0
	for i, e := range res {
		if !validResignedID(repo, e.Old) || !validResignedID(repo, e.New) {
			return nil, fmt.Errorf("%w: entry %d does not hold full lowercase hex object ids", ErrBadResign, i)
		}
		if _, dup := olds[e.Old]; dup {
			return nil, fmt.Errorf("%w: entry %d repeats an old commit", ErrBadResign, i)
		}
		if _, dup := news[e.New]; dup {
			return nil, fmt.Errorf("%w: entry %d repeats a new commit", ErrBadResign, i)
		}
		olds[e.Old], news[e.New] = i, i
		total += len(e.Object)
		if len(e.Object) > MaxCommitObject {
			return nil, fmt.Errorf("%w: entry %d is %d bytes, max %d", ErrInvalidCommit, i, len(e.Object), MaxCommitObject)
		}
	}
	for i, e := range res {
		if e.New == e.Old {
			return nil, fmt.Errorf("%w: entry %d replaces a commit by itself", ErrBadResign, i)
		}
		if _, ok := olds[e.New]; ok {
			return nil, fmt.Errorf("%w: entry %d: the new commit is an old commit of another entry", ErrBadResign, i)
		}
		if _, ok := news[e.Old]; ok {
			return nil, fmt.Errorf("%w: entry %d: the old commit is a new commit of another entry", ErrBadResign, i)
		}
	}
	if total > maxResignedTotal {
		return nil, fmt.Errorf("%w: %d bytes of commit objects, max %d", ErrInvalidCommit, total, maxResignedTotal)
	}
	if idx, ok := olds[oldTip]; !ok || res[idx].New != newTip {
		return nil, fmt.Errorf("%w: the old tip is not replaced by the new tip", ErrBadResign)
	}
	return olds, nil
}

func readOldCommits(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, oldTip string, res []hostproto.ResignedCommit) ([]commitParts, error) {
	olds := make([]commitParts, len(res))
	revs := make([]string, 0, len(res))
	for i, e := range res {
		out, err := gitexec.RunHardened(ctx, r, repo, gitexec.HardenedOpts{}, "cat-file", "commit", e.Old)
		if err != nil {
			return nil, err
		}
		if out.ExitCode != 0 {
			return nil, fmt.Errorf("%w: entry %d: the old commit is not a commit of this repository", ErrBadResign, i)
		}
		p, perr := parseOldCommit(out.Stdout)
		if perr != nil {
			return nil, fmt.Errorf("%w: entry %d: the old commit cannot be read: %w", ErrBadResign, i, perr)
		}
		olds[i] = p
		revs = append(revs, e.Old)
	}
	args := append(append([]string{"rev-list", "--count"}, revs...), "--not", oldTip)
	out, err := gitexec.RunHardened(ctx, r, repo, gitexec.HardenedOpts{}, args...)
	if err != nil {
		return nil, err
	}
	if out.ExitCode != 0 || strings.TrimSpace(out.Stdout) != "0" {
		return nil, fmt.Errorf("%w: an old commit is not part of the history of the old tip", ErrBadResign)
	}
	return olds, nil
}

func checkResignedEntries(repo gitexec.Repo, res []hostproto.ResignedCommit, index map[string]int, olds []commitParts) error {
	for i, e := range res {
		got, err := parseResignedObject(e.Object)
		if err != nil {
			return fmt.Errorf("entry %d: %w", i, err)
		}
		if recompute(repo, e.Object) != e.New {
			return fmt.Errorf("%w: entry %d: the new commit id is not the hash of the object", ErrInvalidCommit, i)
		}
		old := olds[i]
		if got.tree != old.tree {
			return fmt.Errorf("%w: entry %d: the tree differs from the old commit", ErrInvalidCommit, i)
		}
		if got.author != old.author {
			return fmt.Errorf("%w: entry %d: the author differs from the old commit", ErrInvalidCommit, i)
		}
		if !bytes.Equal(got.message, old.message) {
			return fmt.Errorf("%w: entry %d: the message differs from the old commit", ErrInvalidCommit, i)
		}
		want := make([]string, 0, len(old.parents))
		for _, p := range old.parents {
			if j, replaced := index[p]; replaced {
				if j >= i {
					return fmt.Errorf("%w: entry %d: a parent is replaced by a later entry", ErrBadResign, i)
				}
				p = res[j].New
			}
			want = append(want, p)
		}
		if !slices.Equal(got.parents, want) {
			return fmt.Errorf("%w: entry %d: the parents do not map the old commit's parents", ErrInvalidCommit, i)
		}
	}
	return nil
}

func AdoptResignedVerified(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, branch, oldTip string, res []hostproto.ResignedCommit, newTip string, verify Verifier) error {
	if err := gitsafe.ValidRef(branch); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidArgument, err)
	}
	if !validResignedID(repo, oldTip) || !validResignedID(repo, newTip) {
		return fmt.Errorf("%w: tips must be full lowercase hex object ids", ErrInvalidArgument)
	}
	if len(res) == 0 {
		if oldTip == newTip {
			return nil
		}
		return fmt.Errorf("%w: no entries but the tip changed", ErrBadResign)
	}
	index, err := checkResignedList(repo, oldTip, res, newTip)
	if err != nil {
		return err
	}
	olds, err := readOldCommits(ctx, r, repo, oldTip, res)
	if err != nil {
		return err
	}
	if err := checkResignedEntries(repo, res, index, olds); err != nil {
		return err
	}
	scratch, cleanup, err := gitexec.NewScratch(repo)
	if err != nil {
		return err
	}
	err = adoptResigned(ctx, r, repo, scratch, branch, oldTip, res, newTip, verify)
	return errors.Join(err, cleanup())
}

func writeCommitObject(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, opts gitexec.HardenedOpts, dir string, i int, e hostproto.ResignedCommit) error {
	file := filepath.Join(dir, "resigned-"+strconv.Itoa(i)+".obj")
	if err := os.WriteFile(file, e.Object, 0o600); err != nil {
		return fmt.Errorf("write commit object: %s", repo.Scrub(err.Error()))
	}
	defer os.Remove(file)
	out, err := git(ctx, r, repo, opts, "hash-object", "-t", "commit", "-w", "--", file)
	if err != nil {
		return err
	}
	got, err := objectID(repo, out)
	if err != nil {
		return err
	}
	if got != e.New {
		return fmt.Errorf("%w: git stored %s, expected %s", ErrInvalidCommit, got, e.New)
	}
	return nil
}

func adoptResigned(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, scratch, branch, oldTip string, res []hostproto.ResignedCommit, newTip string, verify Verifier) error {
	if verify.Enabled() {
		trial := gitexec.HardenedOpts{Scratch: scratch}
		for i, e := range res {
			if err := writeCommitObject(ctx, r, repo, trial, scratch, i, e); err != nil {
				return err
			}
			vargs, venv := verify.args(e.New)
			out, err := gitexec.RunHardened(ctx, r, repo, gitexec.HardenedOpts{Scratch: scratch, Env: venv}, vargs...)
			if err != nil {
				return err
			}
			if out.ExitCode != 0 {
				return fmt.Errorf("%w: entry %d: %s", ErrSignatureInvalid, i, firstLine(out.Stderr))
			}
		}
	}
	tip, err := gitexec.ResolveBranchTip(ctx, r, repo, branch)
	switch {
	case errors.Is(err, gitexec.ErrUnknownBranch):
		return fmt.Errorf("%w: the branch no longer exists", ErrBranchMoved)
	case err != nil:
		return err
	case tip != oldTip:
		return fmt.Errorf("%w: now at %s, expected %s", ErrBranchMoved, tip, oldTip)
	}
	for i, e := range res {
		if err := writeCommitObject(ctx, r, repo, gitexec.HardenedOpts{}, scratch, i, e); err != nil {
			return err
		}
	}
	out, err := gitexec.RunHardened(ctx, r, repo, gitexec.HardenedOpts{}, "update-ref", "--no-deref", "refs/heads/"+branch, newTip, oldTip)
	if err != nil {
		return err
	}
	if out.ExitCode == 0 {
		return nil
	}
	now, terr := gitexec.ResolveBranchTip(ctx, r, repo, branch)
	switch {
	case terr == nil && now != oldTip:
		return fmt.Errorf("%w: now at %s, expected %s; the re-signed commits exist, the new tip is %s", ErrBranchMoved, now, oldTip, newTip)
	case errors.Is(terr, gitexec.ErrUnknownBranch):
		return fmt.Errorf("%w: the branch no longer exists; the re-signed commits exist, the new tip is %s", ErrBranchMoved, newTip)
	}
	return fmt.Errorf("update-ref failed (exit %d): %s", out.ExitCode, strings.TrimSpace(out.Stderr))
}
