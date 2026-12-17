package gitexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	emptyTreeSHA1   = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	emptyTreeSHA256 = "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
)

type FileChange struct {
	Path    string
	Added   int
	Removed int
	Binary  bool
}

type Changes struct {
	Files     []FileChange
	FileCount int
	Added     int
	Removed   int
	Truncated bool
}

type ChangesOpts struct {
	DuringSigning bool
	Verify        bool
}

type heldRepoLock struct{}

type stdinKey struct{}

func ChangedFiles(ctx context.Context, r Runner, repo Repo, from, to string, maxFiles int, o ChangesOpts) (Changes, error) {
	sc := newScrubber(repo, "")
	argErr := checkSHA("tree", to)
	if from != "" {
		argErr = errors.Join(argErr, checkSHA("parent", from))
	}
	if argErr != nil {
		return Changes{}, sc.err(argErr)
	}
	if o.DuringSigning {
		ctx = context.WithValue(ctx, heldRepoLock{}, filepath.Clean(repo.CommonDir))
	}
	base := from
	if base == "" {
		base = emptyTreeSHA1
		if len(to) == 64 {
			base = emptyTreeSHA256
		}
	}
	if !o.Verify {
		res, err := run(ctx, envRunner{Runner: r, extra: []string{"LC_ALL=C"}}, repo, false, false, numstatArgs(base, to), nil)
		if err != nil {
			return Changes{}, err
		}
		if res.ExitCode != 0 {
			return Changes{}, sc.err(fmt.Errorf("git diff-tree failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)))
		}
		return parseNumstat(res.Stdout, maxFiles)
	}
	c, err := verifiedChanges(ctx, r, repo, from, to, base, maxFiles)
	return c, sc.err(err)
}

func numstatArgs(from, to string) []string {
	return []string{"diff-tree", "-r", "-z", "--numstat", "--no-renames", "--no-ext-diff", "--no-textconv", "--end-of-options", from, to}
}

func verifiedChanges(ctx context.Context, r Runner, repo Repo, from, to, base string, maxFiles int) (Changes, error) {
	shadowBase, err := prepareBase(repo)
	if err != nil {
		return Changes{}, err
	}
	priv, err := os.MkdirTemp(shadowBase, "gk-objects-")
	if err != nil {
		return Changes{}, fmt.Errorf("create private object store: %w", osCause(err))
	}
	defer func() { _ = os.RemoveAll(priv) }()
	format := "sha1"
	if len(to) == 64 {
		format = "sha256"
	}
	host := func(args ...string) (Result, error) {
		env := append(SafeEnv(osEnviron()), "GIT_DIR="+priv, "LC_ALL=C")
		res, err := r.Run(ctx, priv, env, "git", slices.Concat(safeArgs, args)...)
		if err == nil && res.ExitCode != 0 {
			err = fmt.Errorf("git %s failed (exit %d): %s", args[0], res.ExitCode, strings.TrimSpace(res.Stderr))
		}
		return res, err
	}
	if _, err := host("init", "-q", "--bare", "--object-format="+format, priv); err != nil {
		return Changes{}, err
	}
	packDir := filepath.Join(priv, "objects", "pack")
	copyVerified := func(name string, revs bool, in string) error {
		args := []string{"pack-objects", "-q", "--no-reuse-delta", "--no-reuse-object"}
		if revs {
			args = append(args, "--revs")
		}
		dir, err := os.MkdirTemp(shadowBase, "gk-pack-")
		if err != nil {
			return fmt.Errorf("create pack dir: %w", osCause(err))
		}
		defer func() { _ = os.RemoveAll(dir) }()
		res, err := run(context.WithValue(ctx, stdinKey{}, []byte(in)), r, repo, false, false, append(args, filepath.Join(dir, name)), nil)
		if err != nil {
			return err
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("git pack-objects failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr))
		}
		packs, err := filepath.Glob(filepath.Join(dir, name+"-*.pack"))
		if err != nil || len(packs) != 1 {
			return fmt.Errorf("git pack-objects wrote %d packs", len(packs))
		}
		dst := filepath.Join(packDir, filepath.Base(packs[0]))
		if err := os.Rename(packs[0], dst); err != nil {
			return fmt.Errorf("move pack: %w", osCause(err))
		}
		_, err = host("index-pack", dst)
		return err
	}
	if from != "" {
		if err := copyVerified("parent", false, from+"\n"); err != nil {
			return Changes{}, err
		}
		res, err := host("cat-file", "commit", from)
		if err != nil {
			return Changes{}, fmt.Errorf("the parent commit does not match its id: %w", err)
		}
		tree, ok := strings.CutPrefix(strings.SplitN(res.Stdout, "\n", 2)[0], "tree ")
		if !ok || !validSHA(tree) || len(tree) != len(to) {
			return Changes{}, errors.New("the parent commit has no valid tree")
		}
		base = tree
	}
	if base == to {
		return Changes{Files: []FileChange{}}, nil
	}
	if err := copyVerified("new", true, to+"\n^"+base+"\n"); err != nil {
		return Changes{}, err
	}
	if from != "" {
		if err := copyVerified("old", true, base+"\n^"+to+"\n"); err != nil {
			return Changes{}, err
		}
	}
	shared, err := changedObjectIDs(ctx, r, repo, base, to)
	if err != nil {
		return Changes{}, err
	}
	if len(shared) > 0 {
		if err := copyVerified("shared", false, strings.Join(shared, "\n")+"\n"); err != nil {
			return Changes{}, err
		}
	}
	res, err := host(numstatArgs(base, to)...)
	if err != nil {
		return Changes{}, fmt.Errorf("the repository's objects do not match their ids: %w", err)
	}
	return parseNumstat(res.Stdout, maxFiles)
}

func changedObjectIDs(ctx context.Context, r Runner, repo Repo, base, to string) ([]string, error) {
	args := []string{"diff-tree", "-r", "-t", "--raw", "-z", "--no-renames", "--no-abbrev", "--end-of-options", base, to}
	res, err := run(ctx, envRunner{Runner: r, extra: []string{"LC_ALL=C"}}, repo, false, false, args, nil)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("git diff-tree failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	seen := map[string]bool{}
	var ids []string
	for rec := range strings.SplitSeq(res.Stdout, "\x00") {
		meta, ok := strings.CutPrefix(rec, ":")
		if !ok {
			continue
		}
		f := strings.Fields(meta)
		if len(f) < 4 {
			continue
		}
		for side := range 2 {
			mode, id := f[side], f[2+side]
			if mode == "160000" || !validSHA(id) || strings.Trim(id, "0") == "" || seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func parseNumstat(out string, maxFiles int) (Changes, error) {
	var c Changes
	records := strings.Split(out, "\x00")
	if last := records[len(records)-1]; last != "" {
		c.Truncated = true
	}
	for _, rec := range records[:len(records)-1] {
		added, rest, ok1 := strings.Cut(rec, "\t")
		removed, path, ok2 := strings.Cut(rest, "\t")
		if !ok1 || !ok2 || path == "" {
			return Changes{}, fmt.Errorf("unexpected numstat record %q", rec)
		}
		fc := FileChange{Path: path}
		if added == "-" && removed == "-" {
			fc.Binary = true
		} else {
			a, err1 := strconv.Atoi(added)
			d, err2 := strconv.Atoi(removed)
			if err1 != nil || err2 != nil || a < 0 || d < 0 {
				return Changes{}, fmt.Errorf("unexpected numstat record %q", rec)
			}
			fc.Added, fc.Removed = a, d
		}
		c.FileCount++
		c.Added += fc.Added
		c.Removed += fc.Removed
		if len(c.Files) < maxFiles {
			c.Files = append(c.Files, fc)
		}
	}
	return c, nil
}
