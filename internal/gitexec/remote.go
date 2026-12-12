package gitexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const scratchPrefix = "gk-scratch-"

type HardenedOpts struct {
	Index   bool
	Scratch string
	Env     []string
}

func ValidObjectID(s string) bool { return validSHA(s) }

func (repo Repo) HexLen() int {
	_, n := shadowConfig(repo.Entries)
	return n
}

func HeadBranch(repo Repo) (branch string, detached bool, err error) {
	sc := newScrubber(repo, "")
	if err := repo.checkPaths(); err != nil {
		return "", false, sc.err(err)
	}
	if err := repo.checkResolved(); err != nil {
		return "", false, sc.err(err)
	}
	head, detached, err := readHead(repo.GitDir, repo.HexLen())
	if err != nil {
		return "", false, sc.err(err)
	}
	if detached {
		return "", true, nil
	}
	return strings.TrimSuffix(strings.TrimPrefix(head, "ref: refs/heads/"), "\n"), false, nil
}

func NewScratch(repo Repo) (dir string, cleanup func() error, err error) {
	sc := newScrubber(repo, "")
	if err := repo.checkPaths(); err != nil {
		return "", nil, sc.err(err)
	}
	base, err := prepareBase(repo)
	if err != nil {
		return "", nil, sc.err(err)
	}
	dir, err = os.MkdirTemp(base, scratchPrefix)
	if err != nil {
		return "", nil, sc.err(fmt.Errorf("create scratch dir: %w", osCause(err)))
	}
	cleanup = func() error { return sc.err(os.RemoveAll(dir)) }
	fail := func(err error) (string, func() error, error) {
		return "", nil, errors.Join(sc.err(err), cleanup())
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // directory: owner-only rwx, git needs the search bit
		return fail(fmt.Errorf("chmod scratch dir: %w", osCause(err)))
	}
	for _, d := range []string{"objects", "objects/info", "refs"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			return fail(fmt.Errorf("create scratch %s: %w", d, osCause(err)))
		}
	}
	alt := filepath.Join(repo.CommonDir, "objects") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "objects", "info", "alternates"), []byte(alt), 0o600); err != nil {
		return fail(fmt.Errorf("write scratch alternates: %w", osCause(err)))
	}
	return dir, cleanup, nil
}

func RunHardened(ctx context.Context, r Runner, repo Repo, opts HardenedOpts, args ...string) (Result, error) {
	var shadow string
	res, err := runHardened(ctx, r, repo, opts, args, &shadow)
	sc := newScrubber(repo, shadow)
	res.Stdout, res.Stderr = sc.scrub(res.Stdout), sc.scrub(res.Stderr)
	return res, sc.err(err)
}

func runHardened(ctx context.Context, r Runner, repo Repo, opts HardenedOpts, args []string, shadowOut *string) (res Result, err error) {
	if err := repo.checkPaths(); err != nil {
		return Result{}, err
	}
	kv, hexLen := shadowConfig(repo.Entries)
	base, err := prepareBase(repo)
	if err != nil {
		return Result{}, err
	}
	if opts.Scratch != "" {
		if filepath.Dir(opts.Scratch) != base || !strings.HasPrefix(filepath.Base(opts.Scratch), scratchPrefix) {
			return Result{}, fmt.Errorf("%w: scratch dir is not a scratch dir of this repository", ErrShadowBase)
		}
	}
	shadow, err := os.MkdirTemp(base, "gk-")
	if err != nil {
		return Result{}, fmt.Errorf("create shadow git dir: %w", osCause(err))
	}
	*shadowOut = shadow
	defer func() {
		if rerr := os.RemoveAll(shadow); rerr != nil {
			err = errors.Join(err, fmt.Errorf("remove shadow git dir: %w", osCause(rerr)))
		}
	}()
	if err := prepareShadow(ctx, shadow, base, kv, nil); err != nil {
		return Result{}, err
	}

	unlock, err := lockRepo(ctx, repo.CommonDir)
	if err != nil {
		return Result{}, err
	}
	defer unlock()
	if err := repo.checkResolved(); err != nil {
		return Result{}, err
	}
	snap, err := repo.identity(opts.Index)
	if err != nil {
		return Result{}, err
	}
	packed, err := checkLayout(repo, opts.Index)
	if err != nil {
		return Result{}, err
	}
	head, _, err := readHead(repo.GitDir, hexLen)
	if err != nil {
		return Result{}, err
	}
	if err := repo.checkIdentity(snap); err != nil {
		return Result{}, err
	}
	if opts.Scratch == "" {
		err = linkShadow(shadow, repo, head, packed)
	} else {
		err = linkScratch(shadow, opts.Scratch, head)
	}
	if err != nil {
		return Result{}, err
	}

	env := append(SafeEnv(osEnviron()), "GIT_PROTOCOL_FROM_USER=0", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_DIR="+shadow, "GIT_WORK_TREE="+repo.WorkTree)
	if opts.Index {
		env = append(env, "GIT_INDEX_FILE="+filepath.Join(repo.GitDir, "index"))
	}
	env = append(env, opts.Env...)
	argv := append(append([]string{}, safeArgs...), args...)
	if testCheckHook != nil {
		testCheckHook(checkBeforeExec)
	}
	if err := repo.checkIdentity(snap); err != nil {
		return Result{}, err
	}
	res, err = r.Run(ctx, repo.WorkTree, env, "git", argv...)
	if testCheckHook != nil {
		testCheckHook(checkAfterExit)
	}
	if terr := repo.checkIdentity(snap); terr != nil {
		return res, errors.Join(fmt.Errorf("%w; the git operation may already have taken effect", terr), err)
	}
	return res, err
}

func linkScratch(shadow, scratch, head string) error {
	if err := os.WriteFile(filepath.Join(shadow, "HEAD"), []byte(head), 0o600); err != nil {
		return fmt.Errorf("write shadow HEAD: %w", osCause(err))
	}
	for _, l := range []string{"objects", "refs"} {
		if err := os.Symlink(filepath.Join(scratch, l), filepath.Join(shadow, l)); err != nil {
			return fmt.Errorf("link shadow %s: %w", l, osCause(err))
		}
	}
	return nil
}
