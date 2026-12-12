package scratch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

const (
	workRef        = "refs/heads/work"
	maxTreeListing = 16 << 20
)

func (r *Repo) Stage(ctx context.Context, base, tree string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := r.checkBaseTree(ctx, base, tree); err != nil {
		return err
	}
	defer r.m.Invalidate(r.host)
	if err := r.checkRoom(ctx, tree); err != nil {
		return err
	}
	if base == "" {
		if _, err := r.git(ctx, runOpts{}, "update-ref", "-d", workRef); err != nil {
			return fmt.Errorf("stage: %w", err)
		}
	} else if _, err := r.git(ctx, runOpts{}, "update-ref", workRef, base); err != nil {
		return fmt.Errorf("stage: %w", err)
	}
	if _, err := r.git(ctx, runOpts{}, "symbolic-ref", "HEAD", workRef); err != nil {
		return fmt.Errorf("stage: %w", err)
	}
	if err := r.wipeWorktree(); err != nil {
		return fmt.Errorf("stage: %w", err)
	}
	if _, err := r.git(ctx, runOpts{extraEnv: []string{"GIT_ATTR_SOURCE=" + emptyTree}}, "-c", "core.symlinks=false", "read-tree", "--reset", "-u", tree); err != nil {
		return fmt.Errorf("stage: %w", err)
	}
	if _, err := r.git(ctx, runOpts{}, "clean", "-ffdx", "-q"); err != nil {
		return fmt.Errorf("stage: %w", err)
	}
	return nil
}

func (r *Repo) CheckRoom(ctx context.Context, tree string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.checkRoom(ctx, tree)
}

func (r *Repo) checkRoom(ctx context.Context, tree string) error {
	footprint, err := r.checkTreeSize(ctx, tree)
	if err != nil {
		return err
	}
	return r.m.ensureRoom(r.cfg, r.host, footprint, r.Dir)
}

func (r *Repo) Unstage() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.m.Invalidate(r.host)
	return r.wipeWorktree()
}

func (r *Repo) checkTreeSize(ctx context.Context, tree string) (int64, error) {
	limit := r.cfg.maxScratch() / 2
	maxEntries := r.cfg.maxTreeEntries()
	out, err := r.git(ctx, runOpts{outputCap: maxTreeListing}, "ls-tree", "-r", "-t", "-l", "-z", tree)
	if _, ok := errors.AsType[*outputLimitError](err); ok {
		return 0, fmt.Errorf("%w: tree has more than %d entries", ErrQuotaExceeded, maxEntries)
	}
	if err != nil {
		return 0, fmt.Errorf("stage: %w", err)
	}
	var total, footprint int64
	var entries int
	for entry := range bytes.SplitSeq(out, []byte{0}) {
		meta, _, _ := bytes.Cut(entry, []byte{'\t'})
		fields := bytes.Fields(meta)
		if len(fields) != 4 {
			continue
		}
		entries++
		if entries > maxEntries {
			return 0, fmt.Errorf("%w: tree has more than %d entries", ErrQuotaExceeded, maxEntries)
		}
		footprint += entryFootprint
		if n, err := strconv.ParseInt(string(fields[3]), 10, 64); err == nil {
			total += n
			footprint += (n + entryFootprint - 1) / entryFootprint * entryFootprint
		}
	}
	if total > limit {
		return 0, &TooLargeError{What: "tree", Size: total, Limit: limit}
	}
	return footprint, nil
}

func (r *Repo) wipeWorktree() error {
	entries, err := os.ReadDir(r.Dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() == ".git" {
			continue
		}
		if err := os.RemoveAll(filepath.Join(r.Dir, e.Name())); err != nil {
			return err
		}
	}
	if err := os.Remove(filepath.Join(r.gitDir(), "index")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
