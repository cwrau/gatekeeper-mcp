package scratch

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
)

const workRef = "refs/heads/work"

func (r *Repo) Stage(ctx context.Context, base, tree string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := r.checkBaseTree(ctx, base, tree); err != nil {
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
