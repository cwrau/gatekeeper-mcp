package scratch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
)

type FetchLimits struct {
	Limiter   string
	FileBytes int64
	MemBytes  int64
	tempFiles map[string]bool
	release   func()
	repo      *Repo
}

func (r *Repo) tempObjectFiles() (map[string]bool, error) {
	objects := filepath.Join(r.gitDir(), "objects")
	found := map[string]bool{}
	err := filepath.WalkDir(objects, func(path string, d fs.DirEntry, err error) error {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil
		case err != nil:
			return err
		case !d.Type().IsRegular():
			return nil
		}
		name := d.Name()
		packTemp := filepath.Dir(path) == filepath.Join(objects, "pack") &&
			(strings.HasPrefix(name, "tmp_pack_") || strings.HasPrefix(name, "tmp_idx_") || strings.HasPrefix(name, "tmp_rev_"))
		if packTemp || strings.HasPrefix(name, "tmp_obj_") {
			found[path] = true
		}
		return nil
	})
	return found, err
}

func (r *Repo) RemoveFetchTemps(lim FetchLimits) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.m.Invalidate(r.host)
	now, err := r.tempObjectFiles()
	if err != nil {
		return err
	}
	var errs []error
	for path := range now {
		if lim.tempFiles[path] {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (r *Repo) DropRemoteTracking(ctx context.Context, remoteName string) error {
	if err := gitsafe.ValidRemoteName(remoteName); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m.touch(r.Dir)
	defer r.m.Invalidate(r.host)
	return r.dropNamespace(ctx, remoteName)
}

func hexSum(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (r *Repo) bindPath(remoteName string) string {
	return filepath.Join(r.gitDir(), "gk-remote-urls", hexSum(remoteName))
}

func (r *Repo) deleteRefList(ctx context.Context, refs []string) error {
	if len(refs) == 0 {
		return nil
	}
	var tx strings.Builder
	for _, ref := range refs {
		tx.WriteString("delete " + ref + "\n")
	}
	_, err := r.git(ctx, runOpts{stdin: []byte(tx.String())}, "update-ref", "--stdin")
	return err
}

func (r *Repo) dropNamespace(ctx context.Context, remoteName string) error {
	prefix := "refs/remotes/" + remoteName + "/"
	out, err := r.git(ctx, runOpts{}, "for-each-ref", "--format=%(refname)", prefix)
	if err != nil {
		return err
	}
	var refs []string
	for _, ref := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if strings.HasPrefix(ref, prefix) {
			refs = append(refs, ref)
		}
	}
	return r.deleteRefList(ctx, refs)
}

func (r *Repo) bindLocked(ctx context.Context, remoteName, repoURL string) error {
	if err := gitsafe.ValidRemoteName(remoteName); err != nil {
		return err
	}
	if repoURL == "" {
		return errors.New("a remote url is required")
	}
	r.m.touch(r.Dir)
	path := r.bindPath(remoteName)
	want := hexSum(repoURL)
	if got, err := os.ReadFile(path); err == nil && string(got) == want {
		return nil
	}
	if err := r.dropNamespace(ctx, remoteName); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(want), 0o600)
}

func (r *Repo) BindRemote(ctx context.Context, remoteName, repoURL string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bindLocked(ctx, remoteName, repoURL)
}

func (r *Repo) DropTracking(ctx context.Context, remoteName string, branches []string) error {
	refs := make([]string, 0, len(branches))
	for _, b := range branches {
		ref, err := trackingRef(remoteName, b)
		if err != nil {
			return err
		}
		refs = append(refs, ref)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m.touch(r.Dir)
	return r.deleteRefList(ctx, refs)
}

func (r *Repo) BeginFetch(ctx context.Context, remoteName, repoURL string) (FetchLimits, error) {
	limiter, err := r.m.memLimiter()
	if err != nil {
		return FetchLimits{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.bindLocked(ctx, remoteName, repoURL); err != nil {
		return FetchLimits{}, err
	}
	r.m.Invalidate(r.host)
	budget := r.cfg.maxScratch()
	headroom := budget / 4
	releaseRoom, err := r.m.reserveRoom(r.cfg, r.host, headroom, r.Dir)
	if err != nil {
		return FetchLimits{}, err
	}
	temps, err := r.tempObjectFiles()
	if err != nil {
		releaseRoom()
		return FetchLimits{}, err
	}
	return FetchLimits{Limiter: limiter, FileBytes: headroom, MemBytes: r.cfg.importMemLimit(), tempFiles: temps, release: releaseRoom, repo: r}, nil
}

func (l FetchLimits) Done() {
	if l.release != nil {
		l.release()
	}
}

func (l FetchLimits) FetchedBytes() int64 {
	if l.repo == nil {
		return 0
	}
	now, err := l.repo.tempObjectFiles()
	if err != nil {
		return 0
	}
	var total int64
	for path := range now {
		if l.tempFiles[path] {
			continue
		}
		if fi, err := os.Lstat(path); err == nil {
			total += fi.Size()
		}
	}
	return total
}

func (r *Repo) EndFetch(ctx context.Context, remoteName string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m.touch(r.Dir)
	r.m.Invalidate(r.host)
	err := r.m.ensureRoom(r.cfg, r.host, 0, r.Dir)
	if errors.Is(err, ErrQuotaExceeded) {
		if derr := r.dropNamespace(ctx, remoteName); derr != nil {
			return fmt.Errorf("%w (dropping the fetched refs failed: %v)", err, derr)
		}
	}
	return err
}
