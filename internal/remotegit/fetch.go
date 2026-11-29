package remotegit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
)

const (
	MaxFetchedRefs       = 1000
	defaultImportTimeout = 120 * time.Second
	defaultImportMemory  = 2 << 30
)

var (
	ErrInvalidBundle = errors.New("invalid fetch bundle")
	ErrTooManyRefs   = errors.New("the fetch bundle holds too many refs")
	ErrNoMemLimit    = errors.New("prlimit not found, refusing to import a bundle without a memory limit")
)

type ImportOptions struct {
	MemLimitBytes int64
	RequireLimit  bool
	Timeout       time.Duration
	LookLimiter   func() (string, error)
}

var fetchConfigArgs = []string{
	"-c", "pack.threads=1",
	"-c", "core.bigFileThreshold=1m",
	"-c", "fetch.recurseSubmodules=false",
	"-c", "gc.auto=0",
	"-c", "protocol.file.allow=always",
	"-c", "fetch.writeCommitGraph=false",
}

func ImportFetched(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, bundlePath, remoteName string) error {
	return ImportFetchedWith(ctx, r, repo, bundlePath, remoteName, ImportOptions{})
}

func ImportFetchedWith(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, bundlePath, remoteName string, opts ImportOptions) error {
	if err := gitsafe.ValidRemoteName(remoteName); err != nil || strings.HasSuffix(remoteName, ".") {
		return fmt.Errorf("%w: invalid remote name", ErrInvalidArgument)
	}
	if !filepath.IsAbs(bundlePath) {
		return fmt.Errorf("%w: the bundle path must be absolute", ErrInvalidArgument)
	}
	fi, err := os.Lstat(bundlePath)
	if err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: the bundle is not a regular file", ErrInvalidArgument)
	}
	limiter, err := opts.limiter()
	if err != nil {
		return err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultImportTimeout
	}
	mem := opts.MemLimitBytes
	if mem <= 0 {
		mem = defaultImportMemory
	}
	limited := gitexec.LimitMemory(r, limiter, mem)

	heads, err := git(ctx, limited, repo, gitexec.HardenedOpts{}, "bundle", "list-heads", "--", bundlePath)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidBundle, err)
	}
	if n := len(strings.Fields(heads)) / 2; n > MaxFetchedRefs {
		return fmt.Errorf("%w: %d refs, max %d", ErrTooManyRefs, n, MaxFetchedRefs)
	}

	prefix := "refs/remotes/" + remoteName + "/"
	prior, err := trackingRefs(ctx, r, repo, prefix)
	if err != nil {
		return err
	}
	fctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := append(append([]string{}, fetchConfigArgs...), gitexec.FsckArgs()...)
	args = append(args, "fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head", "--quiet", "--", bundlePath, "+refs/heads/*:"+prefix+"*")
	tempBefore := tempObjectEntries(repo)
	_, ferr := git(fctx, limited, repo, gitexec.HardenedOpts{}, args...)
	if ferr != nil {
		removeNewTempObjects(repo, tempBefore)
	}
	now, rerr := trackingRefs(context.WithoutCancel(ctx), r, repo, prefix)
	if rerr != nil {
		return errors.Join(ferr, rerr)
	}
	if ferr != nil {
		return fmt.Errorf("%w: %w", ErrInvalidBundle, ferr)
	}
	for ref, e := range now {
		if p, ok := prior[ref]; ok && p.id == e.id {
			continue
		}
		if e.kind != "commit" {
			err := fmt.Errorf("%w: %s points to a %s, not a commit", ErrInvalidBundle, strings.TrimPrefix(ref, prefix), e.kind)
			return errors.Join(err, restoreRefs(context.WithoutCancel(ctx), r, repo, prior, now))
		}
	}
	return nil
}

func (o ImportOptions) limiter() (string, error) {
	look := o.LookLimiter
	if look == nil {
		look = gitexec.LookLimiter
	}
	path, err := look()
	if err != nil || path == "" {
		if o.RequireLimit {
			return "", ErrNoMemLimit
		}
		return "", nil
	}
	return path, nil
}

type trackingRef struct{ id, kind string }

func trackingRefs(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, prefix string) (map[string]trackingRef, error) {
	out, err := git(ctx, r, repo, gitexec.HardenedOpts{}, "for-each-ref", "--format=%(refname) %(objecttype) %(objectname)", prefix)
	if err != nil {
		return nil, err
	}
	refs := map[string]trackingRef{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || !strings.HasPrefix(f[0], prefix) {
			continue
		}
		id, err := objectID(repo, f[2])
		if err != nil {
			continue
		}
		refs[f[0]] = trackingRef{id: id, kind: f[1]}
	}
	return refs, nil
}

func restoreRefs(ctx context.Context, r gitexec.Runner, repo gitexec.Repo, prior, now map[string]trackingRef) error {
	var errs []error
	for ref, e := range now {
		p, existed := prior[ref]
		var args []string
		switch {
		case existed && p.id == e.id:
			continue
		case existed:
			args = []string{"update-ref", "--no-deref", ref, p.id, e.id}
		default:
			args = []string{"update-ref", "--no-deref", "-d", ref, e.id}
		}
		if _, err := git(ctx, r, repo, gitexec.HardenedOpts{}, args...); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func tempObjectEntries(repo gitexec.Repo) map[string]bool {
	seen := map[string]bool{}
	objects := filepath.Join(repo.CommonDir, "objects")
	for _, sub := range []string{"", "pack"} {
		ents, err := os.ReadDir(filepath.Join(objects, sub))
		if err != nil {
			continue
		}
		for _, e := range ents {
			seen[filepath.Join(sub, e.Name())] = true
		}
	}
	return seen
}

func removeNewTempObjects(repo gitexec.Repo, before map[string]bool) {
	after := tempObjectEntries(repo)
	objects := filepath.Join(repo.CommonDir, "objects")
	for rel := range after {
		base := filepath.Base(rel)
		temp := filepath.Dir(rel) == "pack" && strings.HasPrefix(base, "tmp_") ||
			filepath.Dir(rel) == "." && strings.HasPrefix(base, "incoming-")
		if before[rel] || !temp {
			continue
		}
		p := filepath.Join(objects, rel)
		if fi, err := os.Lstat(p); err == nil && (fi.Mode().IsRegular() || fi.IsDir()) {
			_ = os.RemoveAll(p)
		}
	}
}
