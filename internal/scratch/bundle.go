package scratch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
)

const maxFetchHave = 256

var ErrNothingToFetch = errors.New("nothing new to fetch")

type capWriter struct {
	f        *os.File
	limit    int64
	n        int64
	exceeded bool
	cancel   context.CancelFunc
}

func (w *capWriter) Write(p []byte) (int, error) {
	if w.n+int64(len(p)) > w.limit {
		w.exceeded = true
		w.cancel()
		return 0, errors.New("bundle exceeds the size limit")
	}
	n, err := w.f.Write(p)
	w.n += int64(n)
	return n, err
}

func checkHave(have []string) error {
	if len(have) > maxFetchHave {
		return fmt.Errorf("%d have ids, limit is %d", len(have), maxFetchHave)
	}
	for _, h := range have {
		if err := checkSHA("have", h); err != nil {
			return err
		}
	}
	return nil
}

func (r *Repo) existingCommits(ctx context.Context, shas []string) ([]string, error) {
	if len(shas) == 0 {
		return nil, nil
	}
	out, err := r.git(ctx, runOpts{stdin: []byte(strings.Join(shas, "\n") + "\n")}, "cat-file", "--batch-check")
	if err != nil {
		return nil, err
	}
	var found []string
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[1] == "commit" && !slices.Contains(found, f[0]) {
			found = append(found, f[0])
		}
	}
	return found, nil
}

type trackedRef struct{ branch, sha string }

func (r *Repo) trackedRefs(ctx context.Context, remoteName string) ([]trackedRef, error) {
	prefix := "refs/remotes/" + remoteName + "/"
	out, err := r.git(ctx, runOpts{}, "for-each-ref", "--format=%(objectname) %(objecttype) %(refname)", prefix)
	if err != nil {
		return nil, err
	}
	var refs []trackedRef
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[1] != "commit" || checkSHA("tracking tip", f[0]) != nil || !strings.HasPrefix(f[2], prefix) {
			continue
		}
		branch := strings.TrimPrefix(f[2], prefix)
		if gitsafe.ValidRef(branch) != nil {
			continue
		}
		refs = append(refs, trackedRef{branch: branch, sha: f[0]})
	}
	return refs, nil
}

func (r *Repo) RemoteBranches(ctx context.Context, remoteName string, limit int) ([]string, error) {
	if err := gitsafe.ValidRemoteName(remoteName); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	refs, err := r.trackedRefs(ctx, remoteName)
	if err != nil {
		return nil, err
	}
	if len(refs) > limit {
		return nil, &TooManyRefsError{Count: len(refs), Limit: limit}
	}
	names := make([]string, 0, len(refs))
	for _, ref := range refs {
		names = append(names, ref.branch)
	}
	slices.Sort(names)
	return names, nil
}

func (r *Repo) FetchedBundle(ctx context.Context, remoteName string, have []string, out string, maxBytes int64) error {
	if err := gitsafe.ValidRemoteName(remoteName); err != nil {
		return err
	}
	if err := checkHave(have); err != nil {
		return err
	}
	if out == "" || maxBytes <= 0 {
		return errors.New("a bundle output path and a positive size limit are required")
	}
	outDir := filepath.Dir(out)
	if fi, err := os.Stat(outDir); err != nil || !fi.IsDir() {
		return fmt.Errorf("bundle output directory %s is not usable", outDir)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.m.touch(r.Dir)
	defer r.m.Invalidate(r.host)
	if err := r.m.ensureRoom(r.cfg, r.host, 0, r.Dir); err != nil {
		return err
	}

	refs, err := r.trackedRefs(ctx, remoteName)
	if err != nil {
		return err
	}
	if limit := r.cfg.maxFetchRefs(); len(refs) > limit {
		return &TooManyRefsError{Count: len(refs), Limit: limit}
	}
	haves, err := r.existingCommits(ctx, have)
	if err != nil {
		return err
	}
	if len(refs) == 0 {
		return ErrNothingToFetch
	}
	probe := []string{"rev-list", "--max-count=1"}
	for _, ref := range refs {
		probe = append(probe, ref.sha)
	}
	for _, h := range haves {
		probe = append(probe, "^"+h)
	}
	probe = append(probe, "--")
	news, err := r.git(ctx, runOpts{}, probe...)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(news)) == "" {
		return ErrNothingToFetch
	}

	tmpDir, err := os.MkdirTemp(outDir, ".gk-bundle-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	view := filepath.Join(tmpDir, "view")
	if err := r.prepareView(ctx, view, refs); err != nil {
		return err
	}
	tmp := filepath.Join(tmpDir, "bundle")
	size, err := r.writeBundle(ctx, view, tmp, haves, maxBytes)
	if err != nil {
		return err
	}
	if size > maxBytes {
		return &TooLargeError{What: "fetch bundle", Size: size, Limit: maxBytes}
	}
	return os.Rename(tmp, out)
}

func (r *Repo) prepareView(ctx context.Context, view string, refs []trackedRef) error {
	if err := os.Mkdir(view, 0o700); err != nil {
		return err
	}
	if _, err := runGit(ctx, view, runOpts{}, "init", "-q", "--bare", "--template=", view); err != nil {
		return err
	}
	alt := filepath.Join(r.gitDir(), "objects") + "\n"
	if err := os.WriteFile(filepath.Join(view, "objects", "info", "alternates"), []byte(alt), 0o600); err != nil {
		return err
	}
	var tx strings.Builder
	tx.WriteString("start\n")
	for _, ref := range refs {
		fmt.Fprintf(&tx, "create refs/heads/%s %s\n", ref.branch, ref.sha)
	}
	tx.WriteString("prepare\ncommit\n")
	if _, err := runGit(ctx, view, runOpts{stdin: []byte(tx.String()), extraEnv: []string{"GIT_DIR=" + view}}, "update-ref", "--stdin"); err != nil {
		return fmt.Errorf("prepare bundle refs: %w", err)
	}
	return nil
}

func (r *Repo) writeBundle(ctx context.Context, view, tmp string, haves []string, maxBytes int64) (int64, error) {
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	limiter, err := r.m.memLimiter()
	if err != nil {
		_ = f.Close()
		return 0, err
	}
	cctx, cancel := context.WithTimeout(ctx, r.cfg.importTimeout())
	defer cancel()
	args := []string{"bundle", "create", "-", "--branches"}
	for _, h := range haves {
		args = append(args, "^"+h)
	}
	name, cargs := gitCommand(limiter, r.cfg.importMemLimit(), append(append([]string{}, hardenArgs...), args...))
	cmd := exec.CommandContext(cctx, name, cargs...)
	cmd.Dir = view
	cmd.Env = append(baseEnv(), "GIT_DIR="+view)
	cmd.WaitDelay = 5 * time.Second
	w := &capWriter{f: f, limit: maxBytes, cancel: cancel}
	stderr := &limitBuf{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = w, stderr
	runErr := cmd.Run()
	closeErr := f.Close()
	if w.exceeded {
		return 0, &TooLargeError{What: "fetch bundle", Size: w.n, Limit: maxBytes}
	}
	if runErr != nil {
		if cerr := ctx.Err(); cerr != nil {
			return 0, fmt.Errorf("git bundle: %w", cerr)
		}
		if ee, ok := errors.AsType[*exec.ExitError](runErr); ok {
			return 0, &gitError{args: args, code: ee.ExitCode(), stderr: stderr.buf.String()}
		}
		return 0, fmt.Errorf("git bundle: %w", runErr)
	}
	if closeErr != nil {
		return 0, closeErr
	}
	return w.n, nil
}
