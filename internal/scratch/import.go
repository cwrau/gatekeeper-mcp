package scratch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

var fsckArgs = []string{
	"-c", "transfer.fsckObjects=true",
	"-c", "fetch.fsck.badFilemode=error",
	"-c", "fetch.fsck.gitattributesSymlink=error",
	"-c", "fetch.fsck.gitignoreSymlink=error",
	"-c", "fetch.fsck.mailmapSymlink=error",
	"-c", "fetch.fsck.gitmodulesParse=error",
	"-c", "fetch.fsck.nulInCommit=error",
	"-c", "fetch.fsck.emptyName=error",
	"-c", "fetch.fsck.largePathname=error",
	"-c", "fetch.fsck.hasDot=error",
	"-c", "fetch.fsck.hasDotdot=error",
	"-c", "fetch.fsck.hasDotgit=error",
	"-c", "fetch.fsck.fullPathname=error",
	"-c", "fetch.fsck.zeroPaddedFilemode=error",
	"-c", "fetch.fsck.nullSha1=error",
}

var importConfigArgs = []string{
	"-c", "pack.threads=1",
	"-c", "core.bigFileThreshold=1m",
	"-c", "fetch.recurseSubmodules=false",
}

var importFetchArgs = []string{"fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head", "--quiet"}

func (r *Repo) Import(ctx context.Context, bundlePath string) error {
	fi, err := os.Stat(bundlePath)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("bundle %s is not a regular file", bundlePath)
	}
	if limit := r.cfg.maxUpload(); fi.Size() > limit {
		return &TooLargeError{What: "bundle", Size: fi.Size(), Limit: limit}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m.touch(r.Dir)
	defer r.m.Invalidate(r.host)
	if err := r.m.ensureRoom(r.cfg, r.host, fi.Size(), r.Dir); err != nil {
		return err
	}

	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return err
	}
	prefix := "refs/incoming/" + hex.EncodeToString(raw[:]) + "/"
	defer r.deleteRefs(context.WithoutCancel(ctx), prefix)

	limiter, err := r.m.memLimiter()
	if err != nil {
		return err
	}
	heads, err := r.git(ctx, runOpts{memLimit: r.cfg.importMemLimit(), limiter: limiter}, "bundle", "list-heads", bundlePath)
	if err != nil {
		return fmt.Errorf("import bundle: %w", err)
	}
	if n, limit := len(strings.Split(strings.TrimSpace(string(heads)), "\n")), r.cfg.maxBundleRefs(); strings.TrimSpace(string(heads)) != "" && n > limit {
		return &TooManyRefsError{Count: n, Limit: limit}
	}

	o := runOpts{timeout: r.cfg.importTimeout(), memLimit: r.cfg.importMemLimit(), limiter: limiter}
	args := append(append(append([]string{}, importConfigArgs...), fsckArgs...), importFetchArgs...)
	args = append(args, "--", bundlePath, "+refs/heads/*:"+prefix+"*")
	if _, err := r.git(ctx, o, args...); err != nil {
		return fmt.Errorf("import bundle: %w", err)
	}

	out, err := r.git(ctx, runOpts{}, "for-each-ref", "--format=%(objectname) %(objecttype)", prefix)
	if err != nil {
		return err
	}
	var tips []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		sha, kind, _ := strings.Cut(line, " ")
		if kind != "commit" {
			return fmt.Errorf("import bundle: ref points to a %s, not a commit", kind)
		}
		if err := checkSHA("bundle tip", sha); err != nil {
			return err
		}
		tips = append(tips, sha)
	}
	var tx strings.Builder
	tx.WriteString("start\n")
	for _, sha := range tips {
		fmt.Fprintf(&tx, "update refs/known/%s %s\n", sha, sha)
	}
	tx.WriteString("prepare\ncommit\n")
	if _, err := r.git(ctx, runOpts{stdin: []byte(tx.String())}, "update-ref", "--stdin"); err != nil {
		return fmt.Errorf("record tips: %w", err)
	}
	if err := r.pruneKnown(ctx); err != nil {
		return fmt.Errorf("prune known tips: %w", err)
	}
	r.m.Invalidate(r.host)
	return r.m.ensureRoom(r.cfg, r.host, 0, r.Dir)
}

func (r *Repo) deleteRefs(ctx context.Context, prefix string) {
	out, err := r.git(ctx, runOpts{}, "for-each-ref", "--format=%(refname)", prefix)
	if err != nil {
		return
	}
	var tx strings.Builder
	for _, ref := range strings.Fields(string(out)) {
		fmt.Fprintf(&tx, "delete %s\n", ref)
	}
	if tx.Len() == 0 {
		return
	}
	_, _ = r.git(ctx, runOpts{stdin: []byte(tx.String())}, "update-ref", "--stdin")
}
