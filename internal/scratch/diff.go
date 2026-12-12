package scratch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type Patch struct {
	Bytes  []byte
	SHA256 string
	Stat   string
}

const nullSHA = "0000000000000000000000000000000000000000"

func (r *Repo) checkBaseTree(ctx context.Context, base, tree string) (string, error) {
	if err := checkSHA("tree", tree); err != nil {
		return "", err
	}
	kind, err := r.ObjectKind(ctx, tree)
	if err != nil {
		return "", err
	}
	if kind != "tree" {
		return "", fmt.Errorf("object %s is a %s, not a tree", tree, kind)
	}
	if base == "" {
		return emptyTree, nil
	}
	if err := checkSHA("base", base); err != nil {
		return "", err
	}
	kind, err = r.ObjectKind(ctx, base)
	if err != nil {
		return "", err
	}
	if kind != "commit" {
		return "", fmt.Errorf("object %s is a %s, not a commit", base, kind)
	}
	return base + "^{tree}", nil
}

func (r *Repo) changedBlobSize(ctx context.Context, from, tree string) (int64, error) {
	out, err := r.git(ctx, runOpts{outputCap: 64 << 20}, "diff-tree", "-r", "--raw", "-z", "--no-renames", "--no-ext-diff", "--no-textconv", from, tree)
	if err != nil {
		return 0, err
	}
	var ids []string
	fields := bytes.Split(out, []byte{0})
	for i := 0; i < len(fields); i++ {
		f := string(fields[i])
		if !strings.HasPrefix(f, ":") {
			continue
		}
		i++
		parts := strings.Fields(f[1:])
		if len(parts) < 5 {
			return 0, fmt.Errorf("unexpected diff-tree record %q", f)
		}
		for side := range 2 {
			mode, id := parts[side], parts[2+side]
			if mode == "160000" || id == nullSHA {
				continue
			}
			if err := checkSHA("blob", id); err != nil {
				return 0, err
			}
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return 0, nil
	}
	sizes, err := r.git(ctx, runOpts{stdin: []byte(strings.Join(ids, "\n") + "\n"), outputCap: 64 << 20},
		"cat-file", "--batch-check=%(objectsize)")
	if err != nil {
		return 0, err
	}
	var total int64
	for line := range strings.FieldsSeq(string(sizes)) {
		n, err := strconv.ParseInt(line, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("unexpected object size %q", line)
		}
		total += n
	}
	return total, nil
}

func (r *Repo) Diff(ctx context.Context, base, tree string) (Patch, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	from, err := r.checkBaseTree(ctx, base, tree)
	if err != nil {
		return Patch{}, err
	}
	limit := r.cfg.maxDiff()
	total, err := r.changedBlobSize(ctx, from, tree)
	if err != nil {
		return Patch{}, err
	}
	if total > limit {
		return Patch{}, &TooLargeError{What: "changed blobs", Size: total, Limit: limit}
	}
	o := runOpts{
		outputCap: int(2*limit + 1<<20),
		extraEnv:  []string{"GIT_ATTR_SOURCE=" + emptyTree},
	}
	common := []string{"diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--no-color",
		"--src-prefix=a/", "--dst-prefix=b/"}
	patch, err := r.git(ctx, o, append(append([]string{}, common...), "--binary", "--full-index", from, tree, "--")...)
	if _, ok := errors.AsType[*outputLimitError](err); ok {
		return Patch{}, &TooLargeError{What: "patch", Size: int64(len(patch)), Limit: limit}
	}
	if err != nil {
		return Patch{}, err
	}
	if int64(len(patch)) > 2*limit {
		return Patch{}, &TooLargeError{What: "patch", Size: int64(len(patch)), Limit: limit}
	}
	stat, err := r.git(ctx, o, append(append([]string{}, common...), "--stat=200", from, tree, "--")...)
	if err != nil {
		return Patch{}, err
	}
	sum := sha256.Sum256(patch)
	return Patch{Bytes: patch, SHA256: hex.EncodeToString(sum[:]), Stat: string(stat)}, nil
}
