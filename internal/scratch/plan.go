package scratch

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const (
	maxPlanCommits  = 1000
	planOutputCap   = 256 << 20
	planObjectLimit = 16 << 20
)

var (
	ErrTooManyResign  = errors.New("too many unsigned commits to re-sign")
	ErrTooManyCommits = errors.New("too many commits in the pushed range")
	ErrBadCommit      = errors.New("commit cannot be reproduced")
)

var planAuthorRe = regexp.MustCompile(`^(.*) <([^<>]*)> ([0-9]{1,18} [+-][0-9]{4})$`)

type PlanCommit struct {
	SHA                                 string
	Tree                                string
	Parents                             []string
	AuthorName, AuthorEmail, AuthorDate string
	Message                             []byte
	Signed                              bool
	Recreate                            bool
	Encoded                             bool
}

type Plan struct {
	Commits   []PlanCommit
	Unsigned  int
	Recreated int
}

func (r *Repo) Plan(ctx context.Context, tip string, known []string, isSigned func(sha string) bool, limit int) (Plan, error) {
	if err := checkSHA("tip", tip); err != nil {
		return Plan{}, err
	}
	for _, k := range known {
		if err := checkSHA("known tip", k); err != nil {
			return Plan{}, err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m.touch(r.Dir)
	for _, sha := range append([]string{tip}, known...) {
		kind, err := r.ObjectKind(ctx, sha)
		if err != nil {
			return Plan{}, err
		}
		if kind != "commit" {
			return Plan{}, fmt.Errorf("object %s is a %s, not a commit", sha, kind)
		}
	}
	args := []string{"rev-list", "--topo-order", "--reverse", "--parents", "--max-count=" + strconv.Itoa(maxPlanCommits+1), tip}
	for _, k := range known {
		args = append(args, "^"+k)
	}
	args = append(args, "--")
	out, err := r.git(ctx, runOpts{outputCap: planOutputCap}, args...)
	if err != nil {
		return Plan{}, incompleteHistory(err)
	}
	var order []string
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		order = append(order, strings.Fields(line)[0])
	}
	if len(order) > maxPlanCommits {
		return Plan{}, fmt.Errorf("%w: more than %d commits", ErrTooManyCommits, maxPlanCommits)
	}
	if len(order) == 0 {
		return Plan{}, nil
	}
	raw, err := r.readCommits(ctx, order)
	if err != nil {
		return Plan{}, err
	}

	plan := Plan{Commits: make([]PlanCommit, 0, len(order))}
	recreated := make(map[string]bool, len(order))
	for i, sha := range order {
		c, perr := parseCommit(sha, raw[i])
		c.Signed = isSigned != nil && isSigned(sha)
		if !c.Signed {
			plan.Unsigned++
		}
		c.Recreate = !c.Signed
		for _, p := range c.Parents {
			if recreated[p] {
				c.Recreate = true
			}
		}
		if c.Recreate {
			recreated[sha] = true
			plan.Recreated++
			if perr != nil {
				return Plan{}, perr
			}
			if cerr := checkRecreatable(c); cerr != nil {
				return Plan{}, &UnsignableError{SHA: sha, Cause: cerr}
			}
		}
		plan.Commits = append(plan.Commits, c)
	}
	if plan.Recreated > limit {
		return Plan{}, fmt.Errorf("%w: %d commits would be re-created, limit is %d", ErrTooManyResign, plan.Recreated, limit)
	}
	return plan, nil
}

func incompleteHistory(err error) error {
	if _, ok := errors.AsType[*gitError](err); ok {
		return fmt.Errorf("%w: history is incomplete: %w", ErrNotFound, err)
	}
	return err
}

func (r *Repo) readCommits(ctx context.Context, shas []string) ([][]byte, error) {
	stdin := []byte(strings.Join(shas, "\n") + "\n")
	out, err := r.git(ctx, runOpts{stdin: stdin, outputCap: planOutputCap}, "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	br := bufio.NewReader(bytes.NewReader(out))
	res := make([][]byte, 0, len(shas))
	for _, want := range shas {
		header, err := br.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("read commit %s: %w", want, err)
		}
		f := strings.Fields(header)
		if len(f) == 2 && f[1] == "missing" {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, want)
		}
		if len(f) != 3 || f[0] != want || f[1] != "commit" {
			return nil, fmt.Errorf("unexpected cat-file header %q", strings.TrimSpace(header))
		}
		size, err := strconv.Atoi(f[2])
		if err != nil || size < 0 || size > planObjectLimit {
			return nil, fmt.Errorf("%w: commit %s has size %s", ErrBadCommit, want, f[2])
		}
		body := make([]byte, size+1)
		if _, err := io.ReadFull(br, body); err != nil {
			return nil, fmt.Errorf("read commit %s: %w", want, err)
		}
		res = append(res, body[:size])
	}
	return res, nil
}

func parseCommit(sha string, raw []byte) (PlanCommit, error) {
	c := PlanCommit{SHA: sha}
	head, msg, found := bytes.Cut(raw, []byte("\n\n"))
	if found {
		c.Message = msg
	}
	var author []string
	for line := range strings.SplitSeq(string(head), "\n") {
		if strings.HasPrefix(line, " ") {
			continue
		}
		k, v, _ := strings.Cut(line, " ")
		switch k {
		case "tree":
			c.Tree = v
		case "parent":
			c.Parents = append(c.Parents, v)
		case "author":
			author = append(author, v)
		case "encoding":
			c.Encoded = true
		}
	}
	if checkSHA("tree", c.Tree) != nil {
		return c, fmt.Errorf("%w: %s has no valid tree", ErrBadCommit, sha)
	}
	for _, p := range c.Parents {
		if checkSHA("parent", p) != nil {
			return c, fmt.Errorf("%w: %s has an invalid parent", ErrBadCommit, sha)
		}
	}
	if len(author) != 1 {
		return c, fmt.Errorf("%w: %s has %d author lines", ErrBadCommit, sha, len(author))
	}
	m := planAuthorRe.FindStringSubmatch(author[0])
	if m == nil {
		return c, fmt.Errorf("%w: %s has an unparsable author line", ErrBadCommit, sha)
	}
	c.AuthorName, c.AuthorEmail, c.AuthorDate = m[1], m[2], m[3]
	return c, nil
}
