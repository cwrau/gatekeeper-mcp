package gitexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	maxTreeMessage = 32 << 10
	maxTreeParents = 64
	maxIdentField  = 1 << 10
)

var ErrCommitMismatch = errors.New("the created commit differs from the requested one")

var authorDateRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,17}) [+-][0-9]{2}[0-5][0-9]$`)

type CommitTreeInput struct {
	Tree                                string
	Parents                             []string
	Message                             []byte
	AuthorName, AuthorEmail, AuthorDate string
}

func isCrud(c byte) bool {
	return c <= ' ' || strings.IndexByte(".,:;<>\"\\'", c) >= 0
}

func checkIdentPart(what, s string, allowEmpty bool) error {
	switch {
	case s == "" && allowEmpty:
		return nil
	case s == "":
		return fmt.Errorf("%w: author %s is empty", ErrInvalidArgument, what)
	case len(s) > maxIdentField:
		return fmt.Errorf("%w: author %s is too long", ErrInvalidArgument, what)
	case hasControl(s):
		return fmt.Errorf("%w: author %s contains control characters", ErrInvalidArgument, what)
	case strings.ContainsAny(s, "<>"):
		return fmt.Errorf("%w: author %s contains angle brackets", ErrInvalidArgument, what)
	case isCrud(s[0]) || isCrud(s[len(s)-1]):
		return fmt.Errorf("%w: author %s starts or ends with a character git strips", ErrInvalidArgument, what)
	}
	return nil
}

func CheckAuthor(name, email, date string) error {
	return errors.Join(
		checkIdentPart("name", name, false),
		checkIdentPart("email", email, true),
		checkAuthorDate(date),
	)
}

func checkAuthorDate(date string) error {
	if !authorDateRe.MatchString(date) {
		return fmt.Errorf("%w: author date must be <unix seconds> <+|-hhmm>", ErrInvalidArgument)
	}
	if strings.HasSuffix(date, " -0000") {
		return fmt.Errorf("%w: git rewrites the author zone -0000 to +0000", ErrInvalidArgument)
	}
	return nil
}

func checkTreeInput(in CommitTreeInput) error {
	var errs []error
	if err := checkSHA("tree", in.Tree); err != nil {
		errs = append(errs, err)
	}
	if len(in.Parents) > maxTreeParents {
		errs = append(errs, fmt.Errorf("%w: more than %d parents", ErrInvalidArgument, maxTreeParents))
	}
	for i, p := range in.Parents {
		if err := checkSHA("parent", p); err != nil {
			errs = append(errs, err)
		} else if len(p) != len(in.Tree) {
			errs = append(errs, fmt.Errorf("%w: parent and tree object ids differ in length", ErrInvalidArgument))
		}
		if slices.Contains(in.Parents[:i], p) {
			errs = append(errs, fmt.Errorf("%w: repeated parent", ErrInvalidArgument))
		}
	}
	switch {
	case slices.Contains(in.Message, 0):
		errs = append(errs, fmt.Errorf("%w: commit message contains NUL", ErrInvalidArgument))
	case len(in.Message) > maxTreeMessage:
		errs = append(errs, fmt.Errorf("%w: commit message too large (%d bytes, max %d)", ErrInvalidArgument, len(in.Message), maxTreeMessage))
	case !utf8.Valid(in.Message):
		errs = append(errs, fmt.Errorf("%w: commit message is not valid UTF-8", ErrInvalidArgument))
	}
	return errors.Join(append(errs, CheckAuthor(in.AuthorName, in.AuthorEmail, in.AuthorDate))...)
}

type envRunner struct {
	Runner
	extra []string
}

func (e envRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) (Result, error) {
	return e.Runner.Run(ctx, dir, append(slices.Clone(env), e.extra...), name, args...)
}

func CommitTree(ctx context.Context, r Runner, repo Repo, in CommitTreeInput, sign bool) (string, error) {
	sc := newScrubber(repo, "")
	if err := checkTreeInput(in); err != nil {
		return "", sc.err(err)
	}
	if err := repo.checkPaths(); err != nil {
		return "", sc.err(err)
	}
	base, err := prepareBase(repo)
	if err != nil {
		return "", sc.err(err)
	}
	msgDir, err := os.MkdirTemp(base, "gk-msg-")
	if err != nil {
		return "", sc.err(fmt.Errorf("create message dir: %w", osCause(err)))
	}
	defer func() { _ = os.RemoveAll(msgDir) }()
	msgFile := filepath.Join(msgDir, "message")
	if err := os.WriteFile(msgFile, in.Message, 0o600); err != nil {
		return "", sc.err(fmt.Errorf("write message file: %w", osCause(err)))
	}

	args := []string{"-c", "i18n.commitEncoding=UTF-8", "commit-tree"}
	if sign {
		args = append(args, "-S")
	} else {
		args = append(args, "--no-gpg-sign")
	}
	args = append(args, "-F", msgFile)
	for _, p := range in.Parents {
		args = append(args, "-p", p)
	}
	args = append(args, in.Tree)

	ident := envRunner{Runner: r, extra: []string{
		"GIT_AUTHOR_NAME=" + in.AuthorName,
		"GIT_AUTHOR_EMAIL=" + in.AuthorEmail,
		"GIT_AUTHOR_DATE=@" + in.AuthorDate,
		"LC_ALL=C",
	}}
	res, err := run(ctx, ident, repo, false, false, args, nil)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("%w: git commit-tree exit %d: %s", ErrRemote, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	sha := strings.TrimSuffix(res.Stdout, "\n")
	if !validSHA(sha) || len(sha) != len(in.Tree) {
		return "", fmt.Errorf("%w: unexpected git commit-tree output", ErrCommitMismatch)
	}
	if err := verifyCreated(ctx, r, repo, sha, in); err != nil {
		return "", err
	}
	return sha, nil
}

func verifyCreated(ctx context.Context, r Runner, repo Repo, sha string, in CommitTreeInput) error {
	res, err := RunHardened(ctx, r, repo, HardenedOpts{}, "cat-file", "commit", sha)
	if err != nil {
		return fmt.Errorf("reading the created commit failed: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("reading the created commit failed: git exit %d", res.ExitCode)
	}
	head, msg, _ := strings.Cut(res.Stdout, "\n\n")
	var parents []string
	tree, author, encoding := "", "", false
	for _, line := range strings.Split(head, "\n") {
		switch {
		case strings.HasPrefix(line, "tree "):
			tree = strings.TrimPrefix(line, "tree ")
		case strings.HasPrefix(line, "parent "):
			parents = append(parents, strings.TrimPrefix(line, "parent "))
		case strings.HasPrefix(line, "author "):
			if author != "" {
				return fmt.Errorf("%w: several author lines", ErrCommitMismatch)
			}
			author = strings.TrimPrefix(line, "author ")
		case strings.HasPrefix(line, "encoding "):
			encoding = true
		}
	}
	wantAuthor := in.AuthorName + " <" + in.AuthorEmail + "> " + in.AuthorDate
	switch {
	case tree != in.Tree:
		return fmt.Errorf("%w: tree", ErrCommitMismatch)
	case !slices.Equal(parents, in.Parents) && (len(parents) != 0 || len(in.Parents) != 0):
		return fmt.Errorf("%w: parents", ErrCommitMismatch)
	case author != wantAuthor:
		return fmt.Errorf("%w: author was not preserved", ErrCommitMismatch)
	case encoding:
		return fmt.Errorf("%w: unexpected encoding header", ErrCommitMismatch)
	case msg != repo.Scrub(string(in.Message)):
		return fmt.Errorf("%w: message was not preserved", ErrCommitMismatch)
	}
	return nil
}

func CheckCommitTreeInput(in CommitTreeInput) error { return checkTreeInput(in) }
