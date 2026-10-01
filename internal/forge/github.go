package forge

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

type GitHub struct{ R Runner }

// maxGitHubReviews is the number of reviews `gh pr view --json reviews`
// returns at most; reaching it means the list may be truncated.
const maxGitHubReviews = 100

func ghRepo(r remote.Info) (string, error) {
	if err := checkRepo(r); err != nil {
		return "", err
	}
	if strings.Contains(r.Host, ":") {
		return "", fmt.Errorf("gh does not support a host with a port (%q)", r.Host)
	}
	return r.Host + "/" + r.Path, nil
}

type ghLogin struct {
	Login string `json:"login"`
}

type ghReview struct {
	Author ghLogin `json:"author"`
	State  string  `json:"state"`
	Commit struct {
		Oid string `json:"oid"`
	} `json:"commit"`
}

type ghView struct {
	Author     ghLogin     `json:"author"`
	HeadRefOid string      `json:"headRefOid"`
	State      string      `json:"state"`
	Reviews    *[]ghReview `json:"reviews"`
}

func isBot(login string) bool { return strings.HasSuffix(asciiLower(login), "[bot]") }

func (g GitHub) Approvals(ctx context.Context, repo remote.Info, number int) (Review, error) {
	if err := checkNumber(number); err != nil {
		return Review{}, err
	}
	slug, err := ghRepo(repo)
	if err != nil {
		return Review{}, err
	}
	out, err := g.R.Output(ctx, "gh", "pr", "view", strconv.Itoa(number), "--repo="+slug, "--json=author,headRefOid,state,reviews")
	if err != nil {
		return Review{}, err
	}
	var v ghView
	if err := decodeJSON(out, &v); err != nil {
		return Review{}, fmt.Errorf("parse gh pr view: %w", err)
	}
	if v.Reviews == nil {
		return Review{}, errors.New("parse gh pr view: reviews missing")
	}
	if v.State != "OPEN" {
		return Review{}, fmt.Errorf("PR #%d is %q, not OPEN", number, v.State)
	}
	selfOut, err := g.R.Output(ctx, "gh", "api", "--hostname="+repo.Host, "user", "--jq=.login")
	if err != nil {
		return Review{}, err
	}
	rev := Review{Author: v.Author.Login, Self: strings.TrimSpace(string(selfOut)), HeadSHA: v.HeadRefOid}
	switch {
	case rev.Author == "":
		rev.Problem = "PR author unknown"
	case rev.HeadSHA == "":
		rev.Problem = "PR head commit unknown"
	case rev.Self == "" || rev.Self == "null":
		rev.Problem = "authenticated host user unknown (empty or null login)"
	case len(*v.Reviews) >= maxGitHubReviews:
		rev.Problem = "too many reviews to verify"
	}

	latest := map[string]ghReview{}
	var order []string
	for _, rv := range *v.Reviews {
		login := rv.Author.Login
		if login == "" || isBot(login) {
			continue
		}
		switch rv.State {
		case "APPROVED", "CHANGES_REQUESTED", "DISMISSED":
			key := asciiLower(login)
			if _, seen := latest[key]; !seen {
				order = append(order, key)
			}
			latest[key] = rv
		}
	}
	for _, key := range order {
		rv := latest[key]
		if rv.State == "APPROVED" && rev.HeadSHA != "" && rv.Commit.Oid == rev.HeadSHA &&
			!sameUser(rv.Author.Login, rev.Author) && !sameUser(rv.Author.Login, rev.Self) {
			rev.Approvers = append(rev.Approvers, rv.Author.Login)
		}
	}
	return rev, nil
}

func (g GitHub) Merge(ctx context.Context, repo remote.Info, number int, headSHA, method string) (string, error) {
	if err := checkNumber(number); err != nil {
		return "", err
	}
	if err := checkMethod(method); err != nil {
		return "", err
	}
	if err := checkSHA(headSHA); err != nil {
		return "", err
	}
	slug, err := ghRepo(repo)
	if err != nil {
		return "", err
	}
	out, err := g.R.Output(ctx, "gh", "pr", "merge", strconv.Itoa(number), "--repo="+slug, "--match-head-commit="+headSHA, "--"+method)
	if err != nil {
		return "", err
	}
	// A merge queue enqueues and exits 0 without merging.
	vchk, err := g.R.Output(ctx, "gh", "pr", "view", strconv.Itoa(number), "--repo="+slug, "--json=state")
	if err != nil {
		return "", fmt.Errorf("merge command succeeded but state check failed: %w", err)
	}
	var v struct {
		State string `json:"state"`
	}
	if err := decodeJSON(vchk, &v); err != nil {
		return "", fmt.Errorf("merge command succeeded but state check failed: parse gh pr view: %w", err)
	}
	if v.State != "MERGED" {
		return "", fmt.Errorf("PR #%d not merged: merge queued, pending or not completed (state %q): %s", number, v.State, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// Note: unlike GitLab, GitHub does not interpret slash commands in PR bodies or
// comments, so no quick-action filtering is needed here.
func (g GitHub) Create(ctx context.Context, repo remote.Info, title, body, base, head string, draft bool) (string, error) {
	for field, s := range map[string]string{"title": title, "body": body, "base": base, "head": head} {
		if err := checkNoNUL(field, s); err != nil {
			return "", err
		}
	}
	slug, err := ghRepo(repo)
	if err != nil {
		return "", err
	}
	args := []string{"pr", "create", "--repo=" + slug, "--base=" + base, "--head=" + head, "--title=" + title, "--body=" + body}
	if draft {
		args = append(args, "--draft")
	}
	out, err := g.R.Output(ctx, "gh", args...)
	if err != nil {
		return "", err
	}
	return lastLine(out, "gh pr create")
}

func (g GitHub) Comment(ctx context.Context, repo remote.Info, number int, body string) error {
	if err := checkNumber(number); err != nil {
		return err
	}
	if err := checkNoNUL("body", body); err != nil {
		return err
	}
	if body == "" {
		return errors.New("comment body is empty")
	}
	slug, err := ghRepo(repo)
	if err != nil {
		return err
	}
	_, err = g.R.Output(ctx, "gh", "pr", "comment", strconv.Itoa(number), "--repo="+slug, "--body="+body)
	return err
}

func lastLine(out []byte, what string) (string, error) {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	if last == "" {
		return "", fmt.Errorf("%s printed no URL", what)
	}
	return last, nil
}
