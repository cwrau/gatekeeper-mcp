package forge

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

type GitLab struct{ R Runner }

func glURL(r remote.Info) (string, error) {
	if err := checkRepo(r); err != nil {
		return "", err
	}
	return "https://" + r.Host + "/" + r.Path, nil
}

func (g GitLab) api(ctx context.Context, host, endpoint string, out any) error {
	b, err := g.R.Output(ctx, "glab", "api", "--hostname="+host, endpoint)
	if err != nil {
		return err
	}
	if err := decodeJSON(b, out); err != nil {
		return fmt.Errorf("parse glab api %s: %w", endpoint, err)
	}
	return nil
}

type glUser struct {
	Username string `json:"username"`
}

func (g GitLab) Approvals(ctx context.Context, repo remote.Info, number int) (Review, error) {
	if err := checkNumber(number); err != nil {
		return Review{}, err
	}
	if err := checkRepo(repo); err != nil {
		return Review{}, err
	}
	proj := "projects/" + url.PathEscape(repo.Path)
	mr := fmt.Sprintf("%s/merge_requests/%d", proj, number)
	var m struct {
		Author glUser `json:"author"`
		SHA    string `json:"sha"`
		State  string `json:"state"`
	}
	if err := g.api(ctx, repo.Host, mr, &m); err != nil {
		return Review{}, err
	}
	if m.State != "opened" {
		return Review{}, fmt.Errorf("MR !%d is %q, not opened", number, m.State)
	}
	var a struct {
		Approved      *bool `json:"approved"`
		ApprovalsLeft *int  `json:"approvals_left"`
		ApprovedBy    *[]struct {
			User glUser `json:"user"`
		} `json:"approved_by"`
	}
	if err := g.api(ctx, repo.Host, mr+"/approvals", &a); err != nil {
		return Review{}, err
	}
	if a.Approved == nil || a.ApprovalsLeft == nil || a.ApprovedBy == nil {
		return Review{}, errors.New("parse glab approvals: approved, approvals_left or approved_by missing")
	}
	var settings struct {
		Reset *bool `json:"reset_approvals_on_push"`
	}
	if err := g.api(ctx, repo.Host, proj+"/approvals", &settings); err != nil {
		return Review{}, err
	}
	if settings.Reset == nil {
		return Review{}, errors.New("parse glab project approvals: reset_approvals_on_push missing")
	}
	var me glUser
	if err := g.api(ctx, repo.Host, "user", &me); err != nil {
		return Review{}, err
	}
	rev := Review{Author: m.Author.Username, Self: me.Username, HeadSHA: m.SHA}
	switch {
	case rev.Author == "":
		rev.Problem = "MR author unknown"
	case rev.HeadSHA == "":
		rev.Problem = "MR head commit unknown"
	case rev.Self == "":
		rev.Problem = "authenticated host user unknown"
	case !*settings.Reset:
		rev.Problem = "project does not reset approvals on push, so an approval cannot be tied to the current head commit"
	}
	if *a.ApprovalsLeft == 0 && *a.Approved {
		seen := map[string]bool{}
		for _, ab := range *a.ApprovedBy {
			u := ab.User.Username
			if u == "" || sameUser(u, rev.Author) || sameUser(u, rev.Self) || seen[asciiLower(u)] {
				continue
			}
			seen[asciiLower(u)] = true
			rev.Approvers = append(rev.Approvers, u)
		}
	}
	return rev, nil
}

func (g GitLab) Merge(ctx context.Context, repo remote.Info, number int, headSHA, method string) (string, error) {
	if err := checkNumber(number); err != nil {
		return "", err
	}
	if err := checkMethod(method); err != nil {
		return "", err
	}
	if err := checkSHA(headSHA); err != nil {
		return "", err
	}
	u, err := glURL(repo)
	if err != nil {
		return "", err
	}
	args := []string{"mr", "merge", strconv.Itoa(number), "--repo=" + u, "--sha=" + headSHA, "--yes"}
	if method != "merge" {
		args = append(args, "--"+method)
	}
	out, err := g.R.Output(ctx, "glab", args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func (g GitLab) Create(ctx context.Context, repo remote.Info, title, body, base, head string, draft bool) (string, error) {
	if strings.Contains(head, ":") {
		return "", fmt.Errorf("cross-project merge requests are not supported for GitLab in v1, head must be a branch of %s", repo.Path)
	}
	if body == "-" {
		return "", errors.New("glab treats a description of \"-\" as a request to open an editor")
	}
	for field, s := range map[string]string{"title": title, "body": body, "base": base, "head": head} {
		if err := checkNoNUL(field, s); err != nil {
			return "", err
		}
	}
	u, err := glURL(repo)
	if err != nil {
		return "", err
	}
	args := []string{"mr", "create", "--repo=" + u, "--source-branch=" + head, "--target-branch=" + base, "--title=" + title, "--description=" + body, "--yes"}
	if draft {
		args = append(args, "--draft")
	}
	out, err := g.R.Output(ctx, "glab", args...)
	if err != nil {
		return "", err
	}
	return lastLine(out, "glab mr create")
}

func (g GitLab) Comment(ctx context.Context, repo remote.Info, number int, body string) error {
	if err := checkNumber(number); err != nil {
		return err
	}
	if err := checkNoNUL("body", body); err != nil {
		return err
	}
	if body == "" {
		return errors.New("comment body is empty")
	}
	u, err := glURL(repo)
	if err != nil {
		return err
	}
	_, err = g.R.Output(ctx, "glab", "mr", "note", "create", strconv.Itoa(number), "--repo="+u, "--message="+body)
	return err
}
