package tools

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

type prSite struct {
	cfg   *policy.Config
	repo  string
	t     target
	extra map[string]string
}

func (s prSite) facts(m map[string]string) map[string]string {
	for k, v := range s.extra {
		m[k] = v
	}
	return m
}

func checkPRCreate(in PRCreateInput) error {
	return firstErr(
		checkName("base", in.Base, gitsafe.ValidRef),
		checkName("head", in.Head, gitsafe.ValidHead),
		checkTitle(in.Title),
		checkText("body", in.Body, false),
	)
}

func checkPRComment(number int, body string) error {
	if number <= 0 {
		return inputErr("number must be positive")
	}
	return checkText("body", body, true)
}

func checkPRMerge(number int, method string) error {
	switch method {
	case "merge", "squash", "rebase":
	default:
		return inputErr("method must be merge, squash or rebase")
	}
	if number <= 0 {
		return inputErr("number must be positive")
	}
	return nil
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func prCreateRaw(in PRCreateInput) []string {
	return []string{"repo_path", in.RepoPath, "remote", in.Remote, "base", in.Base, "head", in.Head,
		"title", in.Title, "body_bytes", strconv.Itoa(len(in.Body)), "draft", strconv.FormatBool(in.Draft)}
}

func prCommentRaw(in PRCommentInput) []string {
	return []string{"repo_path", in.RepoPath, "remote", in.Remote, "number", strconv.Itoa(in.Number),
		"body_bytes", strconv.Itoa(len(in.Body))}
}

func prMergeRaw(in PRMergeInput) []string {
	return []string{"repo_path", in.RepoPath, "remote", in.Remote, "number", strconv.Itoa(in.Number), "method", in.Method}
}

func (d *Deps) PRCreate(ctx context.Context, sess session.Session, in PRCreateInput) (gate.Output, error) {
	c, err := d.begin(sess, "pr_create", prCreateRaw(in)...)
	if err != nil {
		return gate.Output{}, err
	}
	if err := checkPRCreate(in); err != nil {
		return gate.Output{}, c.reject(err)
	}
	cfg, rc, t, err := c.setup(ctx, in.RepoPath, in.Remote)
	if err != nil {
		return gate.Output{}, err
	}
	return d.createPR(ctx, c, prSite{cfg: cfg, repo: rc.repo.WorkTree, t: t}, in)
}

func (d *Deps) PRComment(ctx context.Context, sess session.Session, in PRCommentInput) (gate.Output, error) {
	c, err := d.begin(sess, "pr_comment", prCommentRaw(in)...)
	if err != nil {
		return gate.Output{}, err
	}
	if err := checkPRComment(in.Number, in.Body); err != nil {
		return gate.Output{}, c.reject(err)
	}
	cfg, rc, t, err := c.setup(ctx, in.RepoPath, in.Remote)
	if err != nil {
		return gate.Output{}, err
	}
	return d.commentPR(ctx, c, prSite{cfg: cfg, repo: rc.repo.WorkTree, t: t}, in)
}

func (d *Deps) PRMerge(ctx context.Context, sess session.Session, in PRMergeInput) (gate.Output, error) {
	c, err := d.begin(sess, "pr_merge", prMergeRaw(in)...)
	if err != nil {
		return gate.Output{}, err
	}
	if err := checkPRMerge(in.Number, in.Method); err != nil {
		return gate.Output{}, c.reject(err)
	}
	cfg, rc, t, err := c.setup(ctx, in.RepoPath, in.Remote)
	if err != nil {
		return gate.Output{}, err
	}
	return d.mergePR(ctx, c, prSite{cfg: cfg, repo: rc.repo.WorkTree, t: t}, in)
}

func (d *Deps) RemotePRCreate(ctx context.Context, sess session.Session, a hostproto.PRCreateArgs) (gate.Output, error) {
	in := PRCreateInput{RepoPath: a.RepoPath, Remote: a.Remote, Title: a.Title, Body: a.Body, Base: a.Base, Head: a.Head, Draft: a.Draft}
	c, err := d.begin(sess, "pr_create", append(prCreateRaw(in), "session_host", sess.Host, "repo_url", remote.Display(a.RepoURL))...)
	if err != nil {
		return gate.Output{}, err
	}
	if err := checkPRCreate(in); err != nil {
		return gate.Output{}, c.reject(err)
	}
	site, err := c.remoteSite(sess, a.RepoURL, a.RepoPath, a.Remote)
	if err != nil {
		return gate.Output{}, err
	}
	return d.createPR(ctx, c, site, in)
}

func (d *Deps) RemotePRComment(ctx context.Context, sess session.Session, a hostproto.PRCommentArgs) (gate.Output, error) {
	in := PRCommentInput{RepoPath: a.RepoPath, Remote: a.Remote, Number: a.Number, Body: a.Body}
	c, err := d.begin(sess, "pr_comment", append(prCommentRaw(in), "session_host", sess.Host, "repo_url", remote.Display(a.RepoURL))...)
	if err != nil {
		return gate.Output{}, err
	}
	if err := checkPRComment(in.Number, in.Body); err != nil {
		return gate.Output{}, c.reject(err)
	}
	site, err := c.remoteSite(sess, a.RepoURL, a.RepoPath, a.Remote)
	if err != nil {
		return gate.Output{}, err
	}
	return d.commentPR(ctx, c, site, in)
}

func (d *Deps) RemotePRMerge(ctx context.Context, sess session.Session, a hostproto.PRMergeArgs) (gate.Output, error) {
	in := PRMergeInput{RepoPath: a.RepoPath, Remote: a.Remote, Number: a.Number, Method: a.Method}
	c, err := d.begin(sess, "pr_merge", append(prMergeRaw(in), "session_host", sess.Host, "repo_url", remote.Display(a.RepoURL))...)
	if err != nil {
		return gate.Output{}, err
	}
	if err := checkPRMerge(in.Number, in.Method); err != nil {
		return gate.Output{}, c.reject(err)
	}
	site, err := c.remoteSite(sess, a.RepoURL, a.RepoPath, a.Remote)
	if err != nil {
		return gate.Output{}, err
	}
	return d.mergePR(ctx, c, site, in)
}

func checkDisplayPath(s string) error {
	if err := checkLen("repo_path", s, maxPathBytes); err != nil {
		return err
	}
	if !utf8.ValidString(s) {
		return inputErr("repo_path is not valid UTF-8")
	}
	if strings.ContainsFunc(s, unicode.IsControl) {
		return inputErr("repo_path contains control characters")
	}
	return nil
}

func (c *call) remoteSite(sess session.Session, repoURL, repoPath, remoteName string) (prSite, error) {
	if sess.Host == "" {
		return prSite{}, c.reject(inputErr("session does not belong to a remote host"))
	}
	if err := firstErr(checkRepoURL(repoURL), checkDisplayPath(repoPath)); err != nil {
		return prSite{}, c.reject(err)
	}
	if remoteName != "" {
		if err := checkName("remote", remoteName, gitsafe.ValidRemoteName); err != nil {
			return prSite{}, c.reject(err)
		}
	}
	cfg, err := c.d.policy()
	if err != nil {
		return prSite{}, c.reject(err)
	}
	info, err := remote.Parse(repoURL)
	if err != nil {
		return prSite{}, c.reject(inputErr("repo_url is not a supported remote URL"))
	}
	return prSite{
		cfg: cfg, repo: repoPath, t: target{name: remoteName, rawURL: repoURL, info: info},
		extra: map[string]string{"session_host": sess.Host},
	}, nil
}

func (d *Deps) createPR(ctx context.Context, c *call, s prSite, in PRCreateInput) (gate.Output, error) {
	const tool = "pr_create"
	cfg, t, sess := s.cfg, s.t, c.sess
	newAction := func(ctx context.Context) policy.Action {
		return d.action(ctx, cfg, tool, sess, t, in.Base, map[string]string{
			"repo_path": in.RepoPath, "remote": in.Remote, "title": in.Title, "body": in.Body,
			"base": in.Base, "head": in.Head, "draft": strconv.FormatBool(in.Draft),
		})
	}
	factsFor := func(dec policy.Decision) map[string]string {
		return withPolicy(s.facts(map[string]string{
			"repo": s.repo, "remote": t.name, "url": t.url(), "base": in.Base, "head": in.Head,
			"title": in.Title, "body": in.Body, "draft": strconv.FormatBool(in.Draft),
		}), dec)
	}
	a := newAction(ctx)
	dec := cfg.Evaluate(a)
	fg, err := c.forgeUnlessDenied(ctx, t, dec)
	if err != nil {
		return gate.Output{}, err
	}
	return c.do(ctx, cfg, gate.Request{
		Action: a,
		Desc:   approval.Desc{Tool: tool, Facts: factsFor(dec)},
		Verify: func(ctx context.Context) (approval.Desc, error) {
			fresh := d.recheck(cfg, t, func() policy.Action { return newAction(ctx) })
			return approval.Desc{Tool: tool, Facts: factsFor(fresh)}, nil
		},
		Run: func(ctx context.Context) (gate.Output, error) {
			if fg == nil {
				return gate.Output{}, errNoForge
			}
			url, err := fg.Create(ctx, t.info, in.Title, in.Body, in.Base, in.Head, in.Draft)
			return gate.Output{Stdout: url}, err
		},
	})
}

func (d *Deps) commentPR(ctx context.Context, c *call, s prSite, in PRCommentInput) (gate.Output, error) {
	const tool = "pr_comment"
	cfg, t, sess := s.cfg, s.t, c.sess
	newAction := func(ctx context.Context) policy.Action {
		return d.action(ctx, cfg, tool, sess, t, "", map[string]string{
			"repo_path": in.RepoPath, "remote": in.Remote, "number": strconv.Itoa(in.Number), "body": in.Body,
		})
	}
	factsFor := func(dec policy.Decision) map[string]string {
		return withPolicy(s.facts(map[string]string{
			"repo": s.repo, "remote": t.name, "url": t.url(), "number": strconv.Itoa(in.Number), "body": in.Body,
		}), dec)
	}
	a := newAction(ctx)
	dec := cfg.Evaluate(a)
	fg, err := c.forgeUnlessDenied(ctx, t, dec)
	if err != nil {
		return gate.Output{}, err
	}
	return c.do(ctx, cfg, gate.Request{
		Action: a,
		Desc:   approval.Desc{Tool: tool, Facts: factsFor(dec)},
		Verify: func(ctx context.Context) (approval.Desc, error) {
			fresh := d.recheck(cfg, t, func() policy.Action { return newAction(ctx) })
			return approval.Desc{Tool: tool, Facts: factsFor(fresh)}, nil
		},
		Run: func(ctx context.Context) (gate.Output, error) {
			if fg == nil {
				return gate.Output{}, errNoForge
			}
			return gate.Output{}, fg.Comment(ctx, t.info, in.Number, in.Body)
		},
	})
}

func (d *Deps) mergePR(ctx context.Context, c *call, s prSite, in PRMergeInput) (gate.Output, error) {
	const tool = "pr_merge"
	cfg, t, sess := s.cfg, s.t, c.sess
	newAction := func(ctx context.Context) policy.Action {
		return d.action(ctx, cfg, tool, sess, t, "", map[string]string{
			"repo_path": in.RepoPath, "remote": in.Remote, "number": strconv.Itoa(in.Number), "method": in.Method,
		})
	}
	a := newAction(ctx)
	dec := cfg.Evaluate(a)
	if dec.Tier == policy.Deny {
		return c.do(ctx, cfg, gate.Request{
			Action: a,
			Desc: approval.Desc{Tool: tool, Facts: withPolicy(s.facts(map[string]string{
				"repo": s.repo, "remote": t.name, "url": t.url(), "number": strconv.Itoa(in.Number), "method": in.Method,
			}), dec)},
			Run: func(context.Context) (gate.Output, error) { return gate.Output{}, errNoForge },
		})
	}
	fg, err := d.forgeFor(ctx, t)
	if err != nil {
		return gate.Output{}, c.reject(err)
	}
	if dec.Tier == policy.Tier2 {
		if err := c.tier2Room(); err != nil {
			return gate.Output{}, err
		}
	}
	factsFor := func(r forge.Review, dec policy.Decision) map[string]string {
		approvers := slices.Sorted(slices.Values(r.Approvers))
		return withPolicy(s.facts(map[string]string{
			"repo": s.repo, "remote": t.name, "url": t.url(), "number": strconv.Itoa(in.Number),
			"method": in.Method, "head_sha": r.HeadSHA, "author": r.Author, "approvers": strings.Join(approvers, ","),
			"four_eyes": strconv.FormatBool(dec.FourEyes),
		}), dec)
	}
	check := func(r forge.Review, dec policy.Decision) error {
		if dec.FourEyes {
			return forge.CheckFourEyes(r)
		}
		if r.HeadSHA == "" {
			return errors.New("head commit unknown")
		}
		return nil
	}
	review, err := fg.Approvals(ctx, t.info, in.Number)
	if err != nil {
		return gate.Output{}, c.reject(err)
	}
	if err := check(review, dec); err != nil {
		return gate.Output{}, c.rejectWith(boundFacts(factsFor(review, dec)), err)
	}
	return c.do(ctx, cfg, gate.Request{
		Action: a,
		Desc:   approval.Desc{Tool: tool, Facts: factsFor(review, dec)},
		Verify: func(ctx context.Context) (approval.Desc, error) {
			fresh := d.recheck(cfg, t, func() policy.Action { return newAction(ctx) })
			r, err := fg.Approvals(ctx, t.info, in.Number)
			if err != nil {
				return approval.Desc{}, err
			}
			if err := check(r, fresh); err != nil {
				return approval.Desc{}, err
			}
			return approval.Desc{Tool: tool, Facts: factsFor(r, fresh)}, nil
		},
		Run: func(ctx context.Context) (gate.Output, error) {
			out, err := fg.Merge(ctx, t.info, in.Number, review.HeadSHA, in.Method)
			return gate.Output{Stdout: out}, err
		},
	})
}
