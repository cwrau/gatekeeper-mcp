package cli

import (
	"net/url"
)

func oauthCmd(args []string, env Env) error {
	if len(args) == 0 {
		return usageErr("oauth: missing subcommand")
	}
	switch args[0] {
	case "list":
		return oauthList(args[1:], env)
	case "revoke":
		return oauthRevoke(args[1:], env)
	}
	return usageErr("oauth: unknown subcommand %q", args[0])
}

func oauthList(args []string, env Env) error {
	fs := newFlags("oauth list")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("oauth list takes no arguments")
	}
	c, err := dial()
	if err != nil {
		return err
	}
	l, err := c.OAuthGrants()
	if err != nil {
		return err
	}
	return writeJSON(env.Stdout, l)
}

func oauthRevoke(args []string, env Env) error {
	fs := newFlags("oauth revoke")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("oauth revoke: exactly one upstream URL is required")
	}
	if u, perr := url.Parse(pos[0]); perr != nil || u.Scheme != "https" || u.Host == "" {
		return usageErr("oauth revoke: %q is not an https URL", pos[0])
	}
	if err := requireTerminal(env, "revoke an OAuth login"); err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	res, err := c.OAuthRevoke(pos[0])
	if err != nil {
		return err
	}
	return writeJSON(env.Stdout, res)
}
