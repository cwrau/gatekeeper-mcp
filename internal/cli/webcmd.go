package cli

import (
	"errors"
	"fmt"

	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func webCmd(args []string, env Env) error {
	if len(args) == 0 {
		return usageErr("web: missing subcommand")
	}
	switch args[0] {
	case "enroll":
		return webEnroll(args[1:], env)
	case "list":
		return webList(args[1:], env)
	case "revoke":
		return webRevoke(args[1:], env)
	}
	return usageErr("web: unknown subcommand %q", args[0])
}

func onePasskeyName(cmd string, pos []string) (string, error) {
	if len(pos) != 1 {
		return "", usageErr("%s: exactly one NAME is required", cmd)
	}
	if !session.ValidHostName(pos[0]) {
		return "", usageErr("%s: invalid NAME %q (a-z, 0-9 and '-', starting with a letter or digit, at most 32 characters)", cmd, pos[0])
	}
	return pos[0], nil
}

func requireTerminal(env Env, what string) error {
	if env.Interactive == nil || !env.Interactive() {
		return fmt.Errorf("refusing to %s without a terminal: run it in a terminal on this machine", what)
	}
	return nil
}

func webEnroll(args []string, env Env) error {
	fs := newFlags("web enroll")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := onePasskeyName("web enroll", pos)
	if err != nil {
		return err
	}
	if err := requireTerminal(env, "create a passkey enrollment link"); err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	resp, err := c.WebEnroll(name)
	if err != nil {
		return err
	}
	fmt.Fprintf(env.Stderr, "Open this link once, within 10 minutes, on the device that holds the passkey %q:\n", name)
	return writeJSON(env.Stdout, resp)
}

func webList(args []string, env Env) error {
	fs := newFlags("web list")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("web list takes no arguments")
	}
	c, err := dial()
	if err != nil {
		return err
	}
	l, err := c.WebCredentials()
	if err != nil {
		return err
	}
	return writeJSON(env.Stdout, l)
}

func webRevoke(args []string, env Env) error {
	fs := newFlags("web revoke")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := onePasskeyName("web revoke", pos)
	if err != nil {
		return err
	}
	if err := requireTerminal(env, "revoke a passkey"); err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	all, err := c.WebCredentials()
	if err != nil {
		return err
	}
	found := false
	for _, v := range all {
		if v.Name == name {
			found = true
			fmt.Fprintf(env.Stderr, "Revoke passkey %s (its web sessions end):\n", name)
			if err := writeJSON(env.Stderr, v); err != nil {
				return err
			}
		}
	}
	if !found {
		return errors.New("no passkey " + name)
	}
	if err := confirm(env, "revoke", fmt.Sprintf("passkey %s not revoked", name)); err != nil {
		return err
	}
	if err := c.WebRevoke(name); err != nil {
		return err
	}
	return writeJSON(env.Stdout, map[string]string{"name": name, "status": "revoked"})
}
