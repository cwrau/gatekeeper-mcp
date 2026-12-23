package cli

func rulesCmd(args []string, env Env) error {
	if len(args) == 0 {
		return usageErr("rules: missing subcommand")
	}
	switch args[0] {
	case "list":
		fs := newFlags("rules list")
		dial := adminFlags(fs, env)
		pos, err := parse(fs, args[1:])
		if err != nil {
			return err
		}
		if len(pos) != 0 {
			return usageErr("rules list takes no arguments")
		}
		c, err := dial()
		if err != nil {
			return err
		}
		l, err := c.Rules()
		if err != nil {
			return err
		}
		return writeJSON(env.Stdout, l)
	case "delete":
		fs := newFlags("rules delete")
		dial := adminFlags(fs, env)
		pos, err := parse(fs, args[1:])
		if err != nil {
			return err
		}
		id, err := oneID("rules delete", pos)
		if err != nil {
			return err
		}
		c, err := dial()
		if err != nil {
			return err
		}
		if err := c.RuleDelete(id); err != nil {
			return err
		}
		return writeJSON(env.Stdout, map[string]string{"id": id, "status": "deleted"})
	}
	return usageErr("rules: unknown subcommand %q", args[0])
}
