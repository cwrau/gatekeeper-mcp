package cli

func hostPrune(args []string, env Env) error {
	fs := newFlags("host prune")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := oneHostName("host prune", pos)
	if err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	res, err := c.PruneHost(name)
	if err != nil {
		return err
	}
	return writeJSON(env.Stdout, map[string]any{"name": name, "removed": res.Removed, "busy": res.Busy})
}
