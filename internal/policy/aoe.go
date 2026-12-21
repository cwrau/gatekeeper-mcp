package policy

type AoESettings struct {
	Origin string `yaml:"origin"`
}

func (c *Config) validateAoE() error {
	if c.AoE.Origin == "" {
		return nil
	}
	origin, err := canonicalOrigin("aoe.origin", c.AoE.Origin)
	if err != nil {
		return err
	}
	c.AoE.Origin = origin
	return nil
}
