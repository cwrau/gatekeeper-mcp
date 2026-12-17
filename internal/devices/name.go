package devices

import "regexp"

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func ValidName(s string) bool { return nameRE.MatchString(s) }
