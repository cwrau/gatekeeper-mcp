package upstream

import (
	"fmt"
	"log/slog"
	"strings"
)

func loginNames(tokenCommands map[string][]string, names map[string]string) map[string]string {
	out := map[string]string{}
	for u := range tokenCommands {
		out[strings.TrimSuffix(u, "/")] = ""
	}
	for u, name := range names {
		out[strings.TrimSuffix(u, "/")] = name
	}
	return out
}

func (p *Pool) checkLoginName(name string, d Def) error {
	want, ok := p.names[strings.TrimSuffix(d.URL, "/")]
	if d.Kind() == KindStdio || !ok || want == name {
		return nil
	}
	slog.Warn("upstream refused: the login configured for its URL belongs to another name", "upstream", name, "allowed", want)
	return fmt.Errorf("%w: the login configured for this URL is only for the upstream name that upstream_names gives it", ErrUnavailable)
}
