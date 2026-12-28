package upstream

import (
	"fmt"
	"log/slog"
)

func (p *Pool) checkLoginName(name string, d Def) error {
	if d.Kind() == KindStdio || d.AuthMode() == AuthNone && p.tokenSourceFor(d) == nil {
		return nil
	}
	if p.o.MayUse != nil && p.o.MayUse(d.URL, name) || p.o.MayUse == nil && p.tokenSourceFor(d) == nil {
		return nil
	}
	slog.Warn("upstream refused: the login for its URL belongs to another name", "upstream", name)
	return fmt.Errorf("%w: the login for this URL is only for another upstream name (see upstream_names)", ErrUnavailable)
}
