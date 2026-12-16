package policy

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/browserrelay"
)

type BrowserRelaySettings struct {
	Origins     []string `yaml:"origins"`
	LocalOpener []string `yaml:"local_opener"`
	Socket      string   `yaml:"socket"`
	Helper      string   `yaml:"helper"`
}

const maxBrowserRelayOrigins = 32

func (b BrowserRelaySettings) Enabled() bool { return len(b.Origins) > 0 }

func (c *Config) normalizeBrowserRelay() error {
	b := &c.BrowserRelay
	if !b.Enabled() {
		if len(b.LocalOpener) > 0 || b.Socket != "" || b.Helper != "" {
			return fmt.Errorf("browser_relay needs origins; without them the relay is off and its other settings do nothing")
		}
		return nil
	}
	if len(b.Origins) > maxBrowserRelayOrigins {
		return fmt.Errorf("browser_relay.origins: at most %d entries", maxBrowserRelayOrigins)
	}
	seen := map[string]bool{}
	for i, o := range b.Origins {
		n, err := browserrelay.NormalizeOrigin(o)
		if err != nil {
			return fmt.Errorf("browser_relay.origins[%d]: %w", i, err)
		}
		if seen[n] {
			return fmt.Errorf("browser_relay.origins[%d]: %q is listed twice", i, o)
		}
		seen[n] = true
		b.Origins[i] = n
	}
	if len(b.LocalOpener) == 0 {
		b.LocalOpener = []string{"xdg-open"}
	}
	for i, a := range b.LocalOpener {
		if a == "" || strings.ContainsRune(a, 0) {
			return fmt.Errorf("browser_relay.local_opener[%d] must not be empty", i)
		}
	}
	if b.Socket == "" && c.Listen.AdminSocket != "" {
		b.Socket = filepath.Join(filepath.Dir(c.Listen.AdminSocket), "browser.sock")
	}
	for _, p := range []struct{ name, v string }{{"browser_relay.socket", b.Socket}, {"browser_relay.helper", b.Helper}} {
		if p.v != "" && (!filepath.IsAbs(p.v) || filepath.Clean(p.v) != p.v || p.v == "/") {
			return fmt.Errorf("%s must be an absolute, clean path, got %q", p.name, p.v)
		}
	}
	if b.Socket == c.Listen.AdminSocket {
		return fmt.Errorf("browser_relay.socket must differ from listen.admin_socket")
	}
	return nil
}
