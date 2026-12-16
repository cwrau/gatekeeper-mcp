package policy

import (
	"slices"
	"testing"
)

func relayCfg(block string) string {
	return webCfg("  web: 127.0.0.1:8788\n", "  client_ip_header: CF-Connecting-IP\n", webOK+block)
}

func TestBrowserRelayOffByDefault(t *testing.T) {
	c := load(t, relayCfg(""))
	if c.BrowserRelay.Enabled() || c.BrowserRelay.Socket != "" || len(c.BrowserRelay.LocalOpener) != 0 {
		t.Fatalf("relay settings %+v", c.BrowserRelay)
	}
}

func TestBrowserRelayDefaults(t *testing.T) {
	c := load(t, relayCfg("browser_relay:\n  origins:\n    - https://Issuer.Example.com:443/\n"))
	b := c.BrowserRelay
	if !b.Enabled() || !slices.Equal(b.Origins, []string{"https://issuer.example.com"}) || !slices.Equal(b.LocalOpener, []string{"xdg-open"}) || b.Socket != "/tmp/browser.sock" {
		t.Fatalf("relay settings %+v", b)
	}
}

func TestBrowserRelayExplicit(t *testing.T) {
	c := load(t, relayCfg("browser_relay:\n  origins:\n    - https://issuer.example.com:8443\n  local_opener:\n    - firefox\n    - --new-tab\n  socket: /run/gk/b.sock\n  helper: /usr/bin/gatekeeper-browser-open\n"))
	b := c.BrowserRelay
	if b.Origins[0] != "https://issuer.example.com:8443" || !slices.Equal(b.LocalOpener, []string{"firefox", "--new-tab"}) || b.Socket != "/run/gk/b.sock" || b.Helper != "/usr/bin/gatekeeper-browser-open" {
		t.Fatalf("relay settings %+v", b)
	}
}

func TestBrowserRelayRefusals(t *testing.T) {
	for name, block := range map[string]string{
		"http origin":       "browser_relay:\n  origins:\n    - http://issuer.example.com\n",
		"path origin":       "browser_relay:\n  origins:\n    - https://issuer.example.com/auth\n",
		"duplicate":         "browser_relay:\n  origins:\n    - https://issuer.example.com\n    - https://issuer.example.com:443\n",
		"settings, no list": "browser_relay:\n  socket: /run/gk/b.sock\n",
		"relative socket":   "browser_relay:\n  origins:\n    - https://issuer.example.com\n  socket: b.sock\n",
		"admin socket":      "browser_relay:\n  origins:\n    - https://issuer.example.com\n  socket: /tmp/g.sock\n",
		"empty opener arg":  "browser_relay:\n  origins:\n    - https://issuer.example.com\n  local_opener:\n    - \"\"\n",
		"relative helper":   "browser_relay:\n  origins:\n    - https://issuer.example.com\n  helper: gatekeeper-browser-open\n",
	} {
		t.Run(name, func(t *testing.T) { loadErr(t, relayCfg(block), "browser_relay") })
	}
	loadErr(t, relayCfg("browser_relay:\n  origins:\n    - https://issuer.example.com\n  allow_plain: true\n"), "allow_plain")
}
