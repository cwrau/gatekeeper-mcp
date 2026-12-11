package policy

import (
	"strings"
	"testing"
	"time"
)

func webCfg(listen, approvalBlock, webBlock string) string {
	return "listen:\n  mcp: 0.0.0.0:8787\n" + listen + "  admin_socket: /tmp/g.sock\n" +
		"approval:\n" + approvalBlock +
		webBlock +
		"audit_path: /tmp/audit.jsonl\nsessions_path: /tmp/sessions.json\n" + v2
}

const webOK = "web:\n  origin: https://gate.example.com\n"

func TestWebListenerWithOrigin(t *testing.T) {
	c := load(t, webCfg("  web: 127.0.0.1:8788\n", "  client_ip_header: CF-Connecting-IP\n", webOK))
	if c.Listen.Web != "127.0.0.1:8788" || c.Web.Origin != "https://gate.example.com" {
		t.Fatalf("listen.web %q, web.origin %q", c.Listen.Web, c.Web.Origin)
	}
	if c.Web.SessionIdle != 15*time.Minute || c.Web.SessionMax != time.Hour {
		t.Fatalf("session defaults %s / %s", c.Web.SessionIdle, c.Web.SessionMax)
	}
	if got := c.NotifyBase(); got != "https://gate.example.com" {
		t.Fatalf("notify base %q", got)
	}
}

func TestListenApprovalIsAnAliasOfListenWeb(t *testing.T) {
	c := load(t, sample)
	if c.Listen.Web != "127.0.0.1:8788" {
		t.Fatalf("listen.web from the alias = %q", c.Listen.Web)
	}
	if c.Web.Origin != "" || c.NotifyBase() != "https://gate.example.com" {
		t.Fatalf("origin %q, notify base %q", c.Web.Origin, c.NotifyBase())
	}
	loadErr(t, webCfg("  web: 127.0.0.1:8788\n  approval: 127.0.0.1:8789\n", "  client_ip_header: CF-Connecting-IP\n", webOK), "listen.approval")
	c = load(t, webCfg("  approval: 127.0.0.1:8788\n", "  base_url: http://127.0.0.1:8788\n  client_ip_header: CF-Connecting-IP\n", webOK))
	if c.NotifyBase() != "https://gate.example.com" {
		t.Fatalf("web.origin must win over approval.base_url, got %q", c.NotifyBase())
	}
}

func TestListenWebNeedsOrigin(t *testing.T) {
	loadErr(t, webCfg("  web: 127.0.0.1:8788\n", "  base_url: https://gate.example.com\n", ""), "web.origin")
}

func TestWebListenerLoopbackOnly(t *testing.T) {
	loadErr(t, webCfg("  web: 0.0.0.0:8788\n", "  client_ip_header: CF-Connecting-IP\n", webOK), "listen.web must bind a loopback address")
	loadErr(t, webCfg("  web: 127.0.0.1:8787\n", "  client_ip_header: CF-Connecting-IP\n", webOK), "different")
}

func TestOriginNeedsClientIPHeader(t *testing.T) {
	loadErr(t, webCfg("  web: 127.0.0.1:8788\n", "  timeout: 10m\n", webOK), "approval.client_ip_header")
}

func TestBaseURLOptionalWithOrigin(t *testing.T) {
	load(t, webCfg("  web: 127.0.0.1:8788\n", "  client_ip_header: CF-Connecting-IP\n", webOK))
	loadErr(t, webCfg("  approval: 127.0.0.1:8788\n", "  client_ip_header: CF-Connecting-IP\n", ""), "approval.base_url is required")
}

func TestOriginValidation(t *testing.T) {
	for _, o := range []string{
		"http://gate.example.com", "https://", "gate.example.com", "https://gate.example.com/path",
		"https://gate.example.com/?q", "https://gate.example.com/#f", "https://u@gate.example.com",
		"https://127.0.0.1", "https://[::1]", "https://gate.example.com:0", "https://gate.example.com:x",
		"https://gate example.com", "https://gate.example.com.",
	} {
		t.Run(o, func(t *testing.T) {
			loadErr(t, webCfg("  web: 127.0.0.1:8788\n", "  client_ip_header: CF-Connecting-IP\n", "web:\n  origin: '"+o+"'\n"), "web.origin")
		})
	}
	c := load(t, webCfg("  web: 127.0.0.1:8788\n", "  client_ip_header: CF-Connecting-IP\n", "web:\n  origin: https://Gate.Example.com:8443/\n"))
	if c.Web.Origin != "https://gate.example.com:8443" {
		t.Fatalf("origin not canonical: %q", c.Web.Origin)
	}
}

func TestWebSessionBounds(t *testing.T) {
	base := func(extra string) string {
		return webCfg("  web: 127.0.0.1:8788\n", "  client_ip_header: CF-Connecting-IP\n", webOK+extra)
	}
	c := load(t, base("  session_idle: 5m\n  session_max: 8h\n"))
	if c.Web.SessionIdle != 5*time.Minute || c.Web.SessionMax != 8*time.Hour {
		t.Fatalf("got %s / %s", c.Web.SessionIdle, c.Web.SessionMax)
	}
	for _, bad := range []string{
		"  session_max: 9h\n", "  session_idle: 30s\n", "  session_idle: 2h\n  session_max: 1h\n", "  session_idle: -1m\n",
	} {
		t.Run(strings.TrimSpace(bad), func(t *testing.T) { loadErr(t, base(bad), "web.session_") })
	}
}

func TestSpoofableClientIPHeadersRefused(t *testing.T) {
	for _, h := range []string{"X-Forwarded-For", "x-forwarded-for", "True-Client-IP", "true-client-ip", "Forwarded", "X-Forwarded-Host", " X-Forwarded-For "} {
		t.Run(h, func(t *testing.T) {
			loadErr(t, strings.Replace(sample, "base_url: https://gate.example.com", "base_url: https://gate.example.com\n  client_ip_header: '"+h+"'", 1), "approval.client_ip_header")
		})
	}
	for _, h := range []string{"CF-Connecting-IP", "Cf-Connecting-Ip", "X-Real-IP"} {
		c := load(t, strings.Replace(sample, "base_url: https://gate.example.com", "base_url: https://gate.example.com\n  client_ip_header: "+h, 1))
		if c.Approval.ClientIPHeader != h {
			t.Fatalf("%q kept as %q", h, c.Approval.ClientIPHeader)
		}
	}
}
