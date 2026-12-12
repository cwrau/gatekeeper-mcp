package policy

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const hostsBase = `
listen:
  mcp: 172.17.0.1:8787
  approval: 127.0.0.1:8788
  admin_socket: /x
  hosts: '127.0.0.1:8789'
approval:
  base_url: https://x
audit_path: /a
sessions_path: /var/lib/gk/sessions.json
version: 2
`

func TestRemoteHostsLoad(t *testing.T) {
	c := load(t, hostsBase+`
remote_hosts:
  example-host:
    scratch_dir: /home/me/work/.gatekeeper-remote
    scratch_rules:
      - match: 'github\.com/example-org/.*'
        dir: /home/me/projects/.gatekeeper-remote
    max_upload_mib: 128
    max_diff_kib: 2048
  other:
    max_upload_mib: 0
`)
	if c.Listen.Hosts != "127.0.0.1:8789" {
		t.Fatalf("listen.hosts = %q", c.Listen.Hosts)
	}
	h := c.RemoteHosts["example-host"]
	if h.ScratchDir != "/home/me/work/.gatekeeper-remote" || len(h.ScratchRules) != 1 || h.MaxUploadMiB != 128 || h.MaxDiffKiB != 2048 {
		t.Fatalf("host = %+v", h)
	}
	if !h.ScratchRules[0].Regexp().MatchString("github.com/example-org/repo") || h.ScratchRules[0].Dir != "/home/me/projects/.gatekeeper-remote" {
		t.Fatalf("rule = %+v", h.ScratchRules[0])
	}
	o := c.RemoteHosts["other"]
	if o.MaxUploadMiB != DefaultMaxUploadMiB || o.MaxDiffKiB != DefaultMaxDiffKiB {
		t.Fatalf("defaults not applied: %+v", o)
	}
}

func TestRemoteHostsOptional(t *testing.T) {
	c := load(t, strings.Replace(hostsBase, "  hosts: '127.0.0.1:8789'\n", "", 1))
	if c.Listen.Hosts != "" || len(c.RemoteHosts) != 0 {
		t.Fatalf("unexpected %+v %+v", c.Listen.Hosts, c.RemoteHosts)
	}
}

func TestListenHostsValidation(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:8789", "172.17.0.1:8789", ":8789", "127.0.0.1", "127.0.0.1:0", "example.com:80"} {
		t.Run(bad, func(t *testing.T) {
			loadErr(t, strings.Replace(hostsBase, "'127.0.0.1:8789'", "'"+bad+"'", 1), "listen.hosts")
		})
	}
	loadErr(t, strings.Replace(hostsBase, "'127.0.0.1:8789'", "'127.0.0.1:8788'", 1), "different")
	loadErr(t, strings.Replace(hostsBase, "172.17.0.1:8787", "0.0.0.0:8789", 1), "different")
	load(t, strings.Replace(hostsBase, "'127.0.0.1:8789'", "'[::1]:8789'", 1))
}

func TestRemoteHostsValidation(t *testing.T) {
	cases := map[string]struct{ yaml, want string }{
		"bad name":        {"remote_hosts:\n  Bad_Name: {}\n", "host name"},
		"relative dir":    {"remote_hosts:\n  h:\n    scratch_dir: rel/dir\n", "scratch_dir"},
		"unclean dir":     {"remote_hosts:\n  h:\n    scratch_dir: /a/../b\n", "scratch_dir"},
		"root dir":        {"remote_hosts:\n  h:\n    scratch_dir: /\n", "scratch_dir"},
		"state dir":       {"remote_hosts:\n  h:\n    scratch_dir: /var/lib/gk\n", "state"},
		"rule bad regexp": {"remote_hosts:\n  h:\n    scratch_rules:\n      - match: '('\n        dir: /x\n", "match"},
		"rule empty":      {"remote_hosts:\n  h:\n    scratch_rules:\n      - match: ''\n        dir: /x\n", "match"},
		"rule rel dir":    {"remote_hosts:\n  h:\n    scratch_rules:\n      - match: 'a'\n        dir: x\n", "dir"},
		"ancestor dir":    {"remote_hosts:\n  h:\n    scratch_dir: /var/lib\n", "state"},
		"rule ancestor":   {"remote_hosts:\n  h:\n    scratch_rules:\n      - match: 'a'\n        dir: /var\n", "state"},
		"bad git_hooks":   {"remote_hosts:\n  h:\n    git_hooks: host\n", "git_hooks"},
		"rule state dir":  {"remote_hosts:\n  h:\n    scratch_rules:\n      - match: 'a'\n        dir: /var/lib/gk\n", "state"},
		"negative upload": {"remote_hosts:\n  h:\n    max_upload_mib: -1\n", "max_upload_mib"},
		"huge upload":     {"remote_hosts:\n  h:\n    max_upload_mib: 100000\n", "max_upload_mib"},
		"negative diff":   {"remote_hosts:\n  h:\n    max_diff_kib: -5\n", "max_diff_kib"},
		"huge diff":       {"remote_hosts:\n  h:\n    max_diff_kib: 99999999\n", "max_diff_kib"},
		"unknown key":     {"remote_hosts:\n  h:\n    nope: 1\n", "nope"},
		"float":           {"remote_hosts:\n  h:\n    max_upload_mib: 1.5\n", "integer"},
		"negative ttl":    {"remote_hosts:\n  h:\n    session_ttl: -1h\n", "session_ttl"},
		"huge ttl":        {"remote_hosts:\n  h:\n    session_ttl: 721h\n", "session_ttl"},
		"bad ttl":         {"remote_hosts:\n  h:\n    session_ttl: soon\n", "time.Duration"},
		"negative sess":   {"remote_hosts:\n  h:\n    max_sessions: -1\n", "max_sessions"},
		"huge sess":       {"remote_hosts:\n  h:\n    max_sessions: 100000\n", "max_sessions"},
		"negative repos":  {"remote_hosts:\n  h:\n    max_repos: -1\n", "max_repos"},
		"huge repos":      {"remote_hosts:\n  h:\n    max_repos: 10000000\n", "max_repos"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) { loadErr(t, hostsBase+tc.yaml, tc.want) })
	}
}

func TestRemoteHostProfile(t *testing.T) {
	c := load(t, hostsBase+"remote_hosts:\n  h:\n    profile: remote-ci_1.x\n  g: {}\n")
	if c.RemoteHosts["h"].Profile != "remote-ci_1.x" || c.RemoteHosts["g"].Profile != "" {
		t.Fatalf("%+v", c.RemoteHosts)
	}
	loadErr(t, hostsBase+"remote_hosts:\n  h:\n    profile: 'a b'\n", "profile")
	loadErr(t, hostsBase+"remote_hosts:\n  h:\n    profile: '"+strings.Repeat("a", 65)+"'\n", "profile")
}

func TestRemoteHostResourceCaps(t *testing.T) {
	c := load(t, hostsBase+"remote_hosts:\n  h:\n    session_ttl: 48h\n    max_sessions: 4\n    max_repos: 10\n  g: {}\n")
	h, g := c.RemoteHosts["h"], c.RemoteHosts["g"]
	if h.SessionTTL != 48*time.Hour || h.MaxSessions != 4 || h.MaxRepos != 10 {
		t.Fatalf("%+v", h)
	}
	if g.SessionTTL != DefaultSessionTTL || g.MaxSessions != DefaultMaxSessions || g.MaxRepos != DefaultMaxRepos {
		t.Fatalf("defaults: %+v", g)
	}
	if DefaultSessionTTL != 24*time.Hour || DefaultMaxSessions != 32 || DefaultMaxRepos != 256 {
		t.Fatal("documented defaults changed")
	}
}

func TestRemoteHostGitHooks(t *testing.T) {
	c := load(t, hostsBase+"remote_hosts:\n  h:\n    git_hooks: none\n  g:\n    git_hooks: inherit\n  i: {}\n")
	if c.RemoteHosts["h"].GitHooks != "none" || c.RemoteHosts["g"].GitHooks != "inherit" || c.RemoteHosts["i"].GitHooks != "none" {
		t.Fatalf("%+v", c.RemoteHosts)
	}
}

func TestRemoteHostMaxProcesses(t *testing.T) {
	c := load(t, hostsBase+"remote_hosts:\n  h:\n    max_processes: 3\n  g: {}\n")
	if c.RemoteHosts["h"].MaxProcesses != 3 || c.RemoteHosts["g"].MaxProcesses != DefaultMaxHostProcesses || DefaultMaxHostProcesses != 8 {
		t.Fatalf("%+v", c.RemoteHosts)
	}
	loadErr(t, hostsBase+"remote_hosts:\n  h:\n    max_processes: -1\n", "max_processes")
	loadErr(t, hostsBase+"remote_hosts:\n  h:\n    max_processes: 257\n", "max_processes")
}

func TestRemoteHostGitHooksDefaultIsNone(t *testing.T) {
	c := load(t, hostsBase+"remote_hosts:\n  h: {}\n  g:\n    git_hooks: inherit\n")
	if c.RemoteHosts["h"].GitHooks != "none" || c.RemoteHosts["g"].GitHooks != "inherit" {
		t.Fatalf("%+v", c.RemoteHosts)
	}
}

func TestRemoteHostQuotaAndRateKeys(t *testing.T) {
	c := load(t, hostsBase+`
remote_hosts:
  h:
    max_scratch_mib: 100
    max_diff_store_mib: 50
    max_upload_mib_per_day: 70
    calls_per_minute: 30
    tier2_per_minute: 4
    max_pending: 2
  g: {}
`)
	h, g := c.RemoteHosts["h"], c.RemoteHosts["g"]
	if h.MaxScratchMiB != 100 || h.MaxDiffStoreMiB != 50 || h.MaxUploadMiBPerDay != 70 || h.CallsPerMinute != 30 || h.Tier2PerMinute != 4 || h.MaxPending != 2 {
		t.Fatalf("%+v", h)
	}
	if g.MaxScratchMiB != 2048 || g.MaxDiffStoreMiB != 512 || g.MaxUploadMiBPerDay != 2048 || g.CallsPerMinute != 120 || g.Tier2PerMinute != 12 || g.MaxPending != 6 {
		t.Fatalf("defaults: %+v", g)
	}
}

func TestRemoteHostQuotaAndRateValidation(t *testing.T) {
	for key, limit := range map[string]int{
		"max_scratch_mib": 65536, "max_diff_store_mib": 65536, "max_upload_mib_per_day": 65536,
		"calls_per_minute": 6000, "tier2_per_minute": 600, "max_pending": 20,
	} {
		loadErr(t, hostsBase+fmt.Sprintf("remote_hosts:\n  h:\n    %s: -1\n", key), key)
		loadErr(t, hostsBase+fmt.Sprintf("remote_hosts:\n  h:\n    %s: %d\n", key, limit+1), key)
		load(t, hostsBase+fmt.Sprintf("remote_hosts:\n  h:\n    %s: %d\n", key, limit))
	}
}

func TestRemoteHostScratchRuleMatchesTheWholeKey(t *testing.T) {
	c := load(t, hostsBase+"remote_hosts:\n  h:\n    scratch_rules:\n      - match: 'a|ab'\n        dir: /x\n")
	re := c.RemoteHosts["h"].ScratchRules[0].Regexp()
	if !re.MatchString("a") || !re.MatchString("ab") || re.MatchString("abc") || re.MatchString("xa") {
		t.Fatalf("rule is not anchored: %s", re)
	}
}

func TestRemoteHostScratchRuleCannotBreakOutOfItsAnchors(t *testing.T) {
	loadErr(t, hostsBase+"remote_hosts:\n  h:\n    scratch_rules:\n      - match: 'a)|(b'\n        dir: /x\n", "match")
}

func TestRemoteHostMaxResignDefaultAndHardMaximum(t *testing.T) {
	c := load(t, hostsBase+"remote_hosts:\n  h:\n    max_resign: 7\n  g: {}\n")
	if c.RemoteHosts["h"].MaxResign != 7 || c.RemoteHosts["g"].MaxResign != DefaultMaxResign || DefaultMaxResign != 50 {
		t.Fatalf("%+v", c.RemoteHosts)
	}
	load(t, hostsBase+"remote_hosts:\n  h:\n    max_resign: 50\n")
	loadErr(t, hostsBase+"remote_hosts:\n  h:\n    max_resign: 51\n", "max_resign")
	loadErr(t, hostsBase+"remote_hosts:\n  h:\n    max_resign: -1\n", "max_resign")
}

func TestRemoteHostMaxDownloadMiBPerDay(t *testing.T) {
	c := load(t, hostsBase+"remote_hosts:\n  h:\n    max_download_mib_per_day: 70\n  g: {}\n")
	if c.RemoteHosts["h"].MaxDownloadMiBPerDay != 70 || c.RemoteHosts["g"].MaxDownloadMiBPerDay != 2048 {
		t.Fatalf("%+v", c.RemoteHosts)
	}
	load(t, hostsBase+"remote_hosts:\n  h:\n    max_download_mib_per_day: 65536\n")
	loadErr(t, hostsBase+"remote_hosts:\n  h:\n    max_download_mib_per_day: 65537\n", "max_download_mib_per_day")
	loadErr(t, hostsBase+"remote_hosts:\n  h:\n    max_download_mib_per_day: -1\n", "max_download_mib_per_day")
}

func TestRemoteHostMaxSignaturesPerDay(t *testing.T) {
	c := load(t, hostsBase+"remote_hosts:\n  h:\n    max_signatures_per_day: 70\n  g: {}\n")
	if c.RemoteHosts["h"].MaxSignaturesPerDay != 70 || c.RemoteHosts["g"].MaxSignaturesPerDay != DefaultMaxSignaturesPerDay {
		t.Fatalf("%+v", c.RemoteHosts)
	}
	load(t, hostsBase+"remote_hosts:\n  h:\n    max_signatures_per_day: 100000\n")
	loadErr(t, hostsBase+"remote_hosts:\n  h:\n    max_signatures_per_day: 100001\n", "max_signatures_per_day")
	loadErr(t, hostsBase+"remote_hosts:\n  h:\n    max_signatures_per_day: -1\n", "max_signatures_per_day")
}

func TestRemoteHostPushConfig(t *testing.T) {
	c := load(t, hostsBase+`
remote_hosts:
  example-host:
    push_config:
      pushrules.allowDefaultPush: 'true'
      myrules.mode: strict
`)
	if got := c.RemoteHosts["example-host"].PushConfig["pushrules.allowDefaultPush"]; got != "true" {
		t.Fatalf("push_config = %+v", c.RemoteHosts["example-host"].PushConfig)
	}
	for _, key := range []string{"core.hooksPath", "hook.x.command", "user.name", "pushrules", "pushrules.a.b", "url.x.insteadOf", "pushrules.bad key"} {
		loadErr(t, hostsBase+"remote_hosts:\n  example-host:\n    push_config:\n      '"+key+"': x\n", "push_config")
	}
}
