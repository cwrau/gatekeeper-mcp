// Package policy loads the gatekeeper YAML config and decides, per action,
// which approval tier applies. Anything not explicitly allowed is denied.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/gitsafe"
	"gopkg.in/yaml.v3"
)

type Tier int

const (
	Deny  Tier = -1
	Tier0 Tier = 0
	Tier1 Tier = 1
	Tier2 Tier = 2
)

func (t Tier) String() string {
	if t == Deny {
		return "deny"
	}
	return strconv.Itoa(int(t))
}

// Int is a config integer that must be written as a plain YAML integer: yaml.v3
// would otherwise truncate 1.5 to 1.
type Int int

func (i *Int) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode || n.ShortTag() != "!!int" {
		return fmt.Errorf("line %d: must be an integer, got %q", n.Line, n.Value)
	}
	var v int
	if err := n.Decode(&v); err != nil {
		return err
	}
	*i = Int(v)
	return nil
}

// UnmarshalYAML accepts only the plain scalars deny, 0, 1 and 2. Quoted or
// otherwise typed scalars are rejected so a mistyped tier can never be read
// as something more permissive than intended.
func (t *Tier) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode || n.Style != 0 {
		return fmt.Errorf("line %d: tier must be a plain scalar: deny, 0, 1 or 2", n.Line)
	}
	switch n.Value {
	case "deny":
		*t = Deny
	case "0":
		*t = Tier0
	case "1":
		*t = Tier1
	case "2":
		*t = Tier2
	default:
		return fmt.Errorf("line %d: tier must be deny, 0, 1 or 2, got %q", n.Line, n.Value)
	}
	return nil
}

type Config struct {
	NotifyCommand []string `yaml:"notify_command"`
	AuditPath     string   `yaml:"audit_path"`
	SessionsPath  string   `yaml:"sessions_path"`
	StateDB       string   `yaml:"state_db"`
	Listen        struct {
		MCP         string `yaml:"mcp"`
		Web         string `yaml:"web"`
		Approval    string `yaml:"approval"`
		AdminSocket string `yaml:"admin_socket"`
		Hosts       string `yaml:"hosts"`
	} `yaml:"listen"`
	Web         WebSettings           `yaml:"web"`
	AoE         AoESettings           `yaml:"aoe"`
	RemoteHosts map[string]RemoteHost `yaml:"remote_hosts"`
	Approval    struct {
		Timeout           time.Duration `yaml:"timeout"`
		BaseURL           string        `yaml:"base_url"`
		NotifyURLTemplate string        `yaml:"notify_url_template"`
		ClientIPHeader    string        `yaml:"client_ip_header"`
		RateLimit         Int           `yaml:"rate_limit"`
	} `yaml:"approval"`
	Limits struct {
		ToolCallsPerMinute     Int `yaml:"tool_calls_per_minute"`
		Tier2RequestsPerMinute Int `yaml:"tier2_requests_per_minute"`
	} `yaml:"limits"`
	RepoConfigAllow []string `yaml:"repo_config_allow"`
	// GitHooks is host or none (default none). host lets git_commit and git_push run the host
	// user's own global and system git hooks. WARNING: git runs a hook with the sandbox-controlled
	// work tree as its working directory, so a host hook that dispatches to anything repo-local
	// (pre-commit framework, husky, .githooks, lefthook, ./scripts, make, linters or formatters
	// reading repo config) runs sandbox code as the host user; gatekeeper cannot make that safe,
	// use none for such setups. none keeps the old behaviour: gatekeeper adds no hook, but real
	// git still reads the host global config natively (see GitHooksNone).
	GitHooks string `yaml:"git_hooks"`
	// GitHTTPS moves pushes and fetches of every host gh or glab is logged in to (forge
	// detection) from ssh to https with that CLI's login; see gitexec.Repo.HTTPS.
	GitHTTPS          bool                   `yaml:"git_https"`
	Upstreams         UpstreamSettings       `yaml:"upstreams"`
	OAuthClients      map[string]OAuthClient `yaml:"oauth_clients"`
	TokenCommands     map[string][]string    `yaml:"token_commands"`
	UpstreamNames     map[string]string      `yaml:"upstream_names"`
	UpstreamURLs      map[string]string      `yaml:"upstream_urls"`
	BrowserRelay      BrowserRelaySettings   `yaml:"browser_relay"`
	Signing           SigningSettings        `yaml:"signing"`
	Version           Int                    `yaml:"version"`
	Default           *Tier                  `yaml:"default"`
	MCPDefault        *Tier                  `yaml:"mcp_default"`
	FourEyes          *bool                  `yaml:"four_eyes"`
	ProtectedFallback []string               `yaml:"protected_fallback"`
	Rules             []Rule                 `yaml:"rules"`

	webKey     string
	remembered []Remembered
	now        func() time.Time
}

const (
	defaultTimeout   = 10 * time.Minute
	defaultRateLimit = 30
	// Per-session limits (see gate.Gate); 0 in the file means the default.
	defaultToolCallsPerMinute = 120
	defaultTier2PerMinute     = 6
	maxToolCallsPerMinute     = 6000
	maxTier2PerMinute         = 600
	// Sub-second timeouts are almost certainly a unit mistake.
	minTimeout = time.Second
)

const (
	DefaultUpstreamIdleTimeout  = 30 * time.Minute
	DefaultMaxUpstreamProcesses = 32
	maxUpstreamProcesses        = 1024
)

var hostNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

const (
	DefaultMaxUploadMiB     = 256
	DefaultMaxDiffKiB       = 4096
	DefaultSessionTTL       = 24 * time.Hour
	DefaultMaxSessions      = 32
	DefaultMaxRepos         = 256
	DefaultMaxHostProcesses = 8
	DefaultMaxResign        = 50
	maxHostProcesses        = 256
	maxUploadMiB            = 4096
	maxDiffKiB              = 65536
	maxSessionTTL           = 720 * time.Hour
	maxSessionsPerHost      = 1024
	maxReposPerHost         = 65536

	DefaultMaxScratchMiB        = 2048
	DefaultMaxDiffStoreMiB      = 512
	DefaultMaxUploadMiBPerDay   = 2048
	DefaultMaxDownloadMiBPerDay = 2048
	DefaultMaxSignaturesPerDay  = 500
	maxSignaturesPerDay         = 100000
	maxPushConfig               = 32
	maxPushConfigValue          = 1024
	DefaultHostCallsPerMinute   = 120
	DefaultHostTier2PerMinute   = 12
	DefaultHostMaxPending       = 6
	maxHostMiB                  = 65536
	maxHostCallsPerMinute       = 6000
	maxHostTier2PerMinute       = 600
	maxHostPending              = 20
)

type RemoteHost struct {
	ScratchDir   string        `yaml:"scratch_dir"`
	ScratchRules []ScratchRule `yaml:"scratch_rules"`
	MaxUploadMiB Int           `yaml:"max_upload_mib"`
	MaxDiffKiB   Int           `yaml:"max_diff_kib"`
	Profile      string        `yaml:"profile"`
	SessionTTL   time.Duration `yaml:"session_ttl"`
	MaxSessions  Int           `yaml:"max_sessions"`
	MaxRepos     Int           `yaml:"max_repos"`
	MaxProcesses Int           `yaml:"max_processes"`
	MaxResign    Int           `yaml:"max_resign"`
	GitHooks     string        `yaml:"git_hooks"`
	// PushConfig is git config the main gatekeeper gives the global pre-push hook of this host's
	// pushes (custom sections such as pushrules.* only). It is the only source of such keys for a
	// remote push: whatever the host sends in its call config is dropped.
	PushConfig map[string]string `yaml:"push_config"`

	MaxScratchMiB        Int `yaml:"max_scratch_mib"`
	MaxDiffStoreMiB      Int `yaml:"max_diff_store_mib"`
	MaxUploadMiBPerDay   Int `yaml:"max_upload_mib_per_day"`
	MaxDownloadMiBPerDay Int `yaml:"max_download_mib_per_day"`
	MaxSignaturesPerDay  Int `yaml:"max_signatures_per_day"`
	CallsPerMinute       Int `yaml:"calls_per_minute"`
	Tier2PerMinute       Int `yaml:"tier2_per_minute"`
	MaxPending           Int `yaml:"max_pending"`
}

type ScratchRule struct {
	Match string `yaml:"match"`
	Dir   string `yaml:"dir"`
	re    *regexp.Regexp
}

func (r ScratchRule) Regexp() *regexp.Regexp { return r.re }

func cleanAbs(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" }

func (c *Config) validateRemoteHosts() error {
	if c.Listen.Hosts != "" {
		host, port, err := splitListen("listen.hosts", c.Listen.Hosts)
		if err != nil {
			return err
		}
		if !isLoopbackHost(host) {
			return fmt.Errorf("listen.hosts must bind a loopback address, got %q", c.Listen.Hosts)
		}
		for _, o := range []struct{ name, addr string }{{"listen.mcp", c.Listen.MCP}, {c.webKey, c.Listen.Web}} {
			oh, op, err := splitListen(o.name, o.addr)
			if err != nil {
				return err
			}
			if op == port && bindsOverlap(oh, host) {
				return fmt.Errorf("listen.hosts and %s must be different addresses, both claim %q and %q", o.name, c.Listen.Hosts, o.addr)
			}
		}
	}
	stateDir := filepath.Dir(c.StateDB)
	for name, h := range c.RemoteHosts {
		if !hostNameRe.MatchString(name) {
			return fmt.Errorf("remote_hosts: invalid host name %q", name)
		}
		dirs := []struct{ what, p string }{}
		if h.ScratchDir != "" {
			dirs = append(dirs, struct{ what, p string }{"scratch_dir", h.ScratchDir})
		}
		for i := range h.ScratchRules {
			r := &h.ScratchRules[i]
			if r.Match == "" {
				return fmt.Errorf("remote_hosts.%s.scratch_rules[%d].match must not be empty", name, i)
			}
			if _, err := regexp.Compile(r.Match); err != nil {
				return fmt.Errorf("remote_hosts.%s.scratch_rules[%d].match: %w", name, i, err)
			}
			re, err := regexp.Compile("^(?:" + r.Match + ")$")
			if err != nil {
				return fmt.Errorf("remote_hosts.%s.scratch_rules[%d].match: %w", name, i, err)
			}
			r.re = re
			dirs = append(dirs, struct{ what, p string }{fmt.Sprintf("scratch_rules[%d].dir", i), r.Dir})
		}
		for _, d := range dirs {
			if !cleanAbs(d.p) {
				return fmt.Errorf("remote_hosts.%s.%s must be an absolute, clean path other than /, got %q", name, d.what, d.p)
			}
			if d.p == stateDir || strings.HasPrefix(stateDir, d.p+"/") {
				return fmt.Errorf("remote_hosts.%s.%s must not be the state directory %q or one of its parents", name, d.what, stateDir)
			}
		}
		if len(h.Profile) > 64 || strings.ContainsFunc(h.Profile, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '.' && r != '_' && r != '-'
		}) {
			return fmt.Errorf("remote_hosts.%s.profile may only contain letters, digits, '.', '_' and '-' (at most 64)", name)
		}
		if h.GitHooks != "" && h.GitHooks != "inherit" && h.GitHooks != GitHooksNone {
			return fmt.Errorf("remote_hosts.%s.git_hooks must be inherit or none, got %q", name, h.GitHooks)
		}
		if len(h.PushConfig) > maxPushConfig {
			return fmt.Errorf("remote_hosts.%s.push_config has more than %d keys", name, maxPushConfig)
		}
		for k, v := range h.PushConfig {
			if !gitsafe.CustomKey(k) || len(v) > maxPushConfigValue || strings.ContainsAny(v, "\x00\n\r") {
				return fmt.Errorf("remote_hosts.%s.push_config: %q is not a key of a custom section such as pushrules.<name>, or its value is longer than %d bytes or has a line break", name, k, maxPushConfigValue)
			}
		}
		if h.MaxUploadMiB < 0 || h.MaxUploadMiB > maxUploadMiB {
			return fmt.Errorf("remote_hosts.%s.max_upload_mib must be between 1 and %d (0 or unset: default), got %d", name, maxUploadMiB, h.MaxUploadMiB)
		}
		if h.SessionTTL < 0 || h.SessionTTL > maxSessionTTL {
			return fmt.Errorf("remote_hosts.%s.session_ttl must be between 1s and %s (unset: %s), got %s", name, maxSessionTTL, DefaultSessionTTL, h.SessionTTL)
		}
		if h.MaxSessions < 0 || h.MaxSessions > maxSessionsPerHost {
			return fmt.Errorf("remote_hosts.%s.max_sessions must be between 1 and %d (0 or unset: %d), got %d", name, maxSessionsPerHost, DefaultMaxSessions, h.MaxSessions)
		}
		if h.MaxRepos < 0 || h.MaxRepos > maxReposPerHost {
			return fmt.Errorf("remote_hosts.%s.max_repos must be between 1 and %d (0 or unset: %d), got %d", name, maxReposPerHost, DefaultMaxRepos, h.MaxRepos)
		}
		if h.MaxProcesses < 0 || h.MaxProcesses > maxHostProcesses {
			return fmt.Errorf("remote_hosts.%s.max_processes must be between 1 and %d (0 or unset: %d), got %d", name, maxHostProcesses, DefaultMaxHostProcesses, h.MaxProcesses)
		}
		if h.MaxResign < 0 || h.MaxResign > DefaultMaxResign {
			return fmt.Errorf("remote_hosts.%s.max_resign must be between 1 and %d (0 or unset: %d), got %d", name, DefaultMaxResign, DefaultMaxResign, h.MaxResign)
		}
		if h.MaxDiffKiB < 0 || h.MaxDiffKiB > maxDiffKiB {
			return fmt.Errorf("remote_hosts.%s.max_diff_kib must be between 1 and %d (0 or unset: default), got %d", name, maxDiffKiB, h.MaxDiffKiB)
		}
		for _, lim := range []struct {
			key      string
			v        Int
			max, def int
		}{
			{"max_scratch_mib", h.MaxScratchMiB, maxHostMiB, DefaultMaxScratchMiB},
			{"max_diff_store_mib", h.MaxDiffStoreMiB, maxHostMiB, DefaultMaxDiffStoreMiB},
			{"max_upload_mib_per_day", h.MaxUploadMiBPerDay, maxHostMiB, DefaultMaxUploadMiBPerDay},
			{"max_download_mib_per_day", h.MaxDownloadMiBPerDay, maxHostMiB, DefaultMaxDownloadMiBPerDay},
			{"max_signatures_per_day", h.MaxSignaturesPerDay, maxSignaturesPerDay, DefaultMaxSignaturesPerDay},
			{"calls_per_minute", h.CallsPerMinute, maxHostCallsPerMinute, DefaultHostCallsPerMinute},
			{"tier2_per_minute", h.Tier2PerMinute, maxHostTier2PerMinute, DefaultHostTier2PerMinute},
			{"max_pending", h.MaxPending, maxHostPending, DefaultHostMaxPending},
		} {
			if int(lim.v) < 0 || int(lim.v) > lim.max {
				return fmt.Errorf("remote_hosts.%s.%s must be between 1 and %d (0 or unset: %d), got %d", name, lim.key, lim.max, lim.def, lim.v)
			}
		}
	}
	return nil
}

// UpstreamSettings tunes the upstream MCP pool. A nil IdleTimeout means the
// default; an explicit 0s disables idle reaping.
type UpstreamSettings struct {
	IdleTimeout  *time.Duration `yaml:"idle_timeout"`
	MaxProcesses Int            `yaml:"max_processes"`
	Path         string         `yaml:"path"`
}

// Load reads, strictly parses (unknown keys and duplicate keys are errors),
// defaults and validates the config at file.
func Load(file string) (*Config, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	// The version gate runs before the strict decode, so an old file gets this
	// explanation instead of "field remotes not found". An empty document falls
	// through to the strict decode, which reports it.
	var probe struct {
		Version *int `yaml:"version"`
	}
	if err := yaml.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	if doc.Kind != 0 && (probe.Version == nil || *probe.Version != 2) {
		return nil, fmt.Errorf("%s: the config needs `version: 2`. This gatekeeper only reads the policy v2 format: the remotes, profiles and mcp sections and the per-rule tool, role and fork_exists keys were replaced by rules with match.tools, args and facts (see README \"Policy\" and examples/gatekeeper.yaml)", file)
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", file, err)
		}
		return nil, fmt.Errorf("parse %s: multiple YAML documents are not allowed", file)
	}
	if c.Approval.Timeout == 0 {
		c.Approval.Timeout = defaultTimeout
	}
	if c.Approval.RateLimit == 0 {
		c.Approval.RateLimit = defaultRateLimit
	}
	if c.Limits.ToolCallsPerMinute == 0 {
		c.Limits.ToolCallsPerMinute = defaultToolCallsPerMinute
	}
	if c.Limits.Tier2RequestsPerMinute == 0 {
		c.Limits.Tier2RequestsPerMinute = defaultTier2PerMinute
	}
	if c.GitHooks == "" {
		c.GitHooks = GitHooksNone
	}
	if c.StateDB == "" && c.SessionsPath != "" {
		c.StateDB = filepath.Join(filepath.Dir(c.SessionsPath), "gatekeeper.db")
	}
	if c.Upstreams.IdleTimeout == nil {
		d := DefaultUpstreamIdleTimeout
		c.Upstreams.IdleTimeout = &d
	}
	if c.Upstreams.MaxProcesses == 0 {
		c.Upstreams.MaxProcesses = DefaultMaxUpstreamProcesses
	}
	for name, h := range c.RemoteHosts {
		if h.GitHooks == "" {
			h.GitHooks = GitHooksNone
		}
		if h.MaxScratchMiB == 0 {
			h.MaxScratchMiB = DefaultMaxScratchMiB
		}
		if h.MaxDiffStoreMiB == 0 {
			h.MaxDiffStoreMiB = DefaultMaxDiffStoreMiB
		}
		if h.MaxUploadMiBPerDay == 0 {
			h.MaxUploadMiBPerDay = DefaultMaxUploadMiBPerDay
		}
		if h.MaxDownloadMiBPerDay == 0 {
			h.MaxDownloadMiBPerDay = DefaultMaxDownloadMiBPerDay
		}
		if h.MaxSignaturesPerDay == 0 {
			h.MaxSignaturesPerDay = DefaultMaxSignaturesPerDay
		}
		if h.CallsPerMinute == 0 {
			h.CallsPerMinute = DefaultHostCallsPerMinute
		}
		if h.Tier2PerMinute == 0 {
			h.Tier2PerMinute = DefaultHostTier2PerMinute
		}
		if h.MaxPending == 0 {
			h.MaxPending = DefaultHostMaxPending
		}
		if h.MaxUploadMiB == 0 {
			h.MaxUploadMiB = DefaultMaxUploadMiB
		}
		if h.MaxDiffKiB == 0 {
			h.MaxDiffKiB = DefaultMaxDiffKiB
		}
		if h.SessionTTL == 0 {
			h.SessionTTL = DefaultSessionTTL
		}
		if h.MaxSessions == 0 {
			h.MaxSessions = DefaultMaxSessions
		}
		if h.MaxRepos == 0 {
			h.MaxRepos = DefaultMaxRepos
		}
		if h.MaxProcesses == 0 {
			h.MaxProcesses = DefaultMaxHostProcesses
		}
		if h.MaxResign == 0 {
			h.MaxResign = DefaultMaxResign
		}
		c.RemoteHosts[name] = h
	}
	if err := c.normalizeWeb(); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return &c, nil
}

// splitListen parses host:port and returns the host and the integer port, so
// callers compare ports numerically (08788 and 8788 are the same port).
func splitListen(name, addr string) (string, uint16, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, fmt.Errorf("%s: %w", name, err)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", 0, fmt.Errorf("%s: port must be a number between 1 and 65535, got %q", name, port)
	}
	return host, uint16(n), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// bindsOverlap reports whether two hosts on the same port would conflict: a
// wildcard overlaps everything, localhost overlaps any loopback address.
func bindsOverlap(a, b string) bool {
	wild := func(h string) bool {
		if h == "" {
			return true
		}
		ip := net.ParseIP(h)
		return ip != nil && ip.IsUnspecified()
	}
	if wild(a) || wild(b) || strings.EqualFold(a, b) {
		return true
	}
	if isLoopbackHost(a) && isLoopbackHost(b) && (strings.EqualFold(a, "localhost") || strings.EqualFold(b, "localhost")) {
		return true
	}
	ipa, ipb := net.ParseIP(a), net.ParseIP(b)
	return ipa != nil && ipb != nil && ipa.Equal(ipb)
}

// Values of the git_hooks setting.
const (
	// GitHooksHost lets git_commit and git_push run the host user's own global and system hooks
	// (explicit opt-in). WARNING: git runs a hook with the sandbox-controlled work tree as its
	// working directory, so a host hook that dispatches to anything repo-local (pre-commit
	// framework, husky, .githooks, lefthook, ./scripts, make, linters reading repo config) runs
	// sandbox code as the host user. Gatekeeper cannot make such a hook safe.
	GitHooksHost = "host"
	// GitHooksNone (the default) adds no hooks: core.hooksPath=/dev/null and --no-verify, the safe
	// mode for dispatcher setups. Real git still reads the host's global config natively, so a
	// global hook.* for another event (post-commit, reference-transaction, post-checkout, ...)
	// can still run, and a hook defined in a global includeIf runs unchecked with --no-verify set.
	GitHooksNone    = "none"
	GitHooksInherit = "inherit"
)

func (c *Config) validate() error {
	if c.GitHooks != GitHooksHost && c.GitHooks != GitHooksNone {
		return fmt.Errorf("git_hooks must be host or none, got %q", c.GitHooks)
	}
	if err := c.validateTokenCommands(); err != nil {
		return err
	}
	if err := c.validateOAuthClients(); err != nil {
		return err
	}
	if err := c.validateUpstreamNames(); err != nil {
		return err
	}
	if err := c.validateUpstreamURLs(); err != nil {
		return err
	}
	for name, v := range map[string]string{
		"listen.mcp": c.Listen.MCP, "listen.web (or its old name listen.approval)": c.Listen.Web,
		"listen.admin_socket": c.Listen.AdminSocket,
		"audit_path":          c.AuditPath, "sessions_path": c.SessionsPath,
	} {
		if v == "" {
			return fmt.Errorf("%s is required", name)
		}
	}
	for _, p := range []struct{ name, v string }{
		{"audit_path", c.AuditPath}, {"sessions_path", c.SessionsPath}, {"state_db", c.StateDB}, {"admin_socket", c.Listen.AdminSocket},
	} {
		if !filepath.IsAbs(p.v) || filepath.Clean(p.v) != p.v || p.v == "/" {
			return fmt.Errorf("%s must be an absolute, clean path, got %q", p.name, p.v)
		}
	}
	// The state db is opened as SQLite and written; the other two files have
	// their own formats, so sharing a path would corrupt one of them.
	if c.StateDB == c.SessionsPath || c.StateDB == c.AuditPath {
		return fmt.Errorf("state_db must differ from sessions_path and audit_path, got %q", c.StateDB)
	}
	if c.Approval.Timeout < minTimeout {
		return fmt.Errorf("approval.timeout must be at least %s (write a unit, e.g. 10m), got %s", minTimeout, c.Approval.Timeout)
	}
	if c.Approval.RateLimit < 0 {
		return fmt.Errorf("approval.rate_limit must not be negative, got %d", c.Approval.RateLimit)
	}
	for _, l := range []struct {
		name string
		v    Int
		max  int
	}{
		{"limits.tool_calls_per_minute", c.Limits.ToolCallsPerMinute, maxToolCallsPerMinute},
		{"limits.tier2_requests_per_minute", c.Limits.Tier2RequestsPerMinute, maxTier2PerMinute},
	} {
		if l.v < 1 || int(l.v) > l.max {
			return fmt.Errorf("%s must be between 1 and %d (0 or unset: default), got %d", l.name, l.max, l.v)
		}
	}
	if *c.Upstreams.IdleTimeout < 0 {
		return fmt.Errorf("upstreams.idle_timeout must not be negative, got %s", *c.Upstreams.IdleTimeout)
	}
	if c.Upstreams.MaxProcesses < 1 || int(c.Upstreams.MaxProcesses) > maxUpstreamProcesses {
		return fmt.Errorf("upstreams.max_processes must be between 1 and %d (0 or unset: default), got %d", maxUpstreamProcesses, c.Upstreams.MaxProcesses)
	}
	if p := c.Upstreams.Path; p != "" {
		for dir := range strings.SplitSeq(p, ":") {
			if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
				return fmt.Errorf("upstreams.path must be a colon-separated list of absolute, clean directories, got %q", p)
			}
		}
	}
	if c.Approval.BaseURL != "" {
		u, err := url.Parse(c.Approval.BaseURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("approval.base_url must be an absolute http(s) URL, got %q", c.Approval.BaseURL)
		}
	}
	if err := c.validateWeb(); err != nil {
		return err
	}
	if err := c.validateAoE(); err != nil {
		return err
	}
	if err := c.normalizeBrowserRelay(); err != nil {
		return err
	}
	if err := c.normalizeSigning(); err != nil {
		return err
	}
	if err := approval.ValidateNotifyURLTemplate(c.Approval.NotifyURLTemplate, c.NotifyBase()); err != nil {
		return err
	}
	mcpHost, mcpPort, err := splitListen("listen.mcp", c.Listen.MCP)
	if err != nil {
		return err
	}
	webHost, webPort, err := splitListen(c.webKey, c.Listen.Web)
	if err != nil {
		return err
	}
	if !isLoopbackHost(webHost) {
		return fmt.Errorf("%s must bind a loopback address, got %q", c.webKey, c.Listen.Web)
	}
	if mcpPort == webPort && bindsOverlap(mcpHost, webHost) {
		return fmt.Errorf("listen.mcp and %s must be different addresses, both claim %q and %q", c.webKey, c.Listen.MCP, c.Listen.Web)
	}
	if err := c.validateRemoteHosts(); err != nil {
		return err
	}
	for i, a := range c.NotifyCommand {
		if a == "" {
			return fmt.Errorf("notify_command[%d] must not be empty", i)
		}
	}
	for i := range c.Rules {
		if err := c.Rules[i].compile(fmt.Sprintf("rule %d", i)); err != nil {
			return err
		}
	}
	if err := checkArgCase(c.Rules); err != nil {
		return err
	}
	for _, p := range c.ProtectedFallback {
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("protected_fallback: invalid pattern %q: %w", p, err)
		}
	}
	return nil
}
