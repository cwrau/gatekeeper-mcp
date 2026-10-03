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
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/cwrau/gatekeeper-mcp/internal/remote"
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

type Action struct {
	Tool, Profile, Role, Server  string
	Args                         map[string]string
	Protected, Force, ForkExists bool
}

// Decision is the outcome of Evaluate. Its zero value is Tier0, the most
// permissive tier: callers must never construct a bare Decision as a default.
type Decision struct {
	Tier   Tier
	Reason string
}

type Remote struct {
	Host              string   `yaml:"host"`
	Path              string   `yaml:"path"`
	Role              string   `yaml:"role"`
	Forge             string   `yaml:"forge"`
	FourEyes          *bool    `yaml:"four_eyes"`
	ProtectedBranches []string `yaml:"protected_branches"`
}

func (r Remote) FourEyesRequired() bool { return r.FourEyes == nil || *r.FourEyes }

// IsProtected reports whether branch matches a protected pattern (default
// main and master). A malformed pattern fails closed: the branch is protected.
func (r Remote) IsProtected(branch string) bool {
	pats := r.ProtectedBranches
	if len(pats) == 0 {
		pats = []string{"main", "master"}
	}
	for _, p := range pats {
		ok, err := path.Match(p, branch)
		if err != nil || ok {
			return true
		}
	}
	return false
}

type Match struct {
	Role       string `yaml:"role"`
	Protected  *bool  `yaml:"protected"`
	Force      *bool  `yaml:"force"`
	ForkExists *bool  `yaml:"fork_exists"`
}

// Rule maps a tool plus optional match conditions to a tier. Tier is a pointer
// because the zero Tier is Tier0, the most permissive: a missing tier must
// not silently allow, so it has to be detectable. Load rejects rules without
// one; build values in Go with TierPtr.
type Rule struct {
	Tool  string `yaml:"tool"`
	Match Match  `yaml:"match"`
	Tier  *Tier  `yaml:"tier"`
}

// TierPtr returns a pointer to t, for building Rule values.
func TierPtr(t Tier) *Tier { return &t }

type Profile struct {
	Rules []Rule `yaml:"rules"`
}

type Config struct {
	NotifyCommand []string `yaml:"notify_command"`
	AuditPath     string   `yaml:"audit_path"`
	SessionsPath  string   `yaml:"sessions_path"`
	StateDB       string   `yaml:"state_db"`
	Listen        struct {
		MCP         string `yaml:"mcp"`
		Approval    string `yaml:"approval"`
		AdminSocket string `yaml:"admin_socket"`
	} `yaml:"listen"`
	Approval struct {
		Timeout        time.Duration `yaml:"timeout"`
		BaseURL        string        `yaml:"base_url"`
		ClientIPHeader string        `yaml:"client_ip_header"`
		RateLimit      Int           `yaml:"rate_limit"`
	} `yaml:"approval"`
	Limits struct {
		ToolCallsPerMinute     Int `yaml:"tool_calls_per_minute"`
		Tier2RequestsPerMinute Int `yaml:"tier2_requests_per_minute"`
	} `yaml:"limits"`
	RepoConfigAllow []string             `yaml:"repo_config_allow"`
	Remotes         []Remote             `yaml:"remotes"`
	Rules           []Rule               `yaml:"rules"`
	Profiles        map[string]Profile   `yaml:"profiles"`
	Upstreams       UpstreamSettings     `yaml:"upstreams"`
	MCP             map[string]MCPServer `yaml:"mcp"`
}

var knownTools = map[string]bool{
	"git_commit": true, "git_push": true, "git_fetch": true,
	"pr_create": true, "pr_comment": true, "pr_merge": true,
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

func validateRemoteHost(h string) error {
	if h == "" {
		return errors.New("host is required")
	}
	for i := 0; i < len(h); i++ {
		if h[i] <= ' ' || h[i] >= 0x7f || strings.IndexByte("/\\@?#*[]%", h[i]) >= 0 {
			return fmt.Errorf("host %q contains an invalid character", h)
		}
	}
	if strings.Count(h, ":") > 1 {
		return fmt.Errorf("host %q: more than one ':'", h)
	}
	name, port, hasPort := strings.Cut(h, ":")
	if name == "" {
		return fmt.Errorf("host %q: empty host name", h)
	}
	if hasPort {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return fmt.Errorf("host %q: port must be a number between 1 and 65535", h)
		}
	}
	return nil
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func (c *Config) validate() error {
	for name, v := range map[string]string{
		"listen.mcp": c.Listen.MCP, "listen.approval": c.Listen.Approval,
		"listen.admin_socket": c.Listen.AdminSocket, "approval.base_url": c.Approval.BaseURL,
		"audit_path": c.AuditPath, "sessions_path": c.SessionsPath,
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
		for _, dir := range strings.Split(p, ":") {
			if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
				return fmt.Errorf("upstreams.path must be a colon-separated list of absolute, clean directories, got %q", p)
			}
		}
	}
	u, err := url.Parse(c.Approval.BaseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("approval.base_url must be an absolute http(s) URL, got %q", c.Approval.BaseURL)
	}
	mcpHost, mcpPort, err := splitListen("listen.mcp", c.Listen.MCP)
	if err != nil {
		return err
	}
	apprHost, apprPort, err := splitListen("listen.approval", c.Listen.Approval)
	if err != nil {
		return err
	}
	if !isLoopbackHost(apprHost) {
		return fmt.Errorf("listen.approval must bind a loopback address, got %q", c.Listen.Approval)
	}
	if mcpPort == apprPort && bindsOverlap(mcpHost, apprHost) {
		return fmt.Errorf("listen.mcp and listen.approval must be different addresses, both claim %q and %q", c.Listen.MCP, c.Listen.Approval)
	}
	for i, a := range c.NotifyCommand {
		if a == "" {
			return fmt.Errorf("notify_command[%d] must not be empty", i)
		}
	}
	if len(c.Remotes) == 0 {
		return errors.New("remotes: at least one remote is required")
	}
	seen := map[string]bool{}
	for i := range c.Remotes {
		r := &c.Remotes[i]
		r.Host = strings.ToLower(r.Host)
		r.Path = strings.ToLower(r.Path)
		if err := validateRemoteHost(r.Host); err != nil {
			return fmt.Errorf("remotes[%d]: %w", i, err)
		}
		if r.Path == "" || !isPrintableASCII(r.Path) {
			return fmt.Errorf("remotes[%d] %s: path is required and must be printable ASCII", i, r.Host)
		}
		// Only * and ? plus literals: path.Match character classes and escapes
		// can match across "/", which would defeat the one-segment rule of *.
		if strings.ContainsAny(r.Path, "[]\\") {
			return fmt.Errorf("remotes[%d] %s: path pattern %q: [, ] and \\ are not allowed (only * and ?)", i, r.Host, r.Path)
		}
		if r.Role != "fork" && r.Role != "upstream" {
			return fmt.Errorf("remotes[%d] %s/%s: role must be fork or upstream", i, r.Host, r.Path)
		}
		if r.Forge != "github" && r.Forge != "gitlab" {
			return fmt.Errorf("remotes[%d] %s/%s: forge must be github or gitlab", i, r.Host, r.Path)
		}
		for _, p := range r.ProtectedBranches {
			if _, err := path.Match(p, ""); err != nil {
				return fmt.Errorf("remotes[%d] %s/%s: invalid protected_branches pattern %q: %w", i, r.Host, r.Path, p, err)
			}
		}
		key := r.Host + "/" + r.Path
		if seen[key] {
			return fmt.Errorf("remotes[%d]: duplicate remote %s", i, key)
		}
		seen[key] = true
	}
	check := func(rules []Rule) error {
		for i, r := range rules {
			if r.Tool == "" {
				return fmt.Errorf("rule %d: tool is required", i)
			}
			if !knownTools[r.Tool] {
				return fmt.Errorf("unknown tool %q in rule %d", r.Tool, i)
			}
			if r.Tier == nil {
				return fmt.Errorf("rule %d (%s): tier is required", i, r.Tool)
			}
			if role := r.Match.Role; role != "" && role != "fork" && role != "upstream" {
				return fmt.Errorf("rule %d (%s): match.role must be fork or upstream, got %q", i, r.Tool, role)
			}
		}
		return nil
	}
	if err := check(c.Rules); err != nil {
		return err
	}
	for name, p := range c.Profiles {
		if name == "" {
			return errors.New("profile name must not be empty")
		}
		if err := check(p.Rules); err != nil {
			return fmt.Errorf("profile %s: %w", name, err)
		}
	}
	return c.validateMCP()
}

func (m Match) matches(a Action) bool {
	if m.Role != "" && m.Role != a.Role {
		return false
	}
	for _, pair := range []struct {
		want *bool
		got  bool
	}{{m.Protected, a.Protected}, {m.Force, a.Force}, {m.ForkExists, a.ForkExists}} {
		if pair.want != nil && *pair.want != pair.got {
			return false
		}
	}
	return true
}

// Evaluate returns the tier of the first matching rule, profile rules before
// global rules. No match, or a named profile that does not exist, is Deny.
func (c *Config) Evaluate(a Action) Decision {
	if a.Server != "" {
		return c.evaluateMCP(a)
	}
	var lists [][]Rule
	if a.Profile != "" {
		p, ok := c.Profiles[a.Profile]
		if !ok {
			return Decision{Tier: Deny, Reason: "unknown profile " + strconv.Quote(a.Profile)}
		}
		lists = append(lists, p.Rules)
	}
	lists = append(lists, c.Rules)
	for _, rules := range lists {
		for _, r := range rules {
			if r.Tool == a.Tool && r.Match.matches(a) {
				if r.Tier == nil {
					return Decision{Tier: Deny, Reason: "rule for " + r.Tool + " has no tier"}
				}
				return Decision{Tier: *r.Tier, Reason: "matched rule for " + r.Tool}
			}
		}
	}
	return Decision{Tier: Deny, Reason: "no policy rule matches " + strconv.Quote(a.Tool)}
}

// MatchRemote returns the first configured remote whose host equals info.Host
// exactly (ports are part of the host) and whose path glob matches info.Path.
// Paths with empty segments never match.
func (c *Config) MatchRemote(info remote.Info) (Remote, bool) {
	if slices.Contains(strings.Split(info.Path, "/"), "") {
		return Remote{}, false
	}
	for _, r := range c.Remotes {
		if strings.ToLower(r.Host) != info.Host {
			continue
		}
		ok, err := path.Match(strings.ToLower(r.Path), info.Path)
		if err == nil && ok {
			return r, true
		}
	}
	return Remote{}, false
}
