// Package cli implements the gatekeeper command line: the serve command and
// the admin commands that talk to a running server over its unix socket.
// Results are pretty-printed JSON on stdout; errors go to stderr.
package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/devices"
	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/rules"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/web"
)

// Exit codes.
const (
	ExitOK    = 0
	ExitError = 1
	ExitUsage = 2
)

const (
	maxIDLen    = 64
	maxAnswerLn = 16
)

// Client is the part of admin.Client the CLI uses.
type Client interface {
	Register(admin.RegisterRequest) (admin.RegisterResponse, error)
	Sessions() ([]admin.SessionView, error)
	Revoke(id string) error
	AddHost(name string) (admin.HostAddResponse, error)
	ServerKey() (admin.ServerKeyResponse, error)
	Hosts() ([]admin.HostView, error)
	RevokeHost(name string) error
	Pending() ([]admin.PendingView, error)
	Actions() ([]admin.ActionView, error)
	WebEnroll(name string) (admin.WebEnrollResponse, error)
	WebCredentials() ([]web.CredentialView, error)
	WebRevoke(name string) error
	DeviceAdd(name string) (devices.Enrollment, error)
	Devices() ([]devices.View, error)
	DeviceRevoke(name string) error
	DevicePINKeyRotate() (devices.PINKeyView, error)
	SetUpstreams(id string, defs map[string]json.RawMessage) ([]admin.UpstreamView, error)
	Upstreams(id string) ([]admin.UpstreamView, error)
	SetHostUpstreams(name string, defs map[string]json.RawMessage) ([]admin.UpstreamView, error)
	HostUpstreams(name string) ([]admin.UpstreamView, error)
	PruneHost(name string) (admin.HostPruneResponse, error)
	OAuthGrants() ([]admin.OAuthGrantView, error)
	OAuthRevoke(resource string) (admin.OAuthRevokeResponse, error)
	Rules() ([]rules.Entry, error)
	RuleDelete(id string) error
}

// Env is everything the CLI touches outside its arguments.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	// Interactive reports whether both Stdin and Stderr are terminals, so the
	// operator sees the facts on stderr and answers on stdin.
	Interactive func() bool
	// Dial returns a client for the admin socket at the given path.
	Dial func(socket string) Client
	// Serve runs the server until it is stopped.
	Serve func(configPath string) error
	// Facts returns the fact source for policy test -live (nil: gh and glab).
	Facts   func() forge.FactSource
	Command Command
	Environ func() []string
}

const usageText = `usage:
  gatekeeper serve [-config FILE]
  gatekeeper session register [-socket S] -label L [-profile P] [-sandboxed=false] [-expires 24h] -map CONTAINER=HOST [-map ...]
  gatekeeper session list [-socket S]
  gatekeeper session revoke [-socket S] ID
  gatekeeper host add [-socket S] NAME                       (prints the one-shot enrollment token and the server key fingerprint as JSON, once)
  gatekeeper host server-key [-socket S]                     (prints the server key fingerprint a remote host pins at enrollment)
  gatekeeper host list [-socket S]
  gatekeeper host revoke [-socket S] [-yes] NAME            (ends all sessions of the host; the name stays taken)
  gatekeeper host prune [-socket S] NAME                    (deletes the host's scratch repositories, a cache; signed-commit records and stored diffs stay)
  gatekeeper host upstreams set [-socket S] [-f FILE] NAME  (the host's upstream catalog as JSON on stdin or in FILE; remote sessions pick entries by name)
  gatekeeper host upstreams list [-socket S] NAME
  gatekeeper remote enroll -url URL -token T -host NAME -server-key-sha256 HEX [-state-dir D]   (on a remote host: one-shot enrollment with the main gatekeeper, pinning its server key)
  gatekeeper remote session register [-state-dir D] [-label L] [-expires 24h] -map CONTAINER=HOST [-map ...] [-upstream NAME ...]
  gatekeeper remote session list [-state-dir D]
  gatekeeper remote session revoke [-state-dir D] ID
  gatekeeper remote serve -listen 127.0.0.1:PORT [-state-dir D] [-repo-config-allow GLOB ...] [-verify-gnupghome DIR | -verify-ssh-signers FILE]   (MCP endpoint for sandboxes on this host)
  gatekeeper upstream set [-socket S] [-f FILE] SESSION     (definitions as JSON on stdin or in FILE)
  gatekeeper upstream list [-socket S] SESSION
  gatekeeper pending [-socket S]                            (read-only: approvals and open human actions; each entry's url is its web page)
  gatekeeper rules list [-socket S]                         (rules remembered from approvals, with their use counts)
  gatekeeper rules delete [-socket S] ID                    (allow rules only; removing a deny widens permissions, do that on the web page or in the app)
  gatekeeper web enroll [-socket S] NAME                    (terminal only: prints a one-time link, valid 10 minutes, that registers a passkey)
  gatekeeper web list [-socket S]
  gatekeeper web revoke [-socket S] NAME                    (terminal only: deletes the passkey and ends its web sessions)
  gatekeeper oauth list [-socket S]                         (stored OAuth logins of remote upstreams, without tokens; scope is what the login server granted)
  gatekeeper oauth revoke [-socket S] URL                   (terminal only: revokes the upstream's login at its login server and forgets it)
  gatekeeper device add [-socket S] NAME                    (terminal only: prints a QR code and JSON for the gatekeeper app, one-shot, valid 10 minutes)
  gatekeeper device list [-socket S]
  gatekeeper device revoke [-socket S] [-yes] NAME          (ends the device's open requests; it can no longer call the device API)
  gatekeeper device rotate-pin-key [-socket S] [-yes]       (new key that phones seal the card PIN to; open PIN requests fail)
  gatekeeper card unlock [-key FPR]                         (at the laptop: one signature with your normal pinentry fills the card PIN cache; default key: the connected card's signing key)
  gatekeeper pinentry                                       (the pinentry wrapper gpg-agent runs; also as gatekeeper-pinentry)
  gatekeeper ssh-route [-socket S]                          (for "Match exec" in ssh_config: exit 0 when an agent session runs it and the ssh agent socket answers)
  gatekeeper policy test [-config FILE] -tool T [-profile P] [-session-host H] [-sandboxed=false] [-arg k=v ...] [-fact k=v ...] [-live URL [-branch B]]
  gatekeeper policy list [-config FILE]

The admin socket is -socket, else $GATEKEEPER_SOCKET, else
$XDG_RUNTIME_DIR/gatekeeper/admin.sock. host revoke prints the host to stderr and asks
for confirmation on the terminal unless -yes is given; web revoke always asks. Approvals
are decided only on the web listener (passkey login or a notification's secret link).`

var errUsage = errors.New("usage")

func usageErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errUsage, fmt.Sprintf(format, a...))
}

// Run executes args (without the program name) and returns the exit code.
func Run(args []string, env Env) int {
	if len(args) > 0 && args[0] == "ssh-route" {
		return sshRoute(args[1:], env)
	}
	err := run(args, env)
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, errUsage):
		if msg := strings.TrimPrefix(err.Error(), errUsage.Error()); msg != "" {
			fmt.Fprintln(env.Stderr, "gatekeeper"+msg)
		}
		fmt.Fprintln(env.Stderr, usageText)
		return ExitUsage
	default:
		fmt.Fprintln(env.Stderr, "gatekeeper:", err)
		return ExitError
	}
}

func run(args []string, env Env) error {
	if len(args) == 0 {
		return errUsage
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "serve":
		return serve(rest, env)
	case "session":
		if len(rest) == 0 {
			return usageErr("session: missing subcommand")
		}
		switch rest[0] {
		case "register":
			return register(rest[1:], env)
		case "list":
			return list(rest[1:], env)
		case "revoke":
			return revoke(rest[1:], env)
		}
		return usageErr("session: unknown subcommand %q", rest[0])
	case "host":
		return hostCmd(rest, env)
	case "remote":
		return remoteCmd(rest, env)
	case "upstream":
		if len(rest) == 0 {
			return usageErr("upstream: missing subcommand")
		}
		switch rest[0] {
		case "set":
			return upstreamSet(rest[1:], env)
		case "list":
			return upstreamList(rest[1:], env)
		}
		return usageErr("upstream: unknown subcommand %q", rest[0])
	case "policy":
		return policyCmd(rest, env)
	case "pending":
		return pending(rest, env)
	case "rules":
		return rulesCmd(rest, env)
	case "web":
		return webCmd(rest, env)
	case "device":
		return deviceCmd(rest, env)
	case "oauth":
		return oauthCmd(rest, env)
	case "card":
		return cardCmd(rest, env)
	case "help", "-h", "-help", "--help":
		return errUsage
	}
	return usageErr("unknown command %q", cmd)
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// parse parses flags and positionals in any order and returns the positionals.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, usageErr("%s: %v", fs.Name(), err)
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func serve(args []string, env Env) error {
	fs := newFlags("serve")
	cfg := fs.String("config", "", "config file")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("serve: only -config FILE is accepted")
	}
	path, err := ConfigPath(*cfg, env.Getenv)
	if err != nil {
		return err
	}
	return env.Serve(path)
}

// ConfigPath resolves the config file: flag, else
// $XDG_CONFIG_HOME/gatekeeper/config.yaml, else ~/.config/gatekeeper/config.yaml.
// A default derived from the environment must be absolute.
func ConfigPath(flagValue string, getenv func(string) string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	var p, from string
	if dir := getenv("XDG_CONFIG_HOME"); dir != "" {
		p, from = filepath.Join(dir, "gatekeeper", "config.yaml"), "$XDG_CONFIG_HOME"
	} else if home := getenv("HOME"); home != "" {
		p, from = filepath.Join(home, ".config", "gatekeeper", "config.yaml"), "$HOME"
	} else {
		return "", errors.New("no config file: pass -config or set XDG_CONFIG_HOME or HOME")
	}
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("default config file from %s must be an absolute path, got %q", from, p)
	}
	return p, nil
}

// SocketPath resolves the admin socket: flag, else $GATEKEEPER_SOCKET, else
// $XDG_RUNTIME_DIR/gatekeeper/admin.sock. The result is always absolute.
func SocketPath(flagValue string, getenv func(string) string) (string, error) {
	p, from := flagValue, "-socket"
	if p == "" {
		p, from = getenv("GATEKEEPER_SOCKET"), "$GATEKEEPER_SOCKET"
	}
	if p == "" {
		dir := getenv("XDG_RUNTIME_DIR")
		if dir == "" {
			return "", errors.New("no admin socket: pass -socket or set GATEKEEPER_SOCKET or XDG_RUNTIME_DIR")
		}
		p, from = filepath.Join(dir, "gatekeeper", "admin.sock"), "$XDG_RUNTIME_DIR"
	}
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("admin socket from %s must be an absolute path, got %q", from, p)
	}
	return filepath.Clean(p), nil
}

// adminFlags adds -socket to fs; the returned func resolves it and dials.
func adminFlags(fs *flag.FlagSet, env Env) func() (Client, error) {
	sock := fs.String("socket", "", "admin socket path")
	return func() (Client, error) {
		p, err := SocketPath(*sock, env.Getenv)
		if err != nil {
			return nil, err
		}
		return env.Dial(p), nil
	}
}

func validID(id string) bool {
	if id == "" || len(id) > maxIDLen {
		return false
	}
	for _, c := range id {
		if ('0' > c || c > '9') && ('a' > c || c > 'f') {
			return false
		}
	}
	return true
}

// oneID requires exactly one positional: a lowercase hex id.
func oneID(cmd string, pos []string) (string, error) {
	if len(pos) != 1 {
		return "", usageErr("%s: exactly one ID is required", cmd)
	}
	if !validID(pos[0]) {
		return "", usageErr("%s: invalid ID %q (lowercase hex, at most %d characters)", cmd, pos[0], maxIDLen)
	}
	return pos[0], nil
}

type mapFlags []session.PathPair

func (m *mapFlags) String() string { return "" }

func (m *mapFlags) Set(v string) error {
	c, h, ok := strings.Cut(v, "=")
	if !ok || c == "" || h == "" {
		return errors.New("must be CONTAINER=HOST")
	}
	*m = append(*m, session.PathPair{Container: c, Host: h})
	return nil
}

func register(args []string, env Env) error {
	fs := newFlags("session register")
	dial := adminFlags(fs, env)
	label := fs.String("label", "", "session label")
	profile := fs.String("profile", "", "policy profile")
	sandboxed := fs.Bool("sandboxed", true, "policy fact sandboxed; -sandboxed=false only for a session that runs outside a sandbox")
	expires := fs.String("expires", "", "token lifetime, e.g. 24h (default: never)")
	var maps mapFlags
	fs.Var(&maps, "map", "CONTAINER=HOST path pair (repeatable)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *label == "" || len(maps) == 0 {
		return usageErr("session register: -label and at least one -map are required, no positional arguments")
	}
	req := admin.RegisterRequest{Label: *label, Profile: *profile, PathMap: maps, ExpiresIn: *expires}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "sandboxed" {
			req.Sandboxed = sandboxed
		}
	})
	c, err := dial()
	if err != nil {
		return err
	}
	resp, err := c.Register(req)
	if err != nil {
		return err
	}
	// The token appears exactly once: in this response on stdout.
	return writeJSON(env.Stdout, resp)
}

func list(args []string, env Env) error {
	fs := newFlags("session list")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("session list takes no arguments")
	}
	c, err := dial()
	if err != nil {
		return err
	}
	l, err := c.Sessions()
	if err != nil {
		return err
	}
	return writeJSON(env.Stdout, l)
}

func revoke(args []string, env Env) error {
	fs := newFlags("session revoke")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	id, err := oneID("session revoke", pos)
	if err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	if err := c.Revoke(id); err != nil {
		return err
	}
	return writeJSON(env.Stdout, map[string]string{"id": id, "status": "revoked"})
}

func pending(args []string, env Env) error {
	fs := newFlags("pending")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("pending takes no arguments")
	}
	c, err := dial()
	if err != nil {
		return err
	}
	l, err := c.Pending()
	if err != nil {
		return err
	}
	acts, err := c.Actions()
	if err != nil {
		return err
	}
	out := pendingOutput{Approvals: []admin.PendingView{}, Actions: []admin.ActionView{}}
	out.Approvals = append(out.Approvals, l...)
	out.Actions = append(out.Actions, acts...)
	return writeJSON(env.Stdout, out)
}

type pendingOutput struct {
	Approvals []admin.PendingView `json:"approvals"`
	Actions   []admin.ActionView  `json:"actions"`
}

// readAnswer reads one line of at most maxAnswerLn bytes, byte by byte so
// nothing beyond the line is consumed. EOF ends the line.
func readAnswer(r io.Reader) (string, error) {
	var line []byte
	b := make([]byte, 1)
	for {
		n, err := r.Read(b)
		if n == 1 {
			if b[0] == '\n' {
				return string(line), nil
			}
			if len(line) == maxAnswerLn {
				return "", fmt.Errorf("answer longer than %d bytes", maxAnswerLn)
			}
			line = append(line, b[0])
		}
		if errors.Is(err, io.EOF) {
			return string(line), nil
		}
		if err != nil {
			return "", err
		}
	}
}

// writeJSON writes v as indented JSON in which every rune that is not
// printable or renders invisibly (bidi controls, zero-width and filler
// characters) is \u-escaped, so untrusted facts cannot disguise themselves on
// a terminal. The escaping keeps the JSON equivalent.
func writeJSON(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	// Terminal output, not HTML: keep <, > and & readable.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := io.WriteString(w, displaySafe(buf.String()))
	return err
}

// displaySafe escapes runes for writeJSON. encoding/json has already escaped
// ASCII control characters, and outside string literals JSON is plain ASCII,
// so every rune escaped here sits inside a string literal.
func displaySafe(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || (r >= 0x20 && r < 0x7f):
			b.WriteRune(r)
		case r >= 0x80 && unicode.IsPrint(r) && !approval.Invisible(r):
			b.WriteRune(r)
		case r > 0xFFFF:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, hi, lo)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

// maxUpstreamInput bounds the definitions read from stdin or a file; it matches
// the admin server's request body cap so oversized input fails here, clearly.
const maxUpstreamInput = 64 << 10

func readDefinitions(cmd, file string, env Env) (map[string]json.RawMessage, error) {
	var src = env.Stdin
	if file != "-" {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		src = f
	}
	data, err := io.ReadAll(io.LimitReader(src, maxUpstreamInput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxUpstreamInput {
		return nil, usageErr("%s: input is larger than 64 KiB", cmd)
	}
	defs, err := parseDefinitions(data)
	if err != nil {
		return nil, usageErr("%s: %v", cmd, err)
	}
	return defs, nil
}

func upstreamSet(args []string, env Env) error {
	fs := newFlags("upstream set")
	dial := adminFlags(fs, env)
	file := fs.String("f", "-", "definitions JSON file (- for stdin)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	id, err := oneID("upstream set", pos)
	if err != nil {
		return err
	}
	defs, err := readDefinitions("upstream set", *file, env)
	if err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	views, err := c.SetUpstreams(id, defs)
	if err != nil {
		return err
	}
	return writeJSON(env.Stdout, views)
}

// parseDefinitions accepts either a bare {"name": {...}} object or an MCP
// {"mcpServers": {...}} document. Its errors never quote the input, which
// holds secrets.
func parseDefinitions(data []byte) (map[string]json.RawMessage, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, errors.New("input must be a JSON object")
	}
	if inner, ok := top["mcpServers"]; ok && len(top) == 1 {
		var defs map[string]json.RawMessage
		if err := json.Unmarshal(inner, &defs); err != nil {
			return nil, errors.New("mcpServers must be a JSON object")
		}
		if defs == nil {
			return nil, errors.New("mcpServers must be a JSON object, not null")
		}
		return defs, nil
	}
	if top == nil {
		return nil, errors.New("input must be a JSON object, not null")
	}
	return top, nil
}

func upstreamList(args []string, env Env) error {
	fs := newFlags("upstream list")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	id, err := oneID("upstream list", pos)
	if err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	views, err := c.Upstreams(id)
	if err != nil {
		return err
	}
	return writeJSON(env.Stdout, views)
}

func confirm(env Env, verb, notDone string) error {
	if env.Interactive == nil || !env.Interactive() {
		return fmt.Errorf("refusing to %s without a terminal to confirm on; pass -yes after reading the action above", verb)
	}
	fmt.Fprintf(env.Stderr, "%s? [y/N] ", strings.ToUpper(verb[:1])+verb[1:])
	line, err := readAnswer(env.Stdin)
	if err != nil {
		return fmt.Errorf("read confirmation: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return nil
	}
	return fmt.Errorf("aborted, %s", notDone)
}

func oneHostName(cmd string, pos []string) (string, error) {
	if len(pos) != 1 {
		return "", usageErr("%s: exactly one NAME is required", cmd)
	}
	if !session.ValidHostName(pos[0]) {
		return "", usageErr("%s: invalid NAME %q (a-z, 0-9 and '-', starting with a letter or digit, at most 32 characters)", cmd, pos[0])
	}
	return pos[0], nil
}

func hostCmd(args []string, env Env) error {
	if len(args) == 0 {
		return usageErr("host: missing subcommand")
	}
	switch args[0] {
	case "add":
		return hostAdd(args[1:], env)
	case "list":
		return hostList(args[1:], env)
	case "server-key":
		return hostServerKey(args[1:], env)
	case "revoke":
		return hostRevoke(args[1:], env)
	case "prune":
		return hostPrune(args[1:], env)
	case "upstreams":
		return hostUpstreamsCmd(args[1:], env)
	}
	return usageErr("host: unknown subcommand %q", args[0])
}

func hostAdd(args []string, env Env) error {
	fs := newFlags("host add")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := oneHostName("host add", pos)
	if err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	resp, err := c.AddHost(name)
	if err != nil {
		return err
	}
	return writeJSON(env.Stdout, resp)
}

func hostServerKey(args []string, env Env) error {
	fs := newFlags("host server-key")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("host server-key takes no arguments")
	}
	c, err := dial()
	if err != nil {
		return err
	}
	resp, err := c.ServerKey()
	if err != nil {
		return err
	}
	return writeJSON(env.Stdout, resp)
}

func hostList(args []string, env Env) error {
	fs := newFlags("host list")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("host list takes no arguments")
	}
	c, err := dial()
	if err != nil {
		return err
	}
	l, err := c.Hosts()
	if err != nil {
		return err
	}
	return writeJSON(env.Stdout, l)
}

func hostRevoke(args []string, env Env) error {
	fs := newFlags("host revoke")
	dial := adminFlags(fs, env)
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := oneHostName("host revoke", pos)
	if err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	all, err := c.Hosts()
	if err != nil {
		return err
	}
	var found *admin.HostView
	for i := range all {
		if all[i].Name == name {
			found = &all[i]
		}
	}
	if found == nil {
		return fmt.Errorf("no host %s", name)
	}
	fmt.Fprintf(env.Stderr, "Revoke host %s (all its sessions end, the name stays taken):\n", name)
	if err := writeJSON(env.Stderr, found); err != nil {
		return err
	}
	if !*yes {
		if err := confirm(env, "revoke", fmt.Sprintf("host %s not revoked", name)); err != nil {
			return err
		}
	}
	if err := c.RevokeHost(name); err != nil {
		return err
	}
	return writeJSON(env.Stdout, map[string]string{"name": name, "status": "revoked"})
}

func hostUpstreamsCmd(args []string, env Env) error {
	if len(args) == 0 {
		return usageErr("host upstreams: missing subcommand")
	}
	switch args[0] {
	case "set":
		return hostUpstreamsSet(args[1:], env)
	case "list":
		return hostUpstreamsList(args[1:], env)
	}
	return usageErr("host upstreams: unknown subcommand %q", args[0])
}

func hostUpstreamsSet(args []string, env Env) error {
	fs := newFlags("host upstreams set")
	dial := adminFlags(fs, env)
	file := fs.String("f", "-", "definitions JSON file (- for stdin)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := oneHostName("host upstreams set", pos)
	if err != nil {
		return err
	}
	defs, err := readDefinitions("host upstreams set", *file, env)
	if err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	views, err := c.SetHostUpstreams(name, defs)
	if err != nil {
		return err
	}
	return writeJSON(env.Stdout, views)
}

func hostUpstreamsList(args []string, env Env) error {
	fs := newFlags("host upstreams list")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := oneHostName("host upstreams list", pos)
	if err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	views, err := c.HostUpstreams(name)
	if err != nil {
		return err
	}
	return writeJSON(env.Stdout, views)
}
