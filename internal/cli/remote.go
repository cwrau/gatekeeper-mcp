package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/mcpname"
	"github.com/cwrau/gatekeeper-mcp/internal/remotegit"
	"github.com/cwrau/gatekeeper-mcp/internal/remoteproxy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const maxRemoteExpiry = 720 * time.Hour

var remoteServeContext = func() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func remoteCmd(args []string, env Env) error {
	if len(args) == 0 {
		return usageErr("remote: missing subcommand")
	}
	switch args[0] {
	case "enroll":
		return remoteEnroll(args[1:], env)
	case "serve":
		return remoteServe(args[1:], env)
	case "session":
		if len(args) == 1 {
			return usageErr("remote session: missing subcommand")
		}
		switch args[1] {
		case "register":
			return remoteRegister(args[2:], env)
		case "revoke":
			return remoteRevoke(args[2:], env)
		case "list":
			return remoteList(args[2:], env)
		}
		return usageErr("remote session: unknown subcommand %q", args[1])
	}
	return usageErr("remote: unknown subcommand %q", args[0])
}

func remoteEnroll(args []string, env Env) error {
	fs := newFlags("remote enroll")
	url := fs.String("url", "", "base URL of the main gatekeeper host listener")
	token := fs.String("token", "", "one-shot enrollment token from `gatekeeper host add`")
	host := fs.String("host", "", "host name given to `gatekeeper host add`")
	fingerprint := fs.String("server-key-sha256", "", "server key fingerprint printed by `gatekeeper host add` or `gatekeeper host server-key`")
	stateFlag := fs.String("state-dir", "", "state directory")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *url == "" || *token == "" || *host == "" || *fingerprint == "" {
		return usageErr("remote enroll: -url, -token, -host and -server-key-sha256 are required, no positional arguments")
	}
	dir, err := remoteproxy.StateDir(*stateFlag, env.Getenv)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	res, err := remoteproxy.Enroll(ctx, nil, *url, *token, *host, dir, *fingerprint)
	if err != nil {
		return err
	}
	return writeJSON(env.Stdout, res)
}

func remoteIdentity(stateFlag string, env Env) (string, remoteproxy.Identity, error) {
	dir, err := remoteproxy.StateDir(stateFlag, env.Getenv)
	if err != nil {
		return "", remoteproxy.Identity{}, err
	}
	id, err := remoteproxy.LoadIdentity(dir)
	return dir, id, err
}

const maxRemoteUpstreams = 64

type remoteUpstreamFlags []string

func (f *remoteUpstreamFlags) String() string { return "" }

func (f *remoteUpstreamFlags) Set(v string) error {
	switch {
	case !mcpname.Valid(v):
		return errors.New("must match [a-z0-9][a-z0-9_-]{0,63}")
	case slices.Contains(*f, v):
		return errors.New("given twice")
	case len(*f) >= maxRemoteUpstreams:
		return fmt.Errorf("at most %d upstreams", maxRemoteUpstreams)
	}
	*f = append(*f, v)
	return nil
}

type remoteSessionView struct {
	ID        string             `json:"id"`
	Label     string             `json:"label"`
	PathMap   []session.PathPair `json:"path_map"`
	RemoteID  string             `json:"remote_id"`
	CreatedAt time.Time          `json:"created_at"`
	ExpiresAt *time.Time         `json:"expires_at,omitempty"`
	Upstreams []string           `json:"upstreams,omitempty"`
}

type remoteRegisterResponse struct {
	remoteSessionView
	Token string `json:"token"`
}

func viewOf(s remoteproxy.Session) remoteSessionView {
	return remoteSessionView{ID: s.ID, Label: s.Label, PathMap: s.PathMap, RemoteID: s.RemoteID, CreatedAt: s.CreatedAt, ExpiresAt: s.ExpiresAt, Upstreams: s.Upstreams}
}

func remoteRegister(args []string, env Env) error {
	fs := newFlags("remote session register")
	label := fs.String("label", "remote", "session label")
	expires := fs.String("expires", "", "token lifetime, e.g. 24h (default: the main gatekeeper's session lifetime)")
	stateFlag := fs.String("state-dir", "", "state directory")
	var maps mapFlags
	fs.Var(&maps, "map", "CONTAINER=HOST path pair on the remote host (repeatable)")
	var ups remoteUpstreamFlags
	fs.Var(&ups, "upstream", "name of a proxied MCP server from the host's catalog on the main gatekeeper (repeatable)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || len(maps) == 0 {
		return usageErr("remote session register: at least one -map is required, no positional arguments")
	}
	var requested time.Duration
	if *expires != "" {
		d, err := time.ParseDuration(*expires)
		if err != nil || d <= 0 || d > maxRemoteExpiry {
			return errors.New("-expires must be a duration greater than zero and at most 720h")
		}
		requested = d
	}
	if *label == "" || len(*label) > 128 {
		return errors.New("-label must be 1 to 128 bytes")
	}
	dir, id, err := remoteIdentity(*stateFlag, env)
	if err != nil {
		return err
	}
	pm, err := remoteproxy.ValidatePathMap(maps, remoteproxy.DefaultForbidden(dir, env.Getenv("HOME")))
	if err != nil {
		return err
	}
	token, err := remoteproxy.NewToken()
	if err != nil {
		return err
	}
	localID, err := remoteproxy.NewID()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	client := remoteproxy.NewClient(id)
	created, err := client.CreateSession(ctx, *label, "", requested, ups...)
	if err != nil {
		return err
	}
	remoteID := created.ID
	if !remoteproxy.SameNames(ups, created.Upstreams) {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		return errors.Join(errors.New("the main gatekeeper did not confirm the requested upstreams"), client.DeleteSession(cctx, remoteID))
	}
	sess := remoteproxy.Session{
		ID: localID, Label: *label, PathMap: pm, RemoteID: remoteID,
		TokenHash: remoteproxy.HashToken(token), CreatedAt: time.Now(), ExpiresAt: remoteproxy.SessionExpiry(time.Now(), requested, created.ExpiresAt),
		Upstreams: slices.Clone(ups),
	}
	if err := remoteproxy.OpenStore(dir).Add(sess); err != nil {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		return errors.Join(err, client.DeleteSession(cctx, remoteID))
	}
	return writeJSON(env.Stdout, remoteRegisterResponse{remoteSessionView: viewOf(sess), Token: token})
}

func remoteRevoke(args []string, env Env) error {
	fs := newFlags("remote session revoke")
	stateFlag := fs.String("state-dir", "", "state directory")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || !validID(pos[0]) {
		return usageErr("remote session revoke: exactly one valid session id is required")
	}
	dir, id, err := remoteIdentity(*stateFlag, env)
	if err != nil {
		return err
	}
	sess, err := remoteproxy.OpenStore(dir).Remove(pos[0])
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := remoteproxy.NewClient(id).DeleteSession(ctx, sess.RemoteID); err != nil {
		fmt.Fprintln(env.Stderr, "gatekeeper: the local session is revoked, but the main gatekeeper could not be told:", err)
		return errors.New("remote session not deleted on the main gatekeeper; revoke it there with `gatekeeper session revoke`")
	}
	return writeJSON(env.Stdout, map[string]any{"revoked": sess.ID})
}

func remoteList(args []string, env Env) error {
	fs := newFlags("remote session list")
	stateFlag := fs.String("state-dir", "", "state directory")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("remote session list: no positional arguments")
	}
	dir, err := remoteproxy.StateDir(*stateFlag, env.Getenv)
	if err != nil {
		return err
	}
	list, err := remoteproxy.OpenStore(dir).List()
	if err != nil {
		return err
	}
	views := make([]remoteSessionView, 0, len(list))
	for _, s := range list {
		views = append(views, viewOf(s))
	}
	return writeJSON(env.Stdout, views)
}

type stringFlags []string

func (f *stringFlags) String() string { return "" }

func (f *stringFlags) Set(v string) error {
	if strings.TrimSpace(v) == "" || strings.ContainsFunc(v, unicode.IsControl) {
		return errors.New("must be a non-empty glob without control characters")
	}
	*f = append(*f, v)
	return nil
}

func newRemoteCommitter(id remoteproxy.Identity, store *remoteproxy.Store, allow []string) *remoteproxy.Committer {
	return &remoteproxy.Committer{
		Host: id.Host, Link: remoteproxy.NewClient(id), Git: gitexec.OSRunner{}, Roots: store.Roots, ConfigAllow: slices.Clone(allow),
	}
}

func verifierFor(gnupgHome, sshSigners string) (remotegit.Verifier, error) {
	switch {
	case gnupgHome != "":
		if !filepath.IsAbs(gnupgHome) {
			return remotegit.Verifier{}, errors.New("-verify-gnupghome must be an absolute path")
		}
		if fi, err := os.Stat(gnupgHome); err != nil || !fi.IsDir() {
			return remotegit.Verifier{}, errors.New("-verify-gnupghome must be an existing directory")
		}
		return remotegit.Verifier{GnuPGHome: filepath.Clean(gnupgHome)}, nil
	case sshSigners != "":
		if !filepath.IsAbs(sshSigners) {
			return remotegit.Verifier{}, errors.New("-verify-ssh-signers must be an absolute path")
		}
		if fi, err := os.Stat(sshSigners); err != nil || !fi.Mode().IsRegular() {
			return remotegit.Verifier{}, errors.New("-verify-ssh-signers must be an existing file")
		}
		return remotegit.Verifier{SSHAllowedSigners: filepath.Clean(sshSigners)}, nil
	}
	return remotegit.Verifier{}, nil
}

func applyServeOptions(c *remoteproxy.Committer, verify remotegit.Verifier, maxDownloadMiB int64, requireMemLimit bool) {
	c.Verify = verify
	c.RequireMemLimit = requireMemLimit
	if cl, ok := c.Link.(*remoteproxy.Client); ok {
		cl.MaxDownload = maxDownloadMiB << 20
	}
}

func remoteServe(args []string, env Env) error {
	fs := newFlags("remote serve")
	listen := fs.String("listen", "", "loopback address, e.g. 127.0.0.1:8790")
	stateFlag := fs.String("state-dir", "", "state directory")
	var allow stringFlags
	fs.Var(&allow, "repo-config-allow", "glob of a custom repository git config key to send to the main gatekeeper, e.g. pushrules.* (repeatable)")
	gnupgHome := fs.String("verify-gnupghome", "", "GNUPGHOME directory holding the public key that must have signed every commit the main gatekeeper returns")
	sshSigners := fs.String("verify-ssh-signers", "", "allowed signers file that must contain the key that signed every commit the main gatekeeper returns")
	adminSocket := fs.String("admin-socket", "", "unix socket of the local admin API (default $XDG_RUNTIME_DIR/gatekeeper-remote/admin.sock)")
	maxDownload := fs.Int64("max-download-mib", 256, "largest fetch download to accept from the main gatekeeper, in MiB (1-65536)")
	requireMemLimit := fs.Bool("require-mem-limit", false, "refuse to import fetched objects when prlimit is not installed instead of running without a memory limit")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *listen == "" {
		return usageErr("remote serve:-listen is required, no positional arguments")
	}
	if *maxDownload < 1 || *maxDownload > 65536 {
		return usageErr("remote serve: -max-download-mib must be between 1 and 65536")
	}
	if *gnupgHome != "" && *sshSigners != "" {
		return usageErr("remote serve: -verify-gnupghome and -verify-ssh-signers exclude each other")
	}
	adminSet := *adminSocket != ""
	if adminSet && !filepath.IsAbs(*adminSocket) {
		return usageErr("remote serve: -admin-socket must be an absolute path")
	}
	if err := remoteproxy.ValidateListen(*listen); err != nil {
		return err
	}
	verify, err := verifierFor(*gnupgHome, *sshSigners)
	if err != nil {
		return err
	}
	dir, id, err := remoteIdentity(*stateFlag, env)
	if err != nil {
		return err
	}
	store := remoteproxy.OpenStore(dir)
	committer := newRemoteCommitter(id, store, allow)
	applyServeOptions(committer, verify, *maxDownload, *requireMemLimit)
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	ctx, stop := remoteServeContext()
	defer stop()
	adminLn, err := remoteAdminListener(*adminSocket, adminSet, env)
	if err != nil {
		_ = ln.Close()
		return err
	}
	fmt.Fprintln(env.Stderr, "gatekeeper: remote proxy listening on", ln.Addr())
	if adminLn == nil {
		return remoteproxy.Serve(ctx, ln, remoteproxy.NewServer(store, committer).Handler())
	}
	fmt.Fprintln(env.Stderr, "gatekeeper: remote admin socket listening on", adminLn.Addr())
	adminAPI := &remoteproxy.Admin{Store: store, Link: remoteproxy.NewClient(id), Forbidden: remoteproxy.DefaultForbidden(dir, env.Getenv("HOME"))}
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 2)
	go func() { errc <- remoteproxy.Serve(sctx, adminLn, adminAPI.Handler()); cancel() }()
	if remoteServeReady != nil {
		remoteServeReady()
	}
	err = remoteproxy.Serve(sctx, ln, remoteproxy.NewServer(store, committer).Handler())
	cancel()
	return errors.Join(err, <-errc)
}

// remoteServeReady is called once the listeners are up; tests use it.
var remoteServeReady func()

// defaultRemoteAdminSocket is $XDG_RUNTIME_DIR/gatekeeper-remote/admin.sock; without an absolute
// XDG_RUNTIME_DIR there is no default (never a relative path).
func defaultRemoteAdminSocket(getenv func(string) string) (string, bool) {
	dir := getenv("XDG_RUNTIME_DIR")
	if dir == "" || !filepath.IsAbs(dir) {
		return "", false
	}
	return filepath.Join(dir, "gatekeeper-remote", "admin.sock"), true
}

// remoteAdminListener opens the admin socket (directory 0700, socket 0600, connections of other
// users refused, see admin.Listen), or returns nil when no path is given and there is no default.
func remoteAdminListener(path string, given bool, env Env) (net.Listener, error) {
	if !given {
		def, ok := defaultRemoteAdminSocket(env.Getenv)
		if !ok {
			fmt.Fprintln(env.Stderr, "gatekeeper: no admin socket: XDG_RUNTIME_DIR is not set, pass -admin-socket PATH to enable it")
			return nil, nil
		}
		path = def
	}
	return admin.Listen(path)
}
