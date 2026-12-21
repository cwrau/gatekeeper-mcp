package browserrelay

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
)

const (
	resolveTimeout = 5 * time.Second
	deliverTimeout = 10 * time.Second
	openTimeout    = 30 * time.Second
	laptopAfter    = 2 * time.Minute
	askedFor       = time.Hour
	maxBodyDrain   = 64 << 10
	maxOpens       = 8
	unknownTool    = "unknown-tool"
	LocalEnv       = "GATEKEEPER_BROWSER_LOCAL"
	IdentityEnv    = "BROWSER_IDENTITY"
)

var (
	ErrUnknown    = errors.New("no such browser login")
	ErrNotRelay   = errors.New("this browser login cannot be relayed")
	ErrUsed       = errors.New("this browser login was already relayed")
	ErrExpired    = errors.New("this browser login expired")
	ErrMismatch   = errors.New("the callback does not match the browser login")
	ErrNotWaiting = errors.New("the login is no longer waiting, start it again")
)

type Raiser interface {
	Raise(actions.Request) (actions.Action, bool, error)
	Close(id string, o actions.Outcome) bool
}

type Auditor interface {
	Write(audit.Record) error
}

type Phone interface {
	PushReachable() bool
	Push(ctx context.Context) bool
}

type Settings struct {
	Origins []string
	Opener  []string
}

type Item struct {
	ID           string    `json:"id"`
	Kind         string    `json:"kind"`
	Tool         string    `json:"tool"`
	OriginHost   string    `json:"origin_host"`
	LoginURL     string    `json:"login_url"`
	Relay        bool      `json:"relay"`
	CallbackPort int       `json:"callback_port,omitempty"`
	CallbackPath string    `json:"callback_path,omitempty"`
	State        string    `json:"state,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type Options struct {
	Settings func() Settings
	Actions  Raiser
	Audit    Auditor
	Procs    Procs
	Phone    Phone
	Open     func(ctx context.Context, argv []string, url, identity string) error
	Now      func() time.Time

	LaptopAfter time.Duration
}

type item struct {
	Item
	owner    Owner
	key      string
	raw      string
	notified string
	quiet    bool
	local    bool
	opened   bool
	late     *time.Timer
	used     bool
	relayed  bool
	gone     chan struct{}
	stop     func()
	unwatch  func()
}

type Relay struct {
	o      Options
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	opens  chan struct{}

	mu      sync.Mutex
	items   map[string]*item
	byKey   map[string]string
	asked   map[string]time.Time
	lost    bool
	stopped bool
}

func New(o Options) *Relay {
	if o.Open == nil {
		o.Open = RunOpener
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.LaptopAfter <= 0 {
		o.LaptopAfter = laptopAfter
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Relay{o: o, ctx: ctx, cancel: cancel, opens: make(chan struct{}, maxOpens), items: map[string]*item{}, byKey: map[string]string{}, asked: map[string]time.Time{}}
}

func RunOpener(ctx context.Context, argv []string, u, identity string) error {
	if len(argv) == 0 {
		return errors.New("no local opener configured")
	}
	cmd := exec.CommandContext(ctx, argv[0], append(argv[1:len(argv):len(argv)], u)...) //nolint:gosec // the opener is the operator's configured command and the URL passed OpenableURL
	env := []string{LocalEnv + "=1"}
	if identity != "" {
		env = append(env, IdentityEnv+"="+identity)
	}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "BROWSER=") || strings.HasPrefix(kv, IdentityEnv+"=") {
			continue
		}
		env = append(env, kv)
	}
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	return cmd.Run()
}

func (r *Relay) record(decision, reason string, facts map[string]string) {
	if r.o.Audit == nil {
		return
	}
	f := map[string]string{}
	for k, v := range facts {
		if v != "" {
			f[k] = v
		}
	}
	if reason != "" {
		f["reason"] = reason
	}
	if err := r.o.Audit.Write(audit.Record{Time: r.o.Now(), Phase: "browser_capture", Tool: "browser_open", Decision: decision, Facts: f}); err != nil {
		slog.Warn("browser relay audit write failed", "error", err)
	}
}

func (r *Relay) Capture(helperPID int, raw string) bool {
	if !OpenableURL(raw) {
		r.record("refused", "not an http(s) URL", nil)
		return false
	}
	owner, oerr := r.o.Procs.Owner(helperPID)
	tool := unknownTool
	if oerr == nil {
		tool = owner.Name
	}
	c := r.capture(owner, oerr, tool, raw)
	if c.local || c.key == "" {
		r.openLocal(raw, tool)
	}
	if c.key != "" {
		r.tellPhone(c.key, c.quiet)
	}
	return true
}

type captured struct {
	key          string
	quiet, local bool
}

func (r *Relay) tellPhone(key string, quiet bool) {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return
	}
	lost := r.lost
	r.wg.Add(1)
	r.mu.Unlock()
	go func() {
		defer r.wg.Done()
		reached := r.o.Phone != nil
		switch {
		case reached && quiet:
			reached = !lost && r.o.Phone.PushReachable()
		case reached:
			reached = r.o.Phone.Push(r.ctx)
		}
		if !quiet {
			r.mu.Lock()
			r.lost = !reached
			r.mu.Unlock()
		}
		if !reached {
			r.openItem(key, "", "no phone was reached")
			return
		}
		r.awaitPhone(key, quiet)
	}()
}

func (r *Relay) awaitPhone(key string, quiet bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	it := r.items[r.byKey[key]]
	if it == nil || it.local || it.opened || it.late != nil || r.stopped {
		return
	}
	now := r.o.Now()
	for k, at := range r.asked {
		if now.Sub(at) > askedFor {
			delete(r.asked, k)
		}
	}
	at, ok := r.asked[key]
	if !ok || !quiet {
		at = now
		r.asked[key] = now
	}
	id := it.ID
	it.late = time.AfterFunc(max(0, r.o.LaptopAfter-now.Sub(at)), func() { r.openItem(key, id, "nobody opened the login on the phone in time") })
}

func (r *Relay) Opened(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	it, ok := r.items[id]
	switch {
	case !ok:
		return ErrUnknown
	case !r.o.Now().Before(it.ExpiresAt):
		return ErrExpired
	}
	r.reactedLocked(it)
	return nil
}

func (r *Relay) reactedLocked(it *item) {
	it.opened = true
	delete(r.asked, it.key)
	if it.late != nil {
		it.late.Stop()
	}
}

func (r *Relay) openItem(key, id, reason string) {
	r.mu.Lock()
	it := r.items[r.byKey[key]]
	if it == nil || (id != "" && it.ID != id) || it.used || it.opened || it.local || r.stopped {
		r.mu.Unlock()
		return
	}
	it.local = true
	raw, tool, facts := it.raw, it.Tool, map[string]string{"tool": it.Tool, "origin_host": it.OriginHost, "action_id": it.ID}
	r.wg.Add(1)
	r.mu.Unlock()
	defer r.wg.Done()
	r.record("opened_locally", reason, facts)
	r.openLocal(raw, tool)
}

func (r *Relay) capture(owner Owner, oerr error, tool, raw string) captured {
	s := r.o.Settings()
	facts := map[string]string{"tool": tool}
	loginURL := raw
	if start, ok := parseLoopback(raw); ok {
		if oerr != nil {
			r.record("refused", "loopback start URL without a tool process", facts)
			return captured{}
		}
		addr, err := r.o.Procs.Listening(owner, start.port)
		if err != nil {
			r.record("refused", "loopback start URL on a port the tool does not hold", facts)
			return captured{}
		}
		loc, err := resolveStart(r.ctx, addr, raw)
		if err != nil {
			r.record("refused", "the tool's start URL gave no login redirect", facts)
			return captured{}
		}
		loginURL = loc
	}
	login, err := ParseLogin(loginURL, s.Origins)
	if err != nil {
		r.record("refused", err.Error(), facts)
		return captured{}
	}
	facts["origin_host"] = login.Host
	relay := login.Mode == ModeRelay && oerr == nil
	if login.Mode == ModeRelay && oerr == nil {
		if _, err := r.o.Procs.Listening(owner, login.CallbackPort); err != nil {
			r.record("refused", "redirect_uri port is not held by the tool", facts)
			return captured{}
		}
	}
	req := actions.Request{Kind: actions.BrowserLogin, Name: tool, Host: login.Host, DedupKey: "browser:" + login.Origin + "|" + login.ClientID, Replace: true}
	kind := string(actions.BrowserLogin)
	if login.Mode == ModeOpenOnly {
		req.Kind, req.DedupKey, kind = actions.DeviceCode, "device:"+login.Origin, string(actions.DeviceCode)
	}
	local := !relay && login.Mode != ModeOpenOnly
	it := &item{Kind: kind, Tool: tool, OriginHost: login.Host, LoginURL: login.URL, Relay: relay, key: req.DedupKey, raw: raw, local: local}
	if relay {
		it.CallbackPort, it.CallbackPath, it.State, it.owner = login.CallbackPort, login.CallbackPath, login.State, owner
	}
	if reason := r.register(req, it, oerr == nil, owner); reason != "" {
		r.record("refused", reason, facts)
		return captured{}
	}
	facts["action_id"] = it.ID
	facts["notified"] = it.notified
	decision := "relay"
	if !relay {
		decision = "open_only"
	}
	r.record(decision, "", facts)
	return captured{key: it.key, quiet: it.quiet, local: local}
}

func (r *Relay) register(req actions.Request, it *item, watch bool, owner Owner) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return "gatekeeper is stopping"
	}
	var exited <-chan struct{}
	if watch {
		var err error
		exited, it.unwatch, err = r.o.Procs.Watch(owner)
		if err != nil {
			return "the tool process exited before the login was recorded"
		}
	}
	a, _, err := r.o.Actions.Raise(req)
	if err != nil {
		if it.unwatch != nil {
			r.wg.Go(it.unwatch)
		}
		return "the human action could not be raised"
	}
	if old, ok := r.byKey[it.key]; ok {
		r.dropLocked(old)
	}
	id := a.ID
	it.ID, it.ExpiresAt, it.notified, it.quiet, it.gone = id, a.ExpiresAt, a.Notified, a.Quiet, make(chan struct{})
	if watch {
		gone := it.gone
		r.wg.Go(func() {
			select {
			case <-exited:
				if relayed, ok := r.take(id); ok {
					o := actions.Exited
					if relayed {
						o = actions.Done
					}
					r.o.Actions.Close(id, o)
				}
			case <-gone:
			case <-r.ctx.Done():
			}
		})
	}
	t := time.AfterFunc(it.ExpiresAt.Sub(r.o.Now()), func() { r.drop(id) })
	it.stop = func() { t.Stop() }
	r.items[id] = it
	r.byKey[it.key] = id
	return ""
}

func (r *Relay) drop(id string) {
	r.take(id)
}

func (r *Relay) take(id string) (relayed, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	it, ok := r.items[id]
	if !ok {
		return false, false
	}
	r.dropLocked(id)
	return it.relayed, true
}

func (r *Relay) dropLocked(id string) {
	it, ok := r.items[id]
	if !ok {
		return
	}
	delete(r.items, id)
	if r.byKey[it.key] == id {
		delete(r.byKey, it.key)
	}
	it.stop()
	if it.late != nil {
		it.late.Stop()
	}
	close(it.gone)
	if it.unwatch != nil {
		r.wg.Go(it.unwatch)
	}
}

func (r *Relay) openLocal(raw, tool string) {
	identity := tool
	if identity == unknownTool {
		identity = ""
	}
	s := r.o.Settings()
	select {
	case r.opens <- struct{}{}:
	default:
		slog.Warn("local browser open dropped: too many in flight")
		return
	}
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		<-r.opens
		return
	}
	r.wg.Add(1)
	r.mu.Unlock()
	go func() {
		defer r.wg.Done()
		defer func() { <-r.opens }()
		ctx, cancel := context.WithTimeout(r.ctx, openTimeout)
		defer cancel()
		if err := r.o.Open(ctx, s.Opener, raw, identity); err != nil {
			slog.Warn("local browser open failed", "error", err)
		}
	}()
}

func loopbackClient(addr netip.AddrPort, timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: timeout}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return d.DialContext(ctx, "tcp", addr.String())
			},
			DisableKeepAlives:      true,
			ResponseHeaderTimeout:  timeout,
			MaxResponseHeaderBytes: 16 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func getOnce(ctx context.Context, addr netip.AddrPort, raw string, timeout time.Duration) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := loopbackClient(addr, timeout).Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodyDrain))
	return resp.StatusCode, resp.Header.Get("Location"), nil
}

func resolveStart(ctx context.Context, addr netip.AddrPort, raw string) (string, error) {
	status, loc, err := getOnce(ctx, addr, raw, resolveTimeout)
	if err != nil {
		return "", err
	}
	if status < 300 || status > 399 {
		return "", errors.New("not a redirect")
	}
	if loc == "" {
		return "", errors.New("no location header")
	}
	u, err := url.Parse(loc)
	if err != nil || !u.IsAbs() {
		return "", errors.New("location header is not absolute")
	}
	return loc, nil
}

func (r *Relay) Queue() []Item {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.o.Now()
	out := []Item{}
	for _, it := range r.items {
		if !it.used && now.Before(it.ExpiresAt) {
			out = append(out, it.Item)
		}
	}
	return out
}

func (r *Relay) Lookup(id string) (Item, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	it, ok := r.items[id]
	if !ok || it.used || !r.o.Now().Before(it.ExpiresAt) {
		return Item{}, false
	}
	return it.Item, true
}

func (r *Relay) Deliver(ctx context.Context, id, callback string) (int, error) {
	cb, ok := parseLoopback(callback)
	r.mu.Lock()
	it := r.items[id]
	switch {
	case it == nil:
		r.mu.Unlock()
		return 0, ErrUnknown
	case !it.Relay:
		r.mu.Unlock()
		return 0, ErrNotRelay
	case it.used:
		r.mu.Unlock()
		return 0, ErrUsed
	case !r.o.Now().Before(it.ExpiresAt):
		r.dropLocked(id)
		r.mu.Unlock()
		return 0, ErrExpired
	}
	if !ok || cb.port != it.CallbackPort || cb.path != it.CallbackPath {
		r.mu.Unlock()
		return 0, ErrMismatch
	}
	if st, ok := single(cb.query, "state"); !ok || st != it.State {
		r.mu.Unlock()
		return 0, ErrMismatch
	}
	_, hasCode := single(cb.query, "code")
	_, hasErr := single(cb.query, "error")
	if !hasCode && !hasErr {
		r.mu.Unlock()
		return 0, ErrMismatch
	}
	it.used = true
	r.reactedLocked(it)
	owner, port := it.owner, it.CallbackPort
	r.mu.Unlock()
	addr, err := r.o.Procs.Listening(owner, port)
	if err != nil {
		r.record("relay_refused", "the callback port is no longer held by the tool", map[string]string{"action_id": id, "tool": owner.Name})
		return 0, ErrNotWaiting
	}
	r.mu.Lock()
	it.relayed = true
	r.mu.Unlock()
	target := "http://" + net.JoinHostPort(cb.host, strconv.Itoa(cb.port)) + cb.path + "?" + rawQuery(callback)
	status, _, err := getOnce(ctx, addr, target, deliverTimeout)
	if err != nil {
		r.record("relay_failed", "the tool did not answer the callback", map[string]string{"action_id": id, "tool": owner.Name})
		return 0, ErrNotWaiting
	}
	r.record("relayed", "", map[string]string{"action_id": id, "tool": owner.Name, "status": strconv.Itoa(status)})
	return status, nil
}

func rawQuery(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.RawQuery
}

func (r *Relay) Stop() {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return
	}
	r.stopped = true
	for id := range r.items {
		r.dropLocked(id)
	}
	r.mu.Unlock()
	r.cancel()
	r.wg.Wait()
}

const (
	noteDeviceCode = "Open the login page on any device and confirm the login there. The waiting tool picks it up by itself."
	noteRelay      = "The login is open in the laptop's browser. Finish it there before it expires; finishing it from another device needs the gatekeeper app."
	notePhone      = "The login waits in the gatekeeper app on the phone. Finish it there before it expires."
	noteOpenOnly   = "The login is open in the laptop's browser and can only be finished there."
)

func (r *Relay) Detail(id string) (string, string) {
	it, ok := r.Lookup(id)
	switch {
	case !ok:
		return "", ""
	case it.Kind == string(actions.DeviceCode):
		return it.LoginURL, noteDeviceCode
	case it.Relay && r.openedLocally(id):
		return "", noteRelay
	case it.Relay:
		return "", notePhone
	}
	return "", noteOpenOnly
}

func (r *Relay) openedLocally(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	it, ok := r.items[id]
	return ok && it.local
}
