package actions

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
)

type recNotifier struct {
	mu    sync.Mutex
	list  []approval.Notification
	block chan struct{}
}

func (r *recNotifier) Notify(ctx context.Context, n approval.Notification) error {
	if r.block != nil {
		select {
		case <-r.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	r.mu.Lock()
	r.list = append(r.list, n)
	r.mu.Unlock()
	return nil
}

func (r *recNotifier) all() []approval.Notification {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]approval.Notification(nil), r.list...)
}

func (r *recNotifier) waitN(t *testing.T, n int) []approval.Notification {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if l := r.all(); len(l) >= n {
			return l
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("want %d notifications, got %d", n, len(r.all()))
	return nil
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fakeTimer struct {
	d       time.Duration
	f       func()
	stopped bool
}

type timers struct {
	mu   sync.Mutex
	list []*fakeTimer
}

func (ts *timers) after(d time.Duration, f func()) func() {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ft := &fakeTimer{d: d, f: f}
	ts.list = append(ts.list, ft)
	return func() {
		ts.mu.Lock()
		ft.stopped = true
		ts.mu.Unlock()
	}
}

func (ts *timers) last() *fakeTimer {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.list[len(ts.list)-1]
}

type env struct {
	r   *Registry
	m   *approval.Manager
	n   *recNotifier
	clk *clock
	ts  *timers
}

func newEnv(t *testing.T, url func(string) string) *env {
	t.Helper()
	m := approval.NewManager(time.Minute, "https://g", nil)
	t.Cleanup(func() { _ = m.Close() })
	n := &recNotifier{}
	r := New(m, n, url)
	clk := &clock{t: time.Now()}
	ts := &timers{}
	r.now = clk.Now
	r.after = ts.after
	t.Cleanup(func() { _ = r.Stop() })
	return &env{r: r, m: m, n: n, clk: clk, ts: ts}
}

func actURL(id string) string { return "https://gate.example.com/act/" + id }

func TestRaiseNotifiesWithFixedSummaryAndLoginURL(t *testing.T) {
	e := newEnv(t, actURL)
	a, isNew, err := e.r.Raise(Request{Kind: BrowserLogin, Name: "kubectl-oidc_login", Host: "login.example.com", DedupKey: "browser:https://login.example.com|kubernetes"})
	if err != nil || !isNew {
		t.Fatalf("raise: %v %v", isNew, err)
	}
	if len(a.ID) != 12 || a.Summary != "kubectl-oidc_login needs a browser login at login.example.com" || a.Kind != BrowserLogin {
		t.Fatalf("action %+v", a)
	}
	if !a.ExpiresAt.Equal(a.CreatedAt.Add(10 * time.Minute)) {
		t.Fatalf("expiry %v created %v", a.ExpiresAt, a.CreatedAt)
	}
	n := e.n.waitN(t, 1)[0]
	if n.Kind != "action" || n.Action != "browser_login" || n.ID != a.ID || n.Summary != a.Summary || n.URL != actURL(a.ID) || n.Tier != 0 {
		t.Fatalf("notification %+v", n)
	}
	v, ok := e.m.LookupAction(a.ID)
	if !ok || v.Kind != "browser_login" || v.Summary != a.Summary || !v.ExpiresAt.Equal(a.ExpiresAt) {
		t.Fatalf("log view %+v %v", v, ok)
	}
}

func TestSummariesPerKind(t *testing.T) {
	cases := []struct {
		req  Request
		want string
	}{
		{Request{Kind: OAuthLogin, Name: "docs"}, "upstream docs needs a login"},
		{Request{Kind: OAuthClientDoc, Name: "docs", Host: "gk.example.com"}, "the login server of upstream docs could not fetch gatekeeper's client document: is gk.example.com reachable from the internet?"},
		{Request{Kind: BrowserLogin, Name: "gh", Host: "github.com"}, "gh needs a browser login at github.com"},
		{Request{Kind: DeviceCode, Name: "docs", Host: "auth.example.com"}, "docs needs a device login at auth.example.com"},
		{Request{Kind: CardMissing}, "the OpenPGP card is not connected"},
		{Request{Kind: PINNeeded}, "the OpenPGP card needs its PIN"},
		{Request{Kind: PhoneSign, Name: "example/repo"}, "a signature for example/repo waits on the phone"},
	}
	for _, c := range cases {
		e := newEnv(t, nil)
		c.req.DedupKey = "k"
		a, _, err := e.r.Raise(c.req)
		if err != nil {
			t.Fatalf("%s: %v", c.req.Kind, err)
		}
		if a.Summary != c.want {
			t.Fatalf("%s: summary %q, want %q", c.req.Kind, a.Summary, c.want)
		}
		if n := e.n.waitN(t, 1)[0]; n.URL != "" {
			t.Fatalf("without a web origin the notification has no URL, got %q", n.URL)
		}
	}
}

func TestRaiseRefusesSecretsAndBadRequests(t *testing.T) {
	bad := []Request{
		{Kind: "unknown", DedupKey: "k"},
		{Kind: CardMissing},
		{Kind: CardMissing, DedupKey: strings.Repeat("k", 257)},
		{Kind: CardMissing, DedupKey: "k", Name: "x"},
		{Kind: CardMissing, DedupKey: "k", Host: "x.example.com"},
		{Kind: OAuthLogin, DedupKey: "k"},
		{Kind: OAuthLogin, DedupKey: "k", Name: "docs", Host: "x.example.com"},
		{Kind: BrowserLogin, DedupKey: "k", Name: "kubelogin"},
		{Kind: BrowserLogin, DedupKey: "k", Host: "login.example.com"},
		{Kind: DeviceCode, DedupKey: "k", Name: "kubelogin", Host: "login.example.com/device?user_code=ABCD-EFGH"},
		{Kind: DeviceCode, DedupKey: "k", Name: "kubelogin", Host: "https://login.example.com"},
		{Kind: DeviceCode, DedupKey: "k", Name: "kubelogin", Host: "login.example.com:443"},
		{Kind: DeviceCode, DedupKey: "k", Name: "kubelogin", Host: "user@login.example.com"},
		{Kind: DeviceCode, DedupKey: "k", Name: "kubelogin", Host: "-bad.example.com"},
		{Kind: DeviceCode, DedupKey: "k", Name: "kubelogin", Host: "login..example.com"},
		{Kind: BrowserLogin, DedupKey: "k", Name: "https://login.example.com/auth?state=abc", Host: "login.example.com"},
		{Kind: BrowserLogin, DedupKey: "k", Name: "code=abc", Host: "login.example.com"},
		{Kind: BrowserLogin, DedupKey: "k", Name: "tool name", Host: "login.example.com"},
		{Kind: BrowserLogin, DedupKey: "k", Name: "tool\u202e", Host: "login.example.com"},
		{Kind: BrowserLogin, DedupKey: "k", Name: strings.Repeat("a", 65), Host: "login.example.com"},
		{Kind: BrowserLogin, DedupKey: "k", Name: "a//b", Host: "login.example.com"},
		{Kind: PhoneSign, DedupKey: "k", Name: "repo", TTL: -time.Second},
		{Kind: PhoneSign, DedupKey: "k", Name: "repo", TTL: time.Hour + time.Second},
	}
	e := newEnv(t, actURL)
	for _, req := range bad {
		if _, _, err := e.r.Raise(req); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%+v: err %v, want ErrInvalid", req, err)
		}
	}
	if len(e.m.ActionViews()) != 0 {
		t.Fatal("a refused request was recorded")
	}
	time.Sleep(10 * time.Millisecond)
	if l := e.n.all(); len(l) != 0 {
		t.Fatalf("a refused request notified: %+v", l)
	}
}

func TestDedupKeepsOneOpenActionAndOneNotification(t *testing.T) {
	e := newEnv(t, actURL)
	req := Request{Kind: OAuthLogin, Name: "docs", DedupKey: "oauth:https://as.example.com|https://docs.example.com/mcp"}
	first, isNew, err := e.r.Raise(req)
	if err != nil || !isNew {
		t.Fatal(isNew, err)
	}
	for range 50 {
		again, isNew, err := e.r.Raise(req)
		if err != nil || isNew || again.ID != first.ID {
			t.Fatalf("dedup: %+v %v %v", again, isNew, err)
		}
	}
	e.n.waitN(t, 1)
	time.Sleep(10 * time.Millisecond)
	if l := e.n.all(); len(l) != 1 {
		t.Fatalf("%d notifications for one dedup key", len(l))
	}
	other, isNew, err := e.r.Raise(Request{Kind: OAuthLogin, Name: "docs", DedupKey: "oauth:other"})
	if err != nil || !isNew || other.ID == first.ID {
		t.Fatalf("other key: %+v %v %v", other, isNew, err)
	}
	if len(e.r.Open()) != 2 {
		t.Fatalf("open %+v", e.r.Open())
	}
}

func TestReplaceClosesTheOlderAction(t *testing.T) {
	e := newEnv(t, actURL)
	s, err := e.m.Subscribe(0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	req := Request{Kind: BrowserLogin, Name: "kubectl-oidc_login", Host: "login.example.com", DedupKey: "browser:x", Replace: true}
	old, _, err := e.r.Raise(req)
	if err != nil {
		t.Fatal(err)
	}
	stopOld := e.ts.last()
	cur, isNew, err := e.r.Raise(req)
	if err != nil || !isNew || cur.ID == old.ID || !cur.Quiet {
		t.Fatalf("replace: %+v %v %v", cur, isNew, err)
	}
	if !stopOld.stopped {
		t.Fatal("the replaced action's expiry timer still runs")
	}
	if _, ok := e.r.Lookup(old.ID); ok {
		t.Fatal("replaced action still open")
	}
	want := []struct{ kind, id string }{{"action", old.ID}, {"action_done", old.ID}, {"action", cur.ID}}
	for _, w := range want {
		select {
		case ev := <-s.C:
			id := ev.Action.ID
			if ev.Kind == "action_done" {
				id = ev.ActionDone.ID
				if ev.ActionDone.Outcome != "replaced" {
					t.Fatalf("outcome %q", ev.ActionDone.Outcome)
				}
			}
			if ev.Kind != w.kind || id != w.id {
				t.Fatalf("event %+v, want %s %s", ev, w.kind, w.id)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no event")
		}
	}
	if n := e.n.waitN(t, 1); n[0].ID != old.ID {
		t.Fatalf("notification %+v", n[0])
	}
	e.noMoreNotifications(t, 1)
}

func TestCloseAndExpiry(t *testing.T) {
	e := newEnv(t, actURL)
	a, _, err := e.r.Raise(Request{Kind: PhoneSign, Name: "example/repo", DedupKey: "sign:1", TTL: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	tm := e.ts.last()
	if tm.d != 5*time.Minute {
		t.Fatalf("timer %v", tm.d)
	}
	if !e.r.Close(a.ID, Done) {
		t.Fatal("close failed")
	}
	if !tm.stopped {
		t.Fatal("timer not stopped on close")
	}
	if e.r.Close(a.ID, Done) {
		t.Fatal("second close succeeded")
	}
	if _, ok := e.m.LookupAction(a.ID); ok {
		t.Fatal("closed action still in the log")
	}
	again, isNew, err := e.r.Raise(Request{Kind: PhoneSign, Name: "example/repo", DedupKey: "sign:1"})
	if err != nil || !isNew || again.ID == a.ID {
		t.Fatalf("a closed key must open a new action: %+v %v %v", again, isNew, err)
	}
	if !again.ExpiresAt.Equal(again.CreatedAt.Add(5 * time.Minute)) {
		t.Fatalf("phone_sign default ttl: %v", again.ExpiresAt.Sub(again.CreatedAt))
	}

	s, err := e.m.Subscribe(0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	e.clk.Add(5 * time.Minute)
	e.ts.last().f()
	select {
	case ev := <-s.C:
		if ev.Kind != "action_done" || ev.ActionDone.ID != again.ID || ev.ActionDone.Outcome != "expired" {
			t.Fatalf("expiry event %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no expiry event")
	}
	if len(e.r.Open()) != 0 {
		t.Fatal("expired action still open")
	}
	third, isNew, err := e.r.Raise(Request{Kind: PhoneSign, Name: "example/repo", DedupKey: "sign:1"})
	if err != nil || !isNew || third.ID == again.ID {
		t.Fatalf("after expiry: %+v %v %v", third, isNew, err)
	}
}

func TestStaleTimerDoesNotCloseANewerAction(t *testing.T) {
	e := newEnv(t, actURL)
	req := Request{Kind: CardMissing, DedupKey: "card"}
	a, _, _ := e.r.Raise(req)
	stale := e.ts.last()
	e.r.Close(a.ID, Canceled)
	b, _, _ := e.r.Raise(req)
	stale.f()
	if _, ok := e.r.Lookup(b.ID); !ok {
		t.Fatal("the timer of a closed action closed a newer one")
	}
}

func TestOpenActionsAreBounded(t *testing.T) {
	e := newEnv(t, nil)
	for i := range maxOpen {
		if _, _, err := e.r.Raise(Request{Kind: OAuthLogin, Name: "docs", DedupKey: "k" + string(rune('A'+i%26)) + strings.Repeat("x", i/26)}); err != nil {
			t.Fatalf("raise %d: %v", i, err)
		}
	}
	if _, _, err := e.r.Raise(Request{Kind: OAuthLogin, Name: "docs", DedupKey: "one-more"}); !errors.Is(err, ErrTooMany) {
		t.Fatalf("err %v, want ErrTooMany", err)
	}
	if a, isNew, err := e.r.Raise(Request{Kind: OAuthLogin, Name: "docs", DedupKey: "kA"}); err != nil || isNew || a.ID == "" {
		t.Fatalf("an existing key still dedups at the limit: %+v %v %v", a, isNew, err)
	}
}

func TestNotificationsAreBoundedAndDropped(t *testing.T) {
	e := newEnv(t, nil)
	e.n.block = make(chan struct{})
	for i := range maxNotifyInFlight + 3 {
		if _, _, err := e.r.Raise(Request{Kind: OAuthLogin, Name: "docs", DedupKey: string(rune('a' + i))}); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(e.r.Open()); got != maxNotifyInFlight+3 {
		t.Fatalf("a dropped notification must not drop the action: %d open", got)
	}
	close(e.n.block)
	e.n.waitN(t, maxNotifyInFlight)
	time.Sleep(20 * time.Millisecond)
	if got := len(e.n.all()); got != maxNotifyInFlight {
		t.Fatalf("%d notifications, want %d", got, maxNotifyInFlight)
	}
}

func TestStopCancelsNotifiersAndRefusesRaise(t *testing.T) {
	e := newEnv(t, nil)
	e.n.block = make(chan struct{})
	if _, _, err := e.r.Raise(Request{Kind: CardMissing, DedupKey: "card"}); err != nil {
		t.Fatal(err)
	}
	if err := e.r.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.r.Raise(Request{Kind: PINNeeded, DedupKey: "pin"}); !errors.Is(err, ErrStopped) {
		t.Fatalf("err %v, want ErrStopped", err)
	}
}

func TestNeededErrorText(t *testing.T) {
	e := newEnv(t, nil)
	a, _, err := e.r.Raise(Request{Kind: OAuthLogin, Name: "docs", DedupKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	err = a.Needed()
	var ne *NeededError
	if !errors.As(err, &ne) || ne.Kind != OAuthLogin || err.Error() != "upstream docs needs a login; the user was notified" {
		t.Fatalf("needed error %#v %q", err, err)
	}
}

func (e *env) noMoreNotifications(t *testing.T, n int) {
	t.Helper()
	time.Sleep(20 * time.Millisecond)
	if got := len(e.n.all()); got != n {
		t.Fatalf("%d notifications, want %d", got, n)
	}
}

func TestFollowUpWithinTheLifetimeIsQuiet(t *testing.T) {
	e := newEnv(t, actURL)
	req := Request{Kind: BrowserLogin, Name: "kubelogin", Host: "login.example.com", DedupKey: "browser:x", Replace: true}
	first, _, err := e.r.Raise(req)
	if err != nil || first.Quiet {
		t.Fatalf("first: %+v %v", first, err)
	}
	e.n.waitN(t, 1)
	if !e.r.Close(first.ID, Exited) {
		t.Fatal("close failed")
	}
	e.clk.Add(time.Minute)
	second, isNew, err := e.r.Raise(req)
	if err != nil || !isNew || second.ID == first.ID || !second.Quiet {
		t.Fatalf("after exit: %+v %v %v", second, isNew, err)
	}
	third, isNew, err := e.r.Raise(req)
	if err != nil || !isNew || third.ID == second.ID || !third.Quiet {
		t.Fatalf("replace: %+v %v %v", third, isNew, err)
	}
	e.noMoreNotifications(t, 1)
	if _, ok := e.m.LookupAction(third.ID); !ok {
		t.Fatal("a quiet action must still be listed")
	}

	e.clk.Add(first.ExpiresAt.Sub(e.clk.Now()))
	fourth, isNew, err := e.r.Raise(req)
	if err != nil || !isNew || fourth.Quiet {
		t.Fatalf("after the notified lifetime: %+v %v %v", fourth, isNew, err)
	}
	if n := e.n.waitN(t, 2); n[1].ID != fourth.ID {
		t.Fatalf("notification %+v", n[1])
	}
}

func TestFinishedOrCanceledActionNotifiesAgain(t *testing.T) {
	for _, o := range []Outcome{Done, Canceled} {
		t.Run(string(o), func(t *testing.T) {
			e := newEnv(t, actURL)
			req := Request{Kind: BrowserLogin, Name: "kubelogin", Host: "login.example.com", DedupKey: "browser:x", Replace: true}
			a, _, _ := e.r.Raise(req)
			e.r.Close(a.ID, o)
			b, _, err := e.r.Raise(req)
			if err != nil || b.Quiet {
				t.Fatalf("%+v %v", b, err)
			}
			e.n.waitN(t, 2)
		})
	}
}

func TestQuietnessIsPerKey(t *testing.T) {
	e := newEnv(t, actURL)
	a, _, _ := e.r.Raise(Request{Kind: BrowserLogin, Name: "kubelogin", Host: "login.example.com", DedupKey: "browser:a", Replace: true})
	e.r.Close(a.ID, Exited)
	b, _, err := e.r.Raise(Request{Kind: BrowserLogin, Name: "kubelogin", Host: "login.example.com", DedupKey: "browser:b", Replace: true})
	if err != nil || b.Quiet {
		t.Fatalf("%+v %v", b, err)
	}
	e.n.waitN(t, 2)
}

func TestClosedPointsToTheNewestActionOfTheSameKey(t *testing.T) {
	e := newEnv(t, actURL)
	req := Request{Kind: BrowserLogin, Name: "kubelogin", Host: "login.example.com", DedupKey: "browser:x", Replace: true}
	a, _, _ := e.r.Raise(req)
	if _, ok := e.r.Closed(a.ID); ok {
		t.Fatal("an open action is not closed")
	}
	if _, ok := e.r.Closed("000000000000"); ok {
		t.Fatal("an unknown id is not closed")
	}
	e.r.Close(a.ID, Exited)
	if c, ok := e.r.Closed(a.ID); !ok || c.Outcome != Exited || c.Next != "" {
		t.Fatalf("closed without a successor: %+v %v", c, ok)
	}
	b, _, _ := e.r.Raise(req)
	cur, _, _ := e.r.Raise(req)
	for _, id := range []string{a.ID, b.ID} {
		if c, ok := e.r.Closed(id); !ok || c.Next != cur.ID {
			t.Fatalf("closed %s: %+v %v, want next %s", id, c, ok, cur.ID)
		}
	}
	if c, _ := e.r.Closed(b.ID); c.Outcome != Replaced {
		t.Fatalf("outcome %q", c.Outcome)
	}
	if _, _, err := e.r.Raise(Request{Kind: BrowserLogin, Name: "kubelogin", Host: "login.example.com", DedupKey: "browser:other", Replace: true}); err != nil {
		t.Fatal(err)
	}
	if c, _ := e.r.Closed(a.ID); c.Next != cur.ID {
		t.Fatalf("another key must not become the successor: %+v", c)
	}
	e.clk.Add(cur.ExpiresAt.Sub(e.clk.Now()))
	if c, ok := e.r.Closed(a.ID); !ok || c.Next != "" {
		t.Fatalf("an expired successor is no successor: %+v %v", c, ok)
	}
}

func TestClosedHistoryIsBounded(t *testing.T) {
	e := newEnv(t, nil)
	var ids []string
	for i := range maxClosed + 5 {
		a, _, err := e.r.Raise(Request{Kind: CardMissing, DedupKey: "card" + strconv.Itoa(i)})
		if err != nil {
			t.Fatal(err)
		}
		e.r.Close(a.ID, Canceled)
		ids = append(ids, a.ID)
	}
	for _, id := range ids[:5] {
		if _, ok := e.r.Closed(id); ok {
			t.Fatalf("oldest closed id %s kept beyond the bound", id)
		}
	}
	if _, ok := e.r.Closed(ids[len(ids)-1]); !ok {
		t.Fatal("newest closed id forgotten")
	}
	e.clk.Add(maxTTL)
	if _, ok := e.r.Closed(ids[len(ids)-1]); ok {
		t.Fatal("closed ids are kept at most maxTTL")
	}
}

func TestDeviceRoutedKindsSkipTheNotifyCommand(t *testing.T) {
	e := newEnv(t, actURL)
	routed := true
	e.r.RouteToDevices(func(k Kind) bool { return routed && k == BrowserLogin })
	a, _, err := e.r.Raise(Request{Kind: BrowserLogin, Name: "kubectl-oidc_login", Host: "login.example.com", DedupKey: "browser:a"})
	if err != nil || a.Notified != NotifiedDevice {
		t.Fatalf("routed raise: %+v %v", a, err)
	}
	c, _, err := e.r.Raise(Request{Kind: CardMissing, DedupKey: "card"})
	if err != nil || c.Notified != NotifiedCommand {
		t.Fatalf("card raise: %+v %v", c, err)
	}
	routed = false
	b, _, err := e.r.Raise(Request{Kind: BrowserLogin, Name: "kubectl-oidc_login", Host: "login.example.com", DedupKey: "browser:b"})
	if err != nil || b.Notified != NotifiedCommand {
		t.Fatalf("unrouted raise: %+v %v", b, err)
	}
	q, isNew, err := e.r.Raise(Request{Kind: BrowserLogin, Name: "kubectl-oidc_login", Host: "login.example.com", DedupKey: "browser:b"})
	if err != nil || isNew || q.ID != b.ID {
		t.Fatalf("deduplicated raise: %+v %v %v", q, isNew, err)
	}
	e.n.waitN(t, 2)
	if err := e.r.Stop(); err != nil {
		t.Fatal(err)
	}
	got := e.n.all()
	if len(got) != 2 || got[0].ID == a.ID || got[1].ID == a.ID {
		t.Fatalf("notifications %+v", got)
	}
}
