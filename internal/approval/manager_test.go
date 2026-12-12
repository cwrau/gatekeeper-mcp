package approval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

type fakeNotifier struct {
	mu   sync.Mutex
	list []Notification
}

func (f *fakeNotifier) Notify(_ context.Context, n Notification) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.list = append(f.list, n)
	return nil
}

// last polls because Create notifies from a goroutine.
func (f *fakeNotifier) last(t testing.TB) Notification {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		f.mu.Lock()
		if len(f.list) > 0 {
			n := f.list[len(f.list)-1]
			f.mu.Unlock()
			return n
		}
		f.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("no notification within 1s")
		}
		time.Sleep(time.Millisecond)
	}
}

func secretOf(t testing.TB, n Notification, base string) string {
	t.Helper()
	if !strings.HasPrefix(n.URL, base+"/a/") {
		t.Fatalf("url %q lacks prefix %q", n.URL, base+"/a/")
	}
	return strings.TrimPrefix(n.URL, base+"/a/")
}

func desc() Desc {
	return Desc{Tool: "git_push", Facts: map[string]string{"branch": "x", "repo": "/r"}}
}

func waitAsync(h *Handle, ctx context.Context) <-chan Result {
	ch := make(chan Result, 1)
	go func() { ch <- h.Wait(ctx) }()
	return ch
}

func recvResult(t *testing.T, ch <-chan Result) Result {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not return within 5s")
		return Result{}
	}
}

type fakeClock struct{ ns atomic.Int64 }

func newFakeClock() *fakeClock {
	c := &fakeClock{}
	c.ns.Store(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	return c
}
func (c *fakeClock) Now() time.Time          { return time.Unix(0, c.ns.Load()).UTC() }
func (c *fakeClock) Advance(d time.Duration) { c.ns.Add(int64(d)) }

func (m *Manager) mapSizes() (int, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.byID), len(m.bySecret)
}

func TestHashDeterministicAndSensitive(t *testing.T) {
	a := Desc{Tool: "t", Facts: map[string]string{"a": "1", "b": "2"}}
	b := Desc{Tool: "t", Facts: map[string]string{"b": "2", "a": "1"}}
	c := Desc{Tool: "t", Facts: map[string]string{"a": "1", "b": "3"}}
	if a.Hash() != b.Hash() || a.Hash() == c.Hash() {
		t.Fatal("hash not canonical")
	}
}

func TestHashEdgeCases(t *testing.T) {
	base := Desc{Tool: "t", Facts: map[string]string{"a": "1"}}
	if (Desc{Tool: "t"}).Hash() != (Desc{Tool: "t", Facts: map[string]string{}}).Hash() {
		t.Fatal("nil and empty facts must hash identically")
	}
	distinct := map[string]Desc{
		"base":         base,
		"value":        {Tool: "t", Facts: map[string]string{"a": "2"}},
		"key":          {Tool: "t", Facts: map[string]string{"b": "1"}},
		"tool":         {Tool: "u", Facts: map[string]string{"a": "1"}},
		"extra fact":   {Tool: "t", Facts: map[string]string{"a": "1", "b": ""}},
		"no facts":     {Tool: "t"},
		"tool moved":   {Tool: "", Facts: map[string]string{"t": "", "a": "1"}},
		"ambig 1":      {Tool: "t", Facts: map[string]string{"a": "bc", "d": "e"}},
		"ambig 2":      {Tool: "t", Facts: map[string]string{"a": "b", "cd": "e"}},
		"ambig 3":      {Tool: "t", Facts: map[string]string{"a": "b", "c": "de"}},
		"sep in value": {Tool: "t", Facts: map[string]string{"a": "1\x00b\x001"}},
		"sep in key":   {Tool: "t", Facts: map[string]string{"a\x00": "1"}},
		"tool+key":     {Tool: "ta", Facts: map[string]string{"": "1"}},
	}
	seen := map[string]string{}
	for name, d := range distinct {
		h := d.Hash()
		if other, dup := seen[h]; dup {
			t.Errorf("hash collision between %q and %q", name, other)
		}
		seen[h] = name
	}
}

func TestApproveByID(t *testing.T) {
	fn := &fakeNotifier{}
	m := NewManager(time.Second, "https://gate.example.com/", fn)
	h := m.Create("s1", 2, desc())
	ch := waitAsync(h, context.Background())
	if err := m.DecideID(h.ID, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	res := recvResult(t, ch)
	if res.Outcome != Approved || res.Channel != "admin-cli" || res.Hash != desc().Hash() {
		t.Fatalf("res = %+v", res)
	}
	n := fn.last(t)
	if n.Kind != "approval" || !strings.HasPrefix(n.URL, "https://gate.example.com/a/") || n.ID != h.ID || n.Tier != 2 {
		t.Fatalf("notification = %+v", n)
	}
}

func TestDenyBySecret(t *testing.T) {
	fn := &fakeNotifier{}
	m := NewManager(time.Second, "https://g", fn)
	h := m.Create("s1", 2, desc())
	secret := secretOf(t, fn.last(t), "https://g")
	if v, ok := m.LookupSecret(secret); !ok || v.ID != h.ID || v.Desc.Tool != "git_push" || v.SessionID != "s1" {
		t.Fatalf("lookup = %+v %v", v, ok)
	}
	ch := waitAsync(h, context.Background())
	if err := m.DecideSecret(secret, false, "approval-page"); err != nil {
		t.Fatal(err)
	}
	if res := recvResult(t, ch); res.Outcome != Denied || res.Channel != "approval-page" {
		t.Fatalf("res = %+v", res)
	}
}

func TestSingleUse(t *testing.T) {
	fn := &fakeNotifier{}
	m := NewManager(time.Second, "https://g", fn)
	h := m.Create("s", 2, desc())
	secret := secretOf(t, fn.last(t), "https://g")
	ch := waitAsync(h, context.Background())
	if err := m.DecideSecret(secret, true, "p"); err != nil {
		t.Fatal(err)
	}
	if err := m.DecideSecret(secret, false, "p"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("second decide err = %v", err)
	}
	if err := m.DecideID(h.ID, false, "p"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("decide by id after decide err = %v", err)
	}
	if res := recvResult(t, ch); res.Outcome != Approved || res.Channel != "p" {
		t.Fatalf("later decide altered result: %+v", res)
	}
	if _, ok := m.LookupSecret(secret); ok {
		t.Fatal("decided secret still visible")
	}
}

func TestTimeoutKillsURL(t *testing.T) {
	fn := &fakeNotifier{}
	m := NewManager(30*time.Millisecond, "https://g", fn)
	h := m.Create("s", 2, desc())
	secret := secretOf(t, fn.last(t), "https://g")
	res := h.Wait(context.Background())
	if res.Outcome != TimedOut {
		t.Fatalf("res = %+v", res)
	}
	if err := m.DecideSecret(secret, true, "p"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("late approve err = %v", err)
	}
	if len(m.PendingViews()) != 0 {
		t.Fatal("pending not cleaned")
	}
}

func TestCancelKillsURL(t *testing.T) {
	fn := &fakeNotifier{}
	m := NewManager(time.Second, "https://g", fn)
	h := m.Create("s", 2, desc())
	secret := secretOf(t, fn.last(t), "https://g")
	ctx, cancel := context.WithCancel(context.Background())
	ch := waitAsync(h, ctx)
	cancel()
	if res := recvResult(t, ch); res.Outcome != Canceled {
		t.Fatalf("res = %+v", res)
	}
	if err := m.DecideSecret(secret, true, "p"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("approve after cancel err = %v", err)
	}
	if _, ok := m.LookupSecret(secret); ok {
		t.Fatal("canceled secret still visible")
	}
}

func TestExplicitCancel(t *testing.T) {
	m := NewManager(time.Second, "https://g", &fakeNotifier{})
	h := m.Create("s", 2, desc())
	h.Cancel()
	if err := m.DecideID(h.ID, true, "p"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("err = %v", err)
	}
}

func TestUnknownSecret(t *testing.T) {
	m := NewManager(time.Second, "https://g", &fakeNotifier{})
	if err := m.DecideSecret("nope", true, "p"); !errors.Is(err, ErrNotPending) {
		t.Fatal(err)
	}
	if err := m.DecideID("nope", true, "p"); !errors.Is(err, ErrNotPending) {
		t.Fatal(err)
	}
	if _, ok := m.LookupSecret("nope"); ok {
		t.Fatal("unknown secret found")
	}
}

func TestNonPositiveTimeoutClampedToDefault(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second} {
		clock := newFakeClock()
		m := NewManager(d, "https://g", nil)
		m.now = clock.Now
		h := m.Create("s", 2, desc())
		if got := m.PendingViews(); len(got) != 1 {
			t.Fatalf("timeout %v: approval instantly expired: %v", d, got)
		}
		if got := m.PendingViews()[0].ExpiresAt.Sub(clock.Now()); got != DefaultTimeout {
			t.Fatalf("timeout %v: expiry = %v, want %v", d, got, DefaultTimeout)
		}
		if err := m.DecideID(h.ID, true, "p"); err != nil {
			t.Fatalf("timeout %v: %v", d, err)
		}
	}
}

func TestDecideAfterExpiryBeforeWaitSettles(t *testing.T) {
	clock := newFakeClock()
	fn := &fakeNotifier{}
	m := NewManager(time.Minute, "https://g", fn)
	m.now = clock.Now
	h := m.Create("s", 2, desc())
	secret := secretOf(t, fn.last(t), "https://g")
	clock.Advance(time.Minute)
	if _, ok := m.LookupSecret(secret); ok {
		t.Fatal("expired secret still visible")
	}
	if err := m.DecideSecret(secret, true, "p"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("decide secret after expiry = %v", err)
	}
	if err := m.DecideID(h.ID, true, "p"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("decide id after expiry = %v", err)
	}
	if res := h.Wait(context.Background()); res.Outcome != TimedOut || res.Channel != "" {
		t.Fatalf("res = %+v", res)
	}
}

func TestDecideJustBeforeExpiryWins(t *testing.T) {
	clock := newFakeClock()
	m := NewManager(time.Minute, "https://g", nil)
	m.now = clock.Now
	h := m.Create("s", 2, desc())
	clock.Advance(time.Minute - time.Nanosecond)
	if err := m.DecideID(h.ID, true, "p"); err != nil {
		t.Fatal(err)
	}
	if res := h.Wait(context.Background()); res.Outcome != Approved {
		t.Fatalf("res = %+v", res)
	}
}

func TestSweepDropsExpiredUndecidedAtNextCreate(t *testing.T) {
	clock := newFakeClock()
	fn := &fakeNotifier{}
	m := NewManager(time.Minute, "https://g", fn)
	m.now = clock.Now
	var old []*Handle
	for range 5 {
		old = append(old, m.Create("s", 2, desc()))
	}
	if a, b := m.mapSizes(); a != 5 || b != 5 {
		t.Fatalf("sizes = %d %d", a, b)
	}
	clock.Advance(time.Minute)
	fresh := m.Create("s", 2, desc())
	if a, b := m.mapSizes(); a != 1 || b != 1 {
		t.Fatalf("expired entries not swept: sizes = %d %d", a, b)
	}
	if got := m.PendingViews(); len(got) != 1 || got[0].ID != fresh.ID {
		t.Fatalf("views = %+v", got)
	}
	for _, h := range old {
		if res := h.Wait(context.Background()); res.Outcome != TimedOut {
			t.Fatalf("swept handle result = %+v", res)
		}
	}
}

func TestSweepKeepsUnexpired(t *testing.T) {
	clock := newFakeClock()
	m := NewManager(time.Minute, "https://g", nil)
	m.now = clock.Now
	keep := m.Create("s", 2, desc())
	clock.Advance(time.Minute - time.Second)
	m.Create("s", 2, desc())
	if a, _ := m.mapSizes(); a != 2 {
		t.Fatalf("unexpired entry swept: %d entries", a)
	}
	if err := m.DecideID(keep.ID, true, "p"); err != nil {
		t.Fatal(err)
	}
}

func TestMapsEmptiedForEveryTerminalState(t *testing.T) {
	m := NewManager(30*time.Millisecond, "https://g", nil)
	approved := m.Create("s", 2, desc())
	denied := m.Create("s", 2, desc())
	canceled := m.Create("s", 2, desc())
	timedOut := m.Create("s", 2, desc())
	if err := m.DecideID(approved.ID, true, "p"); err != nil {
		t.Fatal(err)
	}
	if err := m.DecideID(denied.ID, false, "p"); err != nil {
		t.Fatal(err)
	}
	canceled.Cancel()
	if res := timedOut.Wait(context.Background()); res.Outcome != TimedOut {
		t.Fatalf("res = %+v", res)
	}
	if a, b := m.mapSizes(); a != 0 || b != 0 {
		t.Fatalf("leaked entries: byID=%d bySecret=%d", a, b)
	}
	// Decided but never waited on must also not linger.
	d := m.Create("s", 2, desc())
	if err := m.DecideID(d.ID, true, "p"); err != nil {
		t.Fatal(err)
	}
	if a, b := m.mapSizes(); a != 0 || b != 0 {
		t.Fatalf("decided-unwaited entry leaked: byID=%d bySecret=%d", a, b)
	}
	if res := d.Wait(context.Background()); res.Outcome != Approved {
		t.Fatalf("res = %+v", res)
	}
}

func TestIdempotentWaitAndCancel(t *testing.T) {
	m := NewManager(time.Second, "https://g", nil)

	// Wait twice after a decision.
	h := m.Create("s", 2, desc())
	if err := m.DecideID(h.ID, true, "c"); err != nil {
		t.Fatal(err)
	}
	r1 := h.Wait(context.Background())
	r2 := h.Wait(context.Background())
	h.Cancel()
	h.Cancel()
	r3 := h.Wait(context.Background())
	want := Result{Outcome: Approved, Channel: "c", Hash: desc().Hash()}
	if r1 != want || r2 != want || r3 != want {
		t.Fatalf("results differ: %+v %+v %+v want %+v", r1, r2, r3, want)
	}

	// Second Wait after a ctx cancel must return immediately, not block to expiry.
	h = m.Create("s", 2, desc())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := h.Wait(ctx); r.Outcome != Canceled {
		t.Fatalf("r = %+v", r)
	}
	ch := waitAsync(h, context.Background())
	if r := recvResult(t, ch); r.Outcome != Canceled {
		t.Fatalf("second wait = %+v", r)
	}

	// Cancel twice, then Wait.
	h = m.Create("s", 2, desc())
	h.Cancel()
	h.Cancel()
	if r := h.Wait(context.Background()); r.Outcome != Canceled || r.Hash != desc().Hash() {
		t.Fatalf("r = %+v", r)
	}

	// Cancel after a timeout does not rewrite TimedOut.
	short := NewManager(10*time.Millisecond, "https://g", nil)
	h = short.Create("s", 2, desc())
	if r := h.Wait(context.Background()); r.Outcome != TimedOut {
		t.Fatalf("r = %+v", r)
	}
	h.Cancel()
	if r := h.Wait(context.Background()); r.Outcome != TimedOut {
		t.Fatalf("outcome rewritten: %+v", r)
	}
}

func TestConcurrentDecideWaitRaceYieldsOneResult(t *testing.T) {
	const iterations = 1500
	const workers = 12
	var approved, timedOut, canceled, notPending atomic.Int64
	var failures sync.Map
	fail := func(i int, format string, args ...any) {
		failures.Store(i, fmt.Sprintf(format, args...))
	}
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := w; i < iterations; i += workers {
				m := NewManager(time.Duration(1+i%3)*time.Millisecond, "https://g", nil)
				h := m.Create("s", 2, desc())
				ctx, cancel := context.WithCancel(context.Background())
				var inner sync.WaitGroup
				var res Result
				var decideErr error
				inner.Add(3)
				go func() {
					defer inner.Done()
					res = h.Wait(ctx)
				}()
				go func() {
					defer inner.Done()
					time.Sleep(time.Duration(i%7) * 300 * time.Microsecond)
					decideErr = m.DecideID(h.ID, i%2 == 0, "ch")
				}()
				go func() {
					defer inner.Done()
					time.Sleep(time.Duration(i%5) * 400 * time.Microsecond)
					cancel()
				}()
				inner.Wait()
				cancel()
				again := h.Wait(context.Background())
				if again != res {
					fail(i, "second Wait %+v != first %+v", again, res)
					continue
				}
				if res.Hash != desc().Hash() {
					fail(i, "hash = %q", res.Hash)
					continue
				}
				if decideErr == nil {
					want := Denied
					if i%2 == 0 {
						want = Approved
					}
					if res.Outcome != want || res.Channel != "ch" {
						fail(i, "Decide succeeded but Wait = %+v", res)
						continue
					}
					approved.Add(1)
					continue
				}
				if !errors.Is(decideErr, ErrNotPending) {
					fail(i, "decide err = %v", decideErr)
					continue
				}
				if res.Channel != "" || (res.Outcome != TimedOut && res.Outcome != Canceled) {
					fail(i, "Decide failed but Wait = %+v", res)
					continue
				}
				notPending.Add(1)
				switch res.Outcome {
				case TimedOut:
					timedOut.Add(1)
				case Canceled:
					canceled.Add(1)
				}
			}
		})
	}
	wg.Wait()
	failures.Range(func(k, v any) bool {
		t.Errorf("iteration %v: %v", k, v)
		return true
	})
	t.Logf("decided=%d notPending=%d (timedOut=%d canceled=%d)", approved.Load(), notPending.Load(), timedOut.Load(), canceled.Load())
	if approved.Load()+notPending.Load() != iterations && !t.Failed() {
		t.Fatalf("lost iterations: %d + %d != %d", approved.Load(), notPending.Load(), iterations)
	}
}

func TestConcurrentDecidersExactlyOneWins(t *testing.T) {
	const deciders = 16
	for iter := range 200 {
		m := NewManager(time.Second, "https://g", nil)
		h := m.Create("s", 2, desc())
		errs := make([]error, deciders)
		var wg sync.WaitGroup
		for i := range deciders {
			wg.Go(func() {
				errs[i] = m.DecideID(h.ID, i%2 == 0, fmt.Sprintf("ch%d", i))
			})
		}
		wg.Wait()
		winner := -1
		for i, err := range errs {
			switch {
			case err == nil:
				if winner >= 0 {
					t.Fatalf("iter %d: two deciders won: %d and %d", iter, winner, i)
				}
				winner = i
			case !errors.Is(err, ErrNotPending):
				t.Fatalf("iter %d: err = %v", iter, err)
			}
		}
		if winner < 0 {
			t.Fatalf("iter %d: nobody won", iter)
		}
		res := h.Wait(context.Background())
		wantOutcome := Denied
		if winner%2 == 0 {
			wantOutcome = Approved
		}
		if res.Outcome != wantOutcome || res.Channel != fmt.Sprintf("ch%d", winner) {
			t.Fatalf("iter %d: winner %d but result %+v", iter, winner, res)
		}
	}
}

// lockedBuf is a bytes.Buffer safe for concurrent slog writes and test reads.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func captureSlog(t *testing.T) *lockedBuf {
	t.Helper()
	buf := &lockedBuf{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return buf
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

type funcNotifier func(ctx context.Context, n Notification) error

func (f funcNotifier) Notify(ctx context.Context, n Notification) error { return f(ctx, n) }

func TestSecretOnlyInNotificationURL(t *testing.T) {
	logs := captureSlog(t)
	var mu sync.Mutex
	var notes []Notification
	notifier := funcNotifier(func(_ context.Context, n Notification) error {
		mu.Lock()
		notes = append(notes, n)
		mu.Unlock()
		// A hostile or sloppy notifier echoes the URL in its error.
		return fmt.Errorf("delivery to %s failed", n.URL)
	})
	m := NewManager(40*time.Millisecond, "https://g", notifier)
	d := Desc{Tool: "git_push", Facts: map[string]string{"branch": "x"}}

	var handles []*Handle
	for range 4 {
		handles = append(handles, m.Create("sess", 2, d))
	}
	waitFor(t, "4 notifications", func() bool { mu.Lock(); defer mu.Unlock(); return len(notes) == 4 })
	mu.Lock()
	secrets := map[string]string{} // approval id -> secret
	for _, n := range notes {
		secrets[n.ID] = secretOf(t, n, "https://g")
		if strings.Contains(n.Summary, secrets[n.ID]) || strings.Contains(n.ID, secrets[n.ID]) {
			t.Fatalf("secret leaked into summary/id: %+v", n)
		}
	}
	mu.Unlock()
	if len(secrets) != 4 {
		t.Fatalf("expected 4 distinct ids, got %d", len(secrets))
	}

	var allText strings.Builder
	record := func(v any) {
		fmt.Fprintf(&allText, "%v|%+v|%#v|", v, v, v)
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		allText.Write(b)
	}
	for _, v := range m.PendingViews() {
		record(v)
	}
	for _, h := range handles {
		record(h.ID)
		fmt.Fprintf(&allText, "%+v", h)
	}

	var errTexts []string
	collect := func(err error) {
		if err != nil {
			errTexts = append(errTexts, err.Error())
		}
	}
	// decide (approve via secret), deny via id, cancel, timeout, and failed decides
	byID := func(i int) string { return handles[i].ID }
	collect(m.DecideSecret(secrets[byID(0)], true, "p"))
	if v, ok := m.LookupSecret(secrets[byID(1)]); ok {
		record(v)
	}
	collect(m.DecideID(byID(1), false, "p"))
	handles[2].Cancel()
	r := handles[3].Wait(context.Background())
	if r.Outcome != TimedOut {
		t.Fatalf("r = %+v", r)
	}
	for id, s := range secrets {
		collect(m.DecideSecret(s, true, "p"))
		collect(m.DecideID(id, true, "p"))
	}
	record(r)

	waitFor(t, "notify failure logs", func() bool {
		return strings.Count(logs.String(), "approval notification failed") == 4
	})
	if !strings.Contains(logs.String(), "[redacted]") {
		t.Fatalf("expected redaction marker in logs: %s", logs.String())
	}
	for id, s := range secrets {
		for name, text := range map[string]string{"logs": logs.String(), "views/results": allText.String(), "errors": strings.Join(errTexts, "\n")} {
			if strings.Contains(text, s) {
				t.Errorf("secret of %s leaked into %s", id, name)
			}
		}
		if strings.Contains(logs.String(), "https://g/a/") {
			t.Errorf("approval URL leaked into logs: %s", logs.String())
		}
	}
	if len(errTexts) == 0 {
		t.Fatal("expected some ErrNotPending errors to inspect")
	}
}

func TestNotifierErrorLoggedWithoutURLAndDoesNotAffectApproval(t *testing.T) {
	logs := captureSlog(t)
	var url atomic.Value
	m := NewManager(time.Second, "https://g", funcNotifier(func(_ context.Context, n Notification) error {
		url.Store(n.URL)
		return fmt.Errorf("boom: %s", n.URL)
	}))
	h := m.Create("s", 2, desc())
	waitFor(t, "failure log", func() bool { return strings.Contains(logs.String(), "approval notification failed") })
	u := url.Load().(string)
	if strings.Contains(logs.String(), u) || strings.Contains(logs.String(), secretOf(t, Notification{URL: u}, "https://g")) {
		t.Fatalf("URL/secret in log: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "approval_id="+h.ID) || !strings.Contains(logs.String(), "boom") {
		t.Fatalf("log lacks id or error context: %s", logs.String())
	}
	if err := m.DecideID(h.ID, true, "p"); err != nil {
		t.Fatalf("approval unusable after notifier failure: %v", err)
	}
}

func TestPanickingNotifierIsContained(t *testing.T) {
	logs := captureSlog(t)
	var url atomic.Value
	m := NewManager(time.Second, "https://g", funcNotifier(func(_ context.Context, n Notification) error {
		url.Store(n.URL)
		panic("exploded with " + n.URL)
	}))
	h := m.Create("s", 2, desc())
	waitFor(t, "panic log", func() bool { return strings.Contains(logs.String(), "notifier panicked") })
	if strings.Contains(logs.String(), url.Load().(string)) || strings.Contains(logs.String(), "exploded") {
		t.Fatalf("panic value leaked into log: %s", logs.String())
	}
	if err := m.DecideID(h.ID, true, "p"); err != nil {
		t.Fatal(err)
	}
}

func TestSlowNotifierDoesNotBlockAndGetsTimeoutContext(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	started := make(chan struct{}, 1)
	var deadline atomic.Value
	m := NewManager(time.Second, "https://g", funcNotifier(func(ctx context.Context, _ Notification) error {
		d, ok := ctx.Deadline()
		if !ok {
			deadline.Store(time.Time{})
		} else {
			deadline.Store(d)
		}
		started <- struct{}{}
		<-release
		return nil
	}))
	begin := time.Now()
	h := m.Create("s", 2, desc())
	if took := time.Since(begin); took > 500*time.Millisecond {
		t.Fatalf("Create blocked on notifier for %v", took)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("notifier never called")
	}
	d := deadline.Load().(time.Time)
	if d.IsZero() {
		t.Fatal("notifier context has no deadline")
	}
	if rem := time.Until(d); rem < 25*time.Second || rem > 30*time.Second {
		t.Fatalf("notifier deadline in %v, want ~30s", rem)
	}
	if err := m.DecideID(h.ID, true, "p"); err != nil {
		t.Fatal(err)
	}
	if res := h.Wait(context.Background()); res.Outcome != Approved {
		t.Fatalf("res = %+v", res)
	}
	// Wait times out on schedule while the notifier is still hanging.
	h2 := m.Create("s", 2, desc())
	begin = time.Now()
	if res := h2.Wait(context.Background()); res.Outcome != TimedOut {
		t.Fatalf("res = %+v", res)
	}
	if took := time.Since(begin); took > 3*time.Second {
		t.Fatalf("Wait delayed by slow notifier: %v", took)
	}
}

func TestSummarizeSanitizesAttackerControlledValues(t *testing.T) {
	hostile := "fix\nFORGED LINE\r\n\x1b[31mred\x1b]0;title\x07\x00nul\u2028sep\u202eRTL\ttab"
	d := Desc{
		Tool: "git_push\nTOOL",
		Facts: map[string]string{
			"subject":          hostile,
			"evil\nkey=\"x\" ": "v", //nolint:gocritic // the newline and trailing space in the key are the hostile input under test
			"quote":            `a" other="forged`,
		},
	}
	s := Summarize(d)
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '\u2028' || r == '\u2029' || r == '\u202e' {
			t.Fatalf("control/format rune %U in summary %q", r, s)
		}
	}
	if !utf8.ValidString(s) {
		t.Fatalf("invalid utf8: %q", s)
	}
	if strings.ContainsAny(s, "\n\r\x1b\x00\x07") {
		t.Fatalf("summary %q", s)
	}
	if !strings.Contains(s, "FORGED LINE") || !strings.Contains(s, "red") {
		t.Fatalf("visible text dropped, should be replaced only: %q", s)
	}
	// a quote in a value must stay escaped so it cannot forge another fact
	if !strings.Contains(s, `quote="a\" other=\"forged"`) {
		t.Fatalf("quote value not escaped: %q", s)
	}
}

func TestSummarizeTruncatesOnRuneBoundaryAndCapsLength(t *testing.T) {
	// 3-byte runes: a byte-based cut at 60 would split a rune.
	long := strings.Repeat("日", 200)
	s := Summarize(Desc{Tool: "t", Facts: map[string]string{"a": long}})
	if !utf8.ValidString(s) {
		t.Fatalf("invalid utf8 after truncation: %q", s)
	}
	if got := strings.Count(s, "日"); got != maxFactRunes {
		t.Fatalf("kept %d runes, want %d", got, maxFactRunes)
	}
	if !strings.Contains(s, "...") {
		t.Fatalf("no truncation marker: %q", s)
	}
	// invalid UTF-8 in input is replaced, not propagated
	bad := Summarize(Desc{Tool: "t", Facts: map[string]string{"a": "x\xff\xfey"}})
	if !utf8.ValidString(bad) {
		t.Fatalf("invalid utf8 propagated: %q", bad)
	}
	// total cap with many facts and multibyte content
	facts := map[string]string{}
	for i := range 100 {
		facts[fmt.Sprintf("k%03d", i)] = strings.Repeat("é", 100)
	}
	total := Summarize(Desc{Tool: strings.Repeat("T", 500), Facts: facts})
	if n := utf8.RuneCountInString(total); n > maxSummaryRune {
		t.Fatalf("summary has %d runes, cap %d", n, maxSummaryRune)
	}
	if !utf8.ValidString(total) || !strings.HasSuffix(total, "...") {
		t.Fatalf("bad total truncation: %q", total)
	}
	// short input is untouched and deterministic
	if got := Summarize(desc()); got != `git_push branch="x" repo="/r"` {
		t.Fatalf("got %q", got)
	}
}

func TestNotificationSummaryIsSanitized(t *testing.T) {
	fn := &fakeNotifier{}
	m := NewManager(time.Second, "https://g", fn)
	m.Create("s", 2, Desc{Tool: "t", Facts: map[string]string{"subject": "a\nb\x1b[2Jc"}})
	if got := fn.last(t).Summary; strings.ContainsAny(got, "\n\x1b") {
		t.Fatalf("summary %q", got)
	}
}

func TestNilNotifierIsFine(t *testing.T) {
	m := NewManager(time.Second, "https://g", nil)
	h := m.Create("s", 2, desc())
	if err := m.DecideID(h.ID, true, "p"); err != nil {
		t.Fatal(err)
	}
}

func TestWaitPinnedToApprovalExpiry(t *testing.T) {
	const timeout = 300 * time.Millisecond
	m := NewManager(timeout, "https://g", nil)
	h := m.Create("s", 2, desc())
	time.Sleep(200 * time.Millisecond)
	begin := time.Now()
	res := h.Wait(context.Background())
	took := time.Since(begin)
	if res.Outcome != TimedOut {
		t.Fatalf("res = %+v", res)
	}
	// Remaining time is ~100ms; a fresh full timeout would take ~300ms.
	if took > 220*time.Millisecond {
		t.Fatalf("Wait took %v after a 200ms head start, want ~100ms (pinned to original expiry)", took)
	}
}

func TestFactsAreCopiedOnCreateAndView(t *testing.T) {
	fn := &fakeNotifier{}
	m := NewManager(time.Minute, "https://g", fn)
	facts := map[string]string{"branch": "x", "repo": "/r", "gone": "y"}
	orig := Desc{Tool: "git_push", Facts: facts}
	wantHash, wantSummary := orig.Hash(), Summarize(orig)
	h := m.Create("s", 2, orig)
	secret := secretOf(t, fn.last(t), "https://g")

	facts["branch"] = "EVIL"
	facts["added"] = "z"
	delete(facts, "gone")

	check := func(when string, v View) {
		t.Helper()
		if v.Desc.Hash() != wantHash || Summarize(v.Desc) != wantSummary {
			t.Fatalf("%s: view facts changed: %+v", when, v.Desc.Facts)
		}
	}
	views := m.PendingViews()
	if len(views) != 1 {
		t.Fatalf("views = %+v", views)
	}
	check("PendingViews", views[0])
	v, ok := m.LookupSecret(secret)
	if !ok {
		t.Fatal("lookup failed")
	}
	check("LookupSecret", v)
	if got := fn.last(t).Summary; got != wantSummary {
		t.Fatalf("notification summary %q != %q", got, wantSummary)
	}

	// Mutating a returned view must not touch the internal state.
	v.Desc.Facts["branch"] = "EVIL2"
	delete(v.Desc.Facts, "repo")
	views[0].Desc.Facts["extra"] = "q"
	again, _ := m.LookupSecret(secret)
	check("after view mutation (lookup)", again)
	check("after view mutation (pending)", m.PendingViews()[0])
	h.Cancel()
	if res := h.Wait(context.Background()); res.Hash != wantHash {
		t.Fatalf("result hash %q != %q", res.Hash, wantHash)
	}
}

func TestNilFactsNormalizedInView(t *testing.T) {
	m := NewManager(time.Minute, "https://g", nil)
	m.Create("s", 2, Desc{Tool: "t"})
	v := m.PendingViews()[0]
	if v.Desc.Facts == nil {
		t.Fatal("nil Facts not normalized to empty")
	}
	if v.Desc.Hash() != (Desc{Tool: "t"}).Hash() {
		t.Fatal("hash changed by normalization")
	}
}

func TestFactsMutationRaceWithReaders(t *testing.T) {
	m := NewManager(time.Minute, "https://g", nil)
	facts := map[string]string{"a": "1"}
	m.Create("s", 2, Desc{Tool: "t", Facts: facts})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			facts[fmt.Sprintf("k%d", i%10)] = "v"
			delete(facts, fmt.Sprintf("k%d", (i+5)%10))
		}
	}()
	go func() {
		defer wg.Done()
		for range 2000 {
			for _, v := range m.PendingViews() {
				_ = v.Desc.Hash()
				_ = Summarize(v.Desc)
			}
		}
	}()
	time.Sleep(50 * time.Millisecond)
	close(stop)
	wg.Wait()
}

func (f *fakeNotifier) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.list)
}

// settleNotifications gives notifier goroutines time to run, then returns the count.
func settleNotifications(f *fakeNotifier) int {
	time.Sleep(50 * time.Millisecond)
	return f.count()
}

func TestReserveCountsWithoutNotifying(t *testing.T) {
	fn := &fakeNotifier{}
	m := NewManager(time.Second, "https://g", fn)
	h := m.Reserve("s1", 2, desc())
	v := m.PendingViews()
	if len(v) != 1 || v[0].ID != h.ID || v[0].SessionID != "s1" || v[0].Desc.Facts["branch"] != "x" {
		t.Fatalf("pending = %+v", v)
	}
	if n := settleNotifications(fn); n != 0 {
		t.Fatalf("Reserve notified %d times", n)
	}
	h.Announce()
	n := fn.last(t)
	if n.Kind != "approval" || n.ID != h.ID || n.Tier != 2 || !strings.HasPrefix(n.URL, "https://g/a/") || n.Summary != Summarize(desc()) {
		t.Fatalf("notification = %+v", n)
	}
	h.Announce()
	if c := settleNotifications(fn); c != 1 {
		t.Fatalf("Announce twice sent %d notifications", c)
	}
	if err := m.DecideSecret(secretOf(t, n, "https://g"), true, "page"); err != nil {
		t.Fatal(err)
	}
	if res := h.Wait(context.Background()); res.Outcome != Approved || res.Channel != "page" {
		t.Fatalf("res = %+v", res)
	}
}

func TestReserveCancelNeverNotifies(t *testing.T) {
	fn := &fakeNotifier{}
	m := NewManager(time.Second, "https://g", fn)
	h := m.Reserve("s1", 2, desc())
	h.Cancel()
	h.Announce()
	if n := settleNotifications(fn); n != 0 {
		t.Fatalf("canceled reservation notified %d times", n)
	}
	if len(m.PendingViews()) != 0 {
		t.Fatal("canceled reservation still pending")
	}
	if res := h.Wait(context.Background()); res.Outcome != Canceled {
		t.Fatalf("res = %+v", res)
	}
}

func TestAnnounceAfterDecideIsNoop(t *testing.T) {
	fn := &fakeNotifier{}
	m := NewManager(time.Second, "https://g", fn)
	h := m.Reserve("s1", 2, desc())
	if err := m.DecideID(h.ID, false, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	h.Announce()
	if n := settleNotifications(fn); n != 0 {
		t.Fatalf("decided reservation notified %d times", n)
	}
	if res := h.Wait(context.Background()); res.Outcome != Denied {
		t.Fatalf("res = %+v", res)
	}
}

func TestReserveStartsTTL(t *testing.T) {
	fn := &fakeNotifier{}
	clk := newFakeClock()
	m := NewManager(time.Minute, "https://g", fn)
	m.now = clk.Now
	h := m.Reserve("s1", 2, desc())
	clk.Advance(time.Minute)
	if len(m.PendingViews()) != 0 {
		t.Fatal("expired reservation still pending")
	}
	h.Announce()
	if n := settleNotifications(fn); n != 0 {
		t.Fatalf("expired reservation notified %d times", n)
	}
	if err := m.DecideID(h.ID, true, "admin-cli"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("decide after expiry: %v", err)
	}
	if res := h.Wait(context.Background()); res.Outcome != TimedOut {
		t.Fatalf("res = %+v", res)
	}
}

func TestCancelSessionCancelsOnlyThatSessionsPending(t *testing.T) {
	n := &fakeNotifier{}
	m := NewManager(time.Minute, "https://g", n)
	a1 := m.Create("sA", 2, desc())
	a2 := m.Reserve("sA", 2, desc())
	b := m.Create("sB", 2, desc())
	secretA := ""
	for deadline := time.Now().Add(5 * time.Second); secretA == ""; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no notification for the first approval")
		}
		n.mu.Lock()
		for _, x := range n.list {
			if x.ID == a1.ID {
				secretA = secretOf(t, x, "https://g")
			}
		}
		n.mu.Unlock()
	}
	if _, ok := m.LookupSecret(secretA); !ok {
		t.Fatal("approval not reachable before CancelSession")
	}
	// a1 has a waiter, a2 (reserved, never waited on) must not linger either.
	w1 := waitAsync(a1, context.Background())
	if got := m.CancelSession("sA"); got != 2 {
		t.Fatalf("CancelSession = %d, want 2", got)
	}
	if r := recvResult(t, w1); r.Outcome != Canceled || r.Channel != "session-revoked" {
		t.Fatalf("result = %+v, want Canceled via session-revoked", r)
	}
	if err := m.DecideID(a1.ID, true, "x"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("DecideID after CancelSession = %v", err)
	}
	if _, ok := m.LookupSecret(secretA); ok {
		t.Fatal("canceled approval still reachable by its secret")
	}
	views := m.PendingViews()
	if len(views) != 1 || views[0].ID != b.ID {
		t.Fatalf("pending = %+v, want only %s", views, b.ID)
	}
	m.mu.Lock()
	ids, secrets := len(m.byID), len(m.bySecret)
	m.mu.Unlock()
	if ids != 1 || secrets != 1 {
		t.Fatalf("canceled approvals still stored: %d ids, %d secrets", ids, secrets)
	}
	if got := m.CancelSession("sA"); got != 0 {
		t.Fatalf("second CancelSession = %d, want 0", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if r := a2.Wait(ctx); r.Outcome != Canceled || r.Channel != "session-revoked" {
		t.Fatalf("reserved approval = %+v, want Canceled via session-revoked", r)
	}
	if err := m.DecideID(b.ID, true, "x"); err != nil {
		t.Fatalf("other session's approval: %v", err)
	}
}

func TestReserveAfterCancelSessionIsCanceled(t *testing.T) {
	n := &fakeNotifier{}
	m := NewManager(time.Minute, "https://g", n)
	m.CancelSession("sA")
	h := m.Create("sA", 2, desc())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if r := h.Wait(ctx); r.Outcome != Canceled || r.Channel != "session-revoked" {
		t.Fatalf("result = %+v", r)
	}
	if v := m.PendingViews(); len(v) != 0 {
		t.Fatalf("pending = %+v", v)
	}
	if err := m.DecideID(h.ID, true, "x"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("DecideID = %v", err)
	}
	// Other sessions still work.
	other := m.Create("sB", 2, desc())
	if err := m.DecideID(other.ID, true, "x"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, x := range n.list {
		if x.ID == h.ID {
			t.Fatalf("revoked session's approval was announced: %+v", x)
		}
	}
}

type blockingNotifier struct {
	honorCtx bool
	started  chan struct{}
	release  chan struct{}
	ctxErr   chan error
}

func (b *blockingNotifier) Notify(ctx context.Context, _ Notification) error {
	b.started <- struct{}{}
	if b.honorCtx {
		<-ctx.Done()
		b.ctxErr <- ctx.Err()
		return ctx.Err()
	}
	<-b.release
	return nil
}

func TestCloseCancelsAndAwaitsNotifiers(t *testing.T) {
	b := &blockingNotifier{honorCtx: true, started: make(chan struct{}, 1), ctxErr: make(chan error, 1)}
	m := NewManager(time.Minute, "https://g", b)
	m.Create("s", 2, desc())
	<-b.started
	start := time.Now()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Close took %v", d)
	}
	select {
	case err := <-b.ctxErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("notifier ctx = %v", err)
		}
	default:
		t.Fatal("Close returned before the notifier finished")
	}
	h := m.Create("s", 2, desc()) // dropped, still decidable
	select {
	case <-b.started:
		t.Fatal("notified after Close")
	case <-time.After(50 * time.Millisecond):
	}
	if err := m.DecideID(h.ID, false, "x"); err != nil {
		t.Fatal(err)
	}
}

func TestCloseWaitIsBounded(t *testing.T) {
	prev := closeWait
	closeWait = 100 * time.Millisecond
	t.Cleanup(func() { closeWait = prev })
	b := &blockingNotifier{started: make(chan struct{}, 1), release: make(chan struct{})}
	m := NewManager(time.Minute, "https://g", b)
	m.Create("s", 2, desc())
	<-b.started
	err := m.Close()
	close(b.release)
	if err == nil || !strings.Contains(err.Error(), "still running") {
		t.Fatalf("Close = %v", err)
	}
}

// countingBlocker blocks every notification until release is closed and tracks
// how many run at once.
type countingBlocker struct {
	mu            sync.Mutex
	running, peak int
	calls         int
	release       chan struct{}
}

func (c *countingBlocker) Notify(context.Context, Notification) error {
	c.mu.Lock()
	c.calls++
	c.running++
	c.peak = max(c.peak, c.running)
	c.mu.Unlock()
	<-c.release
	c.mu.Lock()
	c.running--
	c.mu.Unlock()
	return nil
}

func (c *countingBlocker) snapshot() (calls, running, peak int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls, c.running, c.peak
}

func TestNotifierConcurrencyIsBounded(t *testing.T) {
	logs := captureSlog(t)
	c := &countingBlocker{release: make(chan struct{})}
	m := NewManager(time.Minute, "https://g", c)
	var handles []*Handle
	for i := range maxNotifyInFlight + 4 {
		handles = append(handles, m.Create(fmt.Sprint("s", i), 2, desc()))
	}
	waitFor(t, "8 notifiers running", func() bool { _, running, _ := c.snapshot(); return running == maxNotifyInFlight })
	time.Sleep(20 * time.Millisecond)
	if calls, _, peak := c.snapshot(); calls != maxNotifyInFlight || peak != maxNotifyInFlight {
		t.Fatalf("calls=%d peak=%d, want %d", calls, peak, maxNotifyInFlight)
	}
	if got := strings.Count(logs.String(), "approval notification dropped: too many in flight"); got != 4 {
		t.Fatalf("%d drops logged, want 4:\n%s", got, logs.String())
	}
	if strings.Contains(logs.String(), "/a/") {
		t.Fatalf("log names an approval URL:\n%s", logs.String())
	}
	if v := m.PendingViews(); len(v) != len(handles) {
		t.Fatalf("%d pending, want %d (dropped ones stay listed)", len(v), len(handles))
	}
	last := handles[len(handles)-1]
	if err := m.DecideID(last.ID, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if res := last.Wait(context.Background()); res.Outcome != Approved {
		t.Fatalf("dropped approval outcome = %v", res.Outcome)
	}
	close(c.release)
	waitFor(t, "notifiers done", func() bool { _, running, _ := c.snapshot(); return running == 0 })
	// Slots are released: a later approval is notified again.
	m.Create("later", 2, desc())
	waitFor(t, "a ninth call", func() bool { calls, _, _ := c.snapshot(); return calls == maxNotifyInFlight+1 })
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestReserveWithAPreallocatedID(t *testing.T) {
	m := NewManager(time.Minute, "https://g", nil)
	id := NewID()
	if len(id) != 12 || id == NewID() {
		t.Fatalf("id %q", id)
	}
	h := m.ReserveMeta("s1", 2, desc(), Meta{ID: id})
	if h.ID != id {
		t.Fatalf("handle id %q, want %q", h.ID, id)
	}
	if v, ok := m.LookupID(id); !ok || v.ID != id {
		t.Fatalf("lookup %+v %v", v, ok)
	}
}
