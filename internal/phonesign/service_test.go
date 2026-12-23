package phonesign

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/pgpsig"
)

type fakeActions struct {
	mu     sync.Mutex
	raised []actions.Request
	closed map[string]actions.Outcome
}

func (f *fakeActions) Raise(r actions.Request) (actions.Action, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.raised = append(f.raised, r)
	return actions.Action{ID: "act" + string(rune('0'+len(f.raised))), Kind: r.Kind}, true, nil
}

func (f *fakeActions) Close(id string, o actions.Outcome) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed == nil {
		f.closed = map[string]actions.Outcome{}
	}
	f.closed[id] = o
	return true
}

type fixture struct {
	s       *Service
	priv    ed25519.PrivateKey
	key     pgpsig.Key
	acts    *fakeActions
	mu      sync.Mutex
	records []audit.Record
	wakes   int
	verify  error
	timeout time.Duration
	now     time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f := &fixture{priv: priv, key: pgpsig.Key{Fingerprint: bytes.Repeat([]byte{0xAB}, 20), Public: pub}, acts: &fakeActions{}, now: time.Unix(1797545729, 0), timeout: 2 * time.Second}
	f.s = New(Options{
		Keys: func(_ context.Context, arg string) ([]pgpsig.Key, error) {
			if arg == "card" {
				return []pgpsig.Key{f.key}, nil
			}
			return nil, nil
		},
		Verify: func(context.Context, string, []byte) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.verify
		},
		Reachable: func() bool { return true },
		Wake: func() {
			f.mu.Lock()
			f.wakes++
			f.mu.Unlock()
		},
		Actions: f.acts,
		Audit: func(r audit.Record) {
			f.mu.Lock()
			f.records = append(f.records, r)
			f.mu.Unlock()
		},
		Timeout: func() time.Duration {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.timeout
		},
		Now: func() time.Time { return f.now },
	})
	return f
}

func (f *fixture) fpr() string { return strings.ToUpper(hex.EncodeToString(f.key.Fingerprint)) }

func (f *fixture) sign(t *testing.T, id string, p []byte) []byte {
	t.Helper()
	v, err := f.s.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	h, err := pgpsig.Hashed(f.key.Fingerprint, time.Unix(v.SignedAt, 0))
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.Sign(f.priv, pgpsig.Digest(p, h))
}

type outcome struct {
	res Result
	err error
}

func (f *fixture) start(call Call) <-chan outcome {
	ch := make(chan outcome, 1)
	go func() {
		r, err := f.s.Sign(context.Background(), call)
		ch <- outcome{r, err}
	}()
	return ch
}

func (f *fixture) waitPending(t *testing.T, idx int) View {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		ch := f.s.Changed()
		for _, it := range f.s.Pending() {
			v, err := f.s.Get(it.ID)
			if err == nil && v.Current != nil && v.Current.Index == idx {
				return v
			}
		}
		select {
		case <-ch:
		case <-deadline:
			t.Fatalf("no request waits for entry %d", idx)
		}
	}
}

func TestSingleCommitSignedOnThePhone(t *testing.T) {
	f := newFixture(t)
	p := payload(treeA, []string{parentA}, "", "subject\n")
	ch := f.start(Call{KeyArg: "card", Payload: p, Ctx: Context{Repo: "example/repo", Session: "s1", Host: "laptop"}})
	v := f.waitPending(t, 0)
	if v.Repo != "example/repo" || v.Start != 0 || len(v.Entries) != 1 || v.Entries[0].Tree != treeA || v.Accepted ||
		len(v.Keys) != 1 || v.Keys[0].Fingerprint != f.fpr() || !bytes.Equal(v.Current.Payload, p) || v.SignedAt != f.now.Unix() {
		t.Fatalf("view %+v", v)
	}
	sig := f.sign(t, v.ID, p)
	if err := f.s.Submit(context.Background(), Answer{ID: v.ID, Device: "phone", Index: 0, Key: f.fpr(), Signature: sig, Counter: 7}); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("unconfirmed first signature: err = %v", err)
	}
	if err := f.s.Submit(context.Background(), Answer{ID: v.ID, Device: "phone", Confirmed: true, Index: 1, Key: f.fpr(), Signature: sig}); !errors.Is(err, ErrNotCurrent) {
		t.Fatalf("other index: err = %v", err)
	}
	if err := f.s.Submit(context.Background(), Answer{ID: v.ID, Device: "phone", Confirmed: true, Index: 0, Key: "CD" + f.fpr()[2:], Signature: sig}); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("other key: err = %v", err)
	}
	if err := f.s.Submit(context.Background(), Answer{ID: v.ID, Device: "phone", Confirmed: true, Index: 0, Key: f.fpr(), Signature: sig, Counter: 7}); err != nil {
		t.Fatal(err)
	}
	out := <-ch
	if out.err != nil {
		t.Fatal(out.err)
	}
	h, _ := pgpsig.Hashed(f.key.Fingerprint, f.now)
	want, _ := pgpsig.Assemble(f.key, h, p, sig)
	if out.res.Armor != want || out.res.Status != pgpsig.StatusLine(f.key.Fingerprint, f.now) || out.res.Device != "phone" {
		t.Fatalf("result %+v", out.res)
	}
	if len(f.s.Pending()) != 0 {
		t.Fatal("request still pending")
	}
	if len(f.acts.raised) != 1 || f.acts.raised[0].Kind != actions.PhoneSign || f.acts.closed["act1"] != actions.Done {
		t.Fatalf("actions raised %+v closed %+v", f.acts.raised, f.acts.closed)
	}
	last := f.records[len(f.records)-1]
	if last.Tool != "phone_sign" || last.Decision != "signed" || last.Channel != "device:phone" || last.Facts["card_counter"] != "7" || last.Facts["request_id"] != v.ID {
		t.Fatalf("audit %+v", last)
	}
	if f.wakes == 0 {
		t.Fatal("no wake-up")
	}
}

func TestNotApplicable(t *testing.T) {
	f := newFixture(t)
	if _, err := f.s.Sign(context.Background(), Call{KeyArg: "soft", Payload: payload(treeA, nil, "", "m\n")}); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("soft key: err = %v", err)
	}
	f.s.o.Reachable = func() bool { return false }
	if _, err := f.s.Sign(context.Background(), Call{KeyArg: "card", Payload: payload(treeA, nil, "", "m\n")}); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("no device: err = %v", err)
	}
}

func TestRefusesPayloadsTheAppCannotShow(t *testing.T) {
	f := newFixture(t)
	if _, err := f.s.Sign(context.Background(), Call{KeyArg: "card", Payload: []byte("not a commit")}); !errors.Is(err, ErrBadCommit) {
		t.Fatalf("garbage: err = %v", err)
	}
	big := payload(treeA, nil, "", strings.Repeat("x", MaxPayload))
	if _, err := f.s.Sign(context.Background(), Call{KeyArg: "card", Payload: big}); err == nil || errors.Is(err, ErrNotApplicable) {
		t.Fatalf("oversized: err = %v", err)
	}
}

func TestBadSignatureFailsTheCall(t *testing.T) {
	f := newFixture(t)
	p := payload(treeA, nil, "", "m\n")
	ch := f.start(Call{KeyArg: "card", Payload: p})
	v := f.waitPending(t, 0)
	sig := f.sign(t, v.ID, p)
	sig[0] ^= 1
	if err := f.s.Submit(context.Background(), Answer{ID: v.ID, Device: "phone", Confirmed: true, Key: f.fpr(), Signature: sig}); !errors.Is(err, pgpsig.ErrBadSignature) {
		t.Fatalf("submit: err = %v", err)
	}
	if out := <-ch; !errors.Is(out.err, pgpsig.ErrBadSignature) {
		t.Fatalf("sign: err = %v", out.err)
	}
	if last := f.records[len(f.records)-1]; last.Decision != "invalid" {
		t.Fatalf("audit %+v", last)
	}
}

func TestFinalGPGCheckFailureFailsTheCall(t *testing.T) {
	f := newFixture(t)
	f.verify = errors.New("gpg says no")
	p := payload(treeA, nil, "", "m\n")
	ch := f.start(Call{KeyArg: "card", Payload: p})
	v := f.waitPending(t, 0)
	if err := f.s.Submit(context.Background(), Answer{ID: v.ID, Device: "phone", Confirmed: true, Key: f.fpr(), Signature: f.sign(t, v.ID, p)}); err == nil {
		t.Fatal("submit accepted")
	}
	if out := <-ch; out.err == nil {
		t.Fatal("sign succeeded")
	}
}

func TestRefuseAndTimeout(t *testing.T) {
	f := newFixture(t)
	p := payload(treeA, nil, "", "m\n")
	ch := f.start(Call{KeyArg: "card", Payload: p})
	v := f.waitPending(t, 0)
	if err := f.s.Refuse(v.ID, "phone", "not mine"); err != nil {
		t.Fatal(err)
	}
	if out := <-ch; !errors.Is(out.err, ErrRefused) {
		t.Fatalf("refused: err = %v", out.err)
	}
	if f.acts.closed["act1"] != actions.Canceled {
		t.Fatalf("closed %+v", f.acts.closed)
	}

	f.mu.Lock()
	f.timeout = 50 * time.Millisecond
	f.mu.Unlock()
	if _, err := f.s.Sign(context.Background(), Call{KeyArg: "card", Payload: p}); !errors.Is(err, ErrTimeout) {
		t.Fatalf("timeout: err = %v", err)
	}
	if f.acts.closed["act2"] != actions.Expired || len(f.s.Pending()) != 0 {
		t.Fatalf("closed %+v pending %d", f.acts.closed, len(f.s.Pending()))
	}
}

func TestOpenRequestLimit(t *testing.T) {
	f := newFixture(t)
	for i := range MaxOpen {
		f.start(Call{KeyArg: "card", Payload: payload(treeA, nil, "", string(rune('a'+i))+"\n")})
	}
	deadline := time.After(2 * time.Second)
	for {
		ch := f.s.Changed()
		if len(f.s.Pending()) >= MaxOpen {
			break
		}
		select {
		case <-ch:
		case <-deadline:
			t.Fatal("requests did not open")
		}
	}
	if _, err := f.s.Sign(context.Background(), Call{KeyArg: "card", Payload: payload(treeA, nil, "", "z\n")}); !errors.Is(err, ErrTooMany) {
		t.Fatalf("err = %v", err)
	}
}

func chain(t *testing.T) ([]Entry, func(i int, parent string) []byte) {
	t.Helper()
	zero, one := 0, 1
	entries := []Entry{
		{Tree: treeA, Parents: []Parent{{SHA: parentA}}, Author: author, Message: "one\n"},
		{Tree: treeA, Parents: []Parent{{Entry: &zero}}, Author: author, Message: "two\n"},
		{Tree: treeA, Parents: []Parent{{Entry: &one}}, Author: author, Message: "three\n"},
	}
	return entries, func(i int, parent string) []byte {
		return payload(treeA, []string{parent}, "", entries[i].Message)
	}
}

func TestBatchSignsChainAfterOneConfirmation(t *testing.T) {
	f := newFixture(t)
	entries, mk := chain(t)
	b, err := f.s.NewBatch(context.Background(), Context{Repo: "example/repo"}, entries)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	parent := parentA
	var id string
	for i := range entries {
		p := mk(i, parent)
		ch := f.start(Call{KeyArg: "card", Payload: p, Batch: b, Index: i})
		v := f.waitPending(t, i)
		if i == 0 {
			id = v.ID
			if len(v.Entries) != 3 || v.Start != 0 {
				t.Fatalf("view %+v", v)
			}
		} else if v.ID != id || !v.Accepted {
			t.Fatalf("entry %d: view %+v", i, v)
		}
		if i == 1 {
			if err := f.s.Submit(context.Background(), Answer{ID: v.ID, Device: "tablet", Index: i, Key: f.fpr(), Signature: f.sign(t, v.ID, p)}); !errors.Is(err, ErrOtherDevice) {
				t.Fatalf("other device: err = %v", err)
			}
		}
		if err := f.s.Submit(context.Background(), Answer{ID: v.ID, Device: "phone", Confirmed: i == 0, Index: i, Key: f.fpr(), Signature: f.sign(t, v.ID, p)}); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		out := <-ch
		if out.err != nil {
			t.Fatalf("entry %d: %v", i, out.err)
		}
		obj, _ := pgpsig.SignedCommit(p, out.res.Armor)
		parent = pgpsig.CommitID(obj)
		b.Done(i, parent)
	}
	if len(f.s.Pending()) != 0 || len(f.acts.raised) != 1 || f.acts.closed["act1"] != actions.Done {
		t.Fatalf("pending %d raised %d closed %+v", len(f.s.Pending()), len(f.acts.raised), f.acts.closed)
	}
}

func TestBatchRefusesPayloadOffTheConfirmedList(t *testing.T) {
	f := newFixture(t)
	entries, mk := chain(t)
	b, _ := f.s.NewBatch(context.Background(), Context{}, entries)
	defer b.Close()
	if _, err := f.s.Sign(context.Background(), Call{KeyArg: "card", Payload: mk(1, parentA), Batch: b, Index: 0}); err == nil || errors.Is(err, ErrNotApplicable) {
		t.Fatalf("other message: err = %v", err)
	}
	if _, err := f.s.Sign(context.Background(), Call{KeyArg: "card", Payload: mk(1, parentB), Batch: b, Index: 1}); err == nil {
		t.Fatal("entry whose parent entry is unsigned accepted")
	}
}

func TestBatchStartingAfterGPGSignedEntries(t *testing.T) {
	f := newFixture(t)
	entries, mk := chain(t)
	b, _ := f.s.NewBatch(context.Background(), Context{}, entries)
	defer b.Close()
	b.Done(0, parentB)
	p := mk(1, parentB)
	ch := f.start(Call{KeyArg: "card", Payload: p, Batch: b, Index: 1})
	v := f.waitPending(t, 1)
	if v.Start != 1 || len(v.Entries) != 2 || v.Entries[0].Parents[0].SHA != parentB || v.Entries[0].Parents[0].Entry != nil || *v.Entries[1].Parents[0].Entry != 1 {
		t.Fatalf("view %+v", v)
	}
	if err := f.s.Submit(context.Background(), Answer{ID: v.ID, Device: "phone", Confirmed: true, Index: 1, Key: f.fpr(), Signature: f.sign(t, v.ID, p)}); err != nil {
		t.Fatal(err)
	}
	if out := <-ch; out.err != nil {
		t.Fatal(out.err)
	}
}

func TestBatchCloseEndsTheRequest(t *testing.T) {
	f := newFixture(t)
	entries, mk := chain(t)
	b, _ := f.s.NewBatch(context.Background(), Context{}, entries)
	p := mk(0, parentA)
	ch := f.start(Call{KeyArg: "card", Payload: p, Batch: b, Index: 0})
	v := f.waitPending(t, 0)
	if err := f.s.Submit(context.Background(), Answer{ID: v.ID, Device: "phone", Confirmed: true, Index: 0, Key: f.fpr(), Signature: f.sign(t, v.ID, p)}); err != nil {
		t.Fatal(err)
	}
	<-ch
	if len(f.s.Pending()) != 1 {
		t.Fatal("batch request closed before the batch ended")
	}
	b.Close()
	if len(f.s.Pending()) != 0 || f.acts.closed["act1"] != actions.Done {
		t.Fatalf("pending %d closed %+v", len(f.s.Pending()), f.acts.closed)
	}
}

func TestNewBatchValidation(t *testing.T) {
	f := newFixture(t)
	self, later := 0, 1
	for name, entries := range map[string][]Entry{
		"empty":      nil,
		"self ref":   {{Tree: treeA, Parents: []Parent{{Entry: &self}}, Author: author, Message: "m"}},
		"later ref":  {{Tree: treeA, Parents: []Parent{{Entry: &later}}, Author: author, Message: "m"}, {Tree: treeA, Author: author, Message: "m"}},
		"bad tree":   {{Tree: "x", Author: author, Message: "m"}},
		"bad parent": {{Tree: treeA, Parents: []Parent{{SHA: "x"}}, Author: author, Message: "m"}},
		"both kinds": {{Tree: treeA, Parents: []Parent{{SHA: parentA, Entry: &self}}, Author: author, Message: "m"}},
		"no author":  {{Tree: treeA, Message: "m"}},
	} {
		if _, err := f.s.NewBatch(context.Background(), Context{}, entries); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	many := make([]Entry, MaxBatch+1)
	for i := range many {
		many[i] = Entry{Tree: treeA, Author: author, Message: "m"}
	}
	if _, err := f.s.NewBatch(context.Background(), Context{}, many); err == nil {
		t.Error("oversized batch accepted")
	}
}

func TestDeviceRevokedCancelsItsRequests(t *testing.T) {
	f := newFixture(t)
	entries, mk := chain(t)
	b, _ := f.s.NewBatch(context.Background(), Context{}, entries)
	defer b.Close()
	p := mk(0, parentA)
	ch := f.start(Call{KeyArg: "card", Payload: p, Batch: b, Index: 0})
	v := f.waitPending(t, 0)
	if err := f.s.Submit(context.Background(), Answer{ID: v.ID, Device: "phone", Confirmed: true, Index: 0, Key: f.fpr(), Signature: f.sign(t, v.ID, p)}); err != nil {
		t.Fatal(err)
	}
	obj, _ := pgpsig.SignedCommit(p, (<-ch).res.Armor)
	b.Done(0, pgpsig.CommitID(obj))
	ch = f.start(Call{KeyArg: "card", Payload: mk(1, pgpsig.CommitID(obj)), Batch: b, Index: 1})
	f.waitPending(t, 1)
	f.s.DeviceRevoked("phone")
	if out := <-ch; !errors.Is(out.err, ErrRevoked) {
		t.Fatalf("err = %v", out.err)
	}
	if len(f.s.Pending()) != 0 {
		t.Fatal("request of a revoked device still pending")
	}
}

type diffRecorder struct {
	mu    sync.Mutex
	calls [][2]string
	files int
	err   error
}

func (d *diffRecorder) changesOf(_ context.Context, from, to string) (Changes, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, [2]string{from, to})
	if d.err != nil {
		return Changes{}, d.err
	}
	c := Changes{FileCount: d.files}
	for i := range d.files {
		c.Files = append(c.Files, FileChange{Path: "f" + strconv.Itoa(i), Added: 1})
		c.Added++
	}
	return c, nil
}

func TestSingleCommitShowsItsChangedFiles(t *testing.T) {
	f := newFixture(t)
	d := &diffRecorder{files: MaxFiles + 5}
	p := payload(treeA, []string{parentA, parentB}, "", "merge\n")
	ch := f.start(Call{KeyArg: "card", Payload: p, Ctx: Context{ChangesOf: d.changesOf}})
	v := f.waitPending(t, 0)
	c := v.Entries[0].Changes
	if c == nil || len(c.Files) != MaxFiles || c.FileCount != MaxFiles+5 || c.Added != MaxFiles+5 {
		t.Fatalf("changes %+v", c)
	}
	if want := [][2]string{{parentA, treeA}}; !slices.Equal(d.calls, want) {
		t.Fatalf("diffs %v, want %v", d.calls, want)
	}
	if err := f.s.Refuse(v.ID, "phone", ""); err != nil {
		t.Fatal(err)
	}
	<-ch
}

func TestRootCommitAndEmptyChanges(t *testing.T) {
	f := newFixture(t)
	d := &diffRecorder{}
	ch := f.start(Call{KeyArg: "card", Payload: payload(treeA, nil, "", "root\n"), Ctx: Context{ChangesOf: d.changesOf}})
	v := f.waitPending(t, 0)
	if c := v.Entries[0].Changes; c == nil || c.Files == nil || c.FileCount != 0 {
		t.Fatalf("changes %+v", c)
	}
	if want := [][2]string{{"", treeA}}; !slices.Equal(d.calls, want) {
		t.Fatalf("diffs %v, want %v", d.calls, want)
	}
	if err := f.s.Refuse(v.ID, "phone", ""); err != nil {
		t.Fatal(err)
	}
	<-ch
}

func TestChangesFailureFailsTheSignature(t *testing.T) {
	f := newFixture(t)
	d := &diffRecorder{err: errors.New("boom")}
	if _, err := f.s.Sign(context.Background(), Call{KeyArg: "card", Payload: payload(treeA, []string{parentA}, "", "m\n"), Ctx: Context{ChangesOf: d.changesOf}}); err == nil || !strings.Contains(err.Error(), "changed files") {
		t.Fatalf("err = %v", err)
	}
	if len(f.s.Pending()) != 0 {
		t.Fatal("request created without its changes")
	}
	entries, _ := chain(t)
	if _, err := f.s.NewBatch(context.Background(), Context{ChangesOf: d.changesOf}, entries); err == nil {
		t.Fatal("batch created without its changes")
	}
}

func TestBatchEntriesShowTheirChangedFiles(t *testing.T) {
	f := newFixture(t)
	d := &diffRecorder{files: 1}
	entries, mk := chain(t)
	entries[1].Tree = treeB
	b, err := f.s.NewBatch(context.Background(), Context{ChangesOf: d.changesOf}, entries)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if want := [][2]string{{parentA, treeA}, {treeA, treeB}, {treeB, treeA}}; !slices.Equal(d.calls, want) {
		t.Fatalf("diffs %v, want %v", d.calls, want)
	}
	ch := f.start(Call{KeyArg: "card", Payload: mk(0, parentA), Batch: b, Index: 0})
	v := f.waitPending(t, 0)
	for i, e := range v.Entries {
		if e.Changes == nil || e.Changes.FileCount != 1 || e.Changes.Files[0].Path != "f0" {
			t.Fatalf("entry %d changes %+v", i, e.Changes)
		}
	}
	if entries[0].Changes != nil {
		t.Fatal("NewBatch changed the caller's entries")
	}
	if err := f.s.Refuse(v.ID, "phone", ""); err != nil {
		t.Fatal(err)
	}
	<-ch
}

func TestTagSignedOnThePhone(t *testing.T) {
	f := newFixture(t)
	p := tagPayload(parentA, "commit", "v1.0", taggerr, "release\n")
	ch := f.start(Call{KeyArg: "card", Payload: p, Ctx: Context{Repo: "example/repo", Session: "s1", Host: "laptop"}})
	v := f.waitPending(t, 0)
	if len(v.Entries) != 1 || v.Entries[0].Kind != KindTag || v.Entries[0].Tag != "v1.0" || v.Entries[0].Object != parentA || v.Entries[0].Changes != nil || !bytes.Equal(v.Current.Payload, p) {
		t.Fatalf("view %+v", v)
	}
	sig := f.sign(t, v.ID, p)
	if err := f.s.Submit(context.Background(), Answer{ID: v.ID, Device: "phone", Confirmed: true, Index: 0, Key: f.fpr(), Signature: sig, Counter: 1}); err != nil {
		t.Fatal(err)
	}
	if out := <-ch; out.err != nil || out.res.Armor == "" {
		t.Fatalf("result %+v err %v", out.res, out.err)
	}
}

func TestATagDescribesAndNeverJoinsABatch(t *testing.T) {
	f := newFixture(t)
	p := tagPayload(parentA, "commit", "v1.0", taggerr, "release\n")
	d, err := f.s.Describe(context.Background(), Call{KeyArg: "card", Payload: p, Ctx: Context{Repo: "example/repo"}})
	if err != nil || len(d.Entries) != 1 || d.Entries[0].Kind != KindTag || d.Entries[0].Changes != nil {
		t.Fatalf("describe %+v, %v", d, err)
	}
	entries, _ := chain(t)
	b, err := f.s.NewBatch(context.Background(), Context{Repo: "example/repo"}, entries)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Sign(context.Background(), Call{KeyArg: "card", Payload: p, Batch: b, Index: 0}); err == nil {
		t.Fatal("a tag was signed inside a batch")
	}
}

func TestAnAbsoluteUglyDirectoryGetsAValidActionName(t *testing.T) {
	f := newFixture(t)
	dir := "/home/u/work/my repo (old)"
	ch := f.start(Call{KeyArg: "card", Payload: payload(treeA, nil, "", "m\n"), Ctx: Context{Repo: dir}})
	v := f.waitPending(t, 0)
	if v.Repo != dir || f.acts.raised[0].Name != "my-repo--old-" {
		t.Fatalf("repo %q action name %q", v.Repo, f.acts.raised[0].Name)
	}
	f.s.Stop()
	<-ch
}

func TestARaisedRequestIsAuditedWithItsKindCallerAndDirectory(t *testing.T) {
	for kind, p := range map[string][]byte{"commit": payload(treeA, nil, "", "m\n"), "tag": tagPayload(parentA, "commit", "v1.0", taggerr, "m\n")} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			ch := f.start(Call{KeyArg: "card", Payload: p, Ctx: Context{Repo: "example/repo", Session: "aoe session abc"}})
			v := f.waitPending(t, 0)
			f.mu.Lock()
			records := slices.Clone(f.records)
			f.mu.Unlock()
			if len(records) != 1 || records[0].Decision != "requested" || records[0].Tool != auditTool ||
				records[0].Facts["request_id"] != v.ID || records[0].Facts["kind"] != kind ||
				records[0].Facts["repo"] != "example/repo" || records[0].Facts["caller"] != "aoe session abc" {
				t.Fatalf("records %+v", records)
			}
			f.s.Stop()
			<-ch
		})
	}
}

func TestANotApplicableSignatureSaysWhy(t *testing.T) {
	f := newFixture(t)
	f.s.o.Reachable = func() bool { return false }
	_, err := f.s.Sign(context.Background(), Call{KeyArg: "card", Payload: payload(treeA, nil, "", "m\n")})
	if !errors.Is(err, ErrNotApplicable) || !strings.Contains(err.Error(), "no device can take it") {
		t.Fatalf("%v", err)
	}
	f.s.o.Reachable = func() bool { return true }
	_, err = f.s.Sign(context.Background(), Call{KeyArg: "soft", Payload: payload(treeA, nil, "", "m\n")})
	if !errors.Is(err, ErrNotApplicable) || !strings.Contains(err.Error(), "not one of signing.card_keys") {
		t.Fatalf("%v", err)
	}
}
