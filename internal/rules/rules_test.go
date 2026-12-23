package rules

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const cfgYAML = `
version: 2
default: deny
mcp_default: 2
listen: {mcp: "127.0.0.1:1", approval: "127.0.0.1:2", admin_socket: /tmp/gk/a.sock}
approval: {base_url: "http://127.0.0.1:2"}
audit_path: /tmp/gk/audit.jsonl
sessions_path: /tmp/gk/sessions.json
rules:
  - name: push asks
    tier: 2
    match:
      tools:
        git_push: {}
`

type env struct {
	s         *Service
	cfg       *policy.Config
	store     *session.Store
	mgr       *approval.Manager
	sess      session.Session
	audit     string
	published int
	now       time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(p, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	store, err := session.Open(filepath.Join(dir, "s", "gk.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	al, err := audit.Open(filepath.Join(dir, "a", "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	m := approval.NewManager(time.Minute, "http://x", nil)
	t.Cleanup(func() { _ = m.Close() })
	sess, _, err := store.Register("aoe:0123456789abcdef", "", []session.PathPair{{Container: "/w", Host: "/h"}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{cfg: cfg, store: store, mgr: m, sess: sess, audit: filepath.Join(dir, "a", "audit.jsonl"), now: time.Now()}
	e.s = &Service{Store: store, Approvals: m, Audit: al, Config: func() *policy.Config { return cfg }, Changed: func() { e.published++ }, Now: func() time.Time { return e.now }}
	return e
}

func (e *env) action(branch string) policy.Action {
	return policy.Action{
		Tool: "git_push", SessionID: e.sess.ID, SessionLabel: e.sess.Label,
		Args: map[string]string{"branch": branch, "force": "false"},
		Facts: func(n string) (string, bool) {
			v, ok := map[string]string{"repo": "github.com/me/app", "owner": "me", "host": "github.com", "protected": "false"}[n]
			return v, ok
		},
	}
}

func (e *env) pending(t *testing.T, branch string) *approval.Handle {
	t.Helper()
	a := e.action(branch)
	offer := e.s.NewOffer(e.cfg, e.sess, a, e.cfg.Evaluate(a))
	h := e.mgr.ReserveMeta(e.sess.ID, 2, approval.Desc{Tool: "git_push", Facts: map[string]string{"branch": branch}}, approval.Meta{Remember: offer, SessionLabel: e.sess.Label})
	return h
}

func (e *env) eval(branch string) policy.Decision {
	return e.s.Apply(e.cfg).Evaluate(e.action(branch))
}

func (e *env) log(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(e.audit)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func wait(t *testing.T, h *approval.Handle) approval.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return h.Wait(ctx)
}

func TestDecideRemembersAndApproves(t *testing.T) {
	e := newEnv(t)
	h := e.pending(t, "feat/x")
	offer, _, ok := e.s.Offer(h.ID)
	if !ok {
		t.Fatal("no offer")
	}
	c := policy.Choice{Effect: policy.EffectAllow}
	preview, err := e.s.Preview(h.ID, c)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.s.Decide(h.ID, offer.Hash(), c, "web:laptop")
	if err != nil {
		t.Fatal(err)
	}
	if res := wait(t, h); res.Outcome != approval.Approved || res.Channel != "web:laptop" {
		t.Fatalf("%+v", res)
	}
	if r.Text != preview.Text || r.ID == "" || e.published != 1 {
		t.Fatalf("rule %+v, preview %q, published %d", r, preview.Text, e.published)
	}
	if d := e.eval("feat/x"); d.Tier != policy.Tier1 || d.Remembered != r.ID {
		t.Fatalf("%+v", d)
	}
	if !strings.Contains(e.log(t), `"decision":"rule-created"`) {
		t.Fatal("not audited")
	}
	e.s.Used(r.ID)
	list, err := e.s.List()
	if err != nil || len(list) != 1 || list[0].Uses != 1 || list[0].Inactive != "" {
		t.Fatalf("%+v %v", list, err)
	}
	if _, err := e.s.Decide(h.ID, offer.Hash(), c, "web:laptop"); !errors.Is(err, approval.ErrNotPending) {
		t.Fatalf("second decide: %v", err)
	}
}

func TestDecideDenyAndStaleOffer(t *testing.T) {
	e := newEnv(t)
	h := e.pending(t, "feat/x")
	offer, _, _ := e.s.Offer(h.ID)
	c := policy.Choice{Effect: policy.EffectDeny, Reason: "no\nnever\u202e"}
	if _, err := e.s.Decide(h.ID, "0000", c, "device:p"); !errors.Is(err, ErrOfferChanged) {
		t.Fatalf("stale offer: %v", err)
	}
	r, err := e.s.Decide(h.ID, offer.Hash(), c, "device:p")
	if err != nil {
		t.Fatal(err)
	}
	res := wait(t, h)
	if res.Outcome != approval.Denied || res.Reason != "no never" || r.Reason != "no never" {
		t.Fatalf("%+v %q", res, r.Reason)
	}
	if d := e.eval("feat/x"); d.Tier != policy.Deny {
		t.Fatalf("%+v", d)
	}
}

func TestNothingIsDecidedWhenTheRuleCannotBeStored(t *testing.T) {
	e := newEnv(t)
	h := e.pending(t, "feat/x")
	offer, _, _ := e.s.Offer(h.ID)
	_ = e.store.Close()
	if _, err := e.s.Decide(h.ID, offer.Hash(), policy.Choice{Effect: policy.EffectAllow}, "web:x"); err == nil {
		t.Fatal("stored")
	}
	if _, ok := e.mgr.LookupID(h.ID); !ok {
		t.Fatal("decided although the rule was not stored")
	}
}

func TestDeleteShortenAndPrune(t *testing.T) {
	e := newEnv(t)
	remember := func(branch string, c policy.Choice) policy.Remembered {
		t.Helper()
		h := e.pending(t, branch)
		offer, _, _ := e.s.Offer(h.ID)
		r, err := e.s.Decide(h.ID, offer.Hash(), c, "web:x")
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	allow := remember("a", policy.Choice{Effect: policy.EffectAllow})
	deny := remember("b", policy.Choice{Effect: policy.EffectDeny, Until: "forever"})
	hour := remember("c", policy.Choice{Effect: policy.EffectAllow, Until: "hour"})

	if err := e.s.Delete(deny.ID, "admin", false); !errors.Is(err, ErrNeedsConfirmation) {
		t.Fatalf("deleting a deny unconfirmed: %v", err)
	}
	if err := e.s.Shorten(hour.ID, e.now.Add(2*time.Hour), "web:x"); !errors.Is(err, ErrNotShorter) {
		t.Fatalf("widening: %v", err)
	}
	if err := e.s.Shorten(deny.ID, e.now.Add(time.Hour), "web:x"); !errors.Is(err, ErrNeedsConfirmation) {
		t.Fatalf("shortening a deny widens: %v", err)
	}
	if err := e.s.Shorten(hour.ID, e.now.Add(time.Minute), "web:x"); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(2 * time.Minute)
	e.s.Prune()
	list, _ := e.s.List()
	if len(list) != 2 {
		t.Fatalf("expired rule kept: %d", len(list))
	}
	if _, err := e.store.Revoke(e.sess.ID); err != nil {
		t.Fatal(err)
	}
	e.s.Prune()
	list, _ = e.s.List()
	if len(list) != 1 || list[0].ID != deny.ID {
		t.Fatalf("session-bound rule %s kept: %+v", allow.ID, list)
	}
	if err := e.s.Delete(deny.ID, "web:x", true); err != nil {
		t.Fatal(err)
	}
	log := e.log(t)
	for _, want := range []string{"rule-expired", "rule-deleted", "rule-shortened"} {
		if !strings.Contains(log, want) {
			t.Errorf("no %s record", want)
		}
	}
}

func TestOfferNamesTheGitHubServerWithoutSecrets(t *testing.T) {
	e := newEnv(t)
	def := []byte(`{"type":"http","url":"https://user:pw@gh.example.com/mcp?token=s3cret","headers":{"Authorization":"Bearer s3cret"}}`)
	if err := e.store.SetUpstreams(e.sess.ID, map[string]session.StoredUpstream{"github": {Name: "github", Definition: def, Hash: "h1"}}); err != nil {
		t.Fatal(err)
	}
	a := e.action("feat/x")
	o := e.s.NewOffer(e.cfg, e.sess, a, e.cfg.Evaluate(a))
	var buf bytes.Buffer
	for _, g := range o.Groups {
		for _, opt := range g.Options {
			buf.WriteString(opt.ID + " " + opt.Label + "\n")
		}
	}
	if !strings.Contains(buf.String(), "https://gh.example.com/mcp") || strings.Contains(buf.String(), "s3cret") || strings.Contains(buf.String(), "pw@") {
		t.Fatal(buf.String())
	}
}

func TestUnreadableStoreKeepsTheLastRules(t *testing.T) {
	e := newEnv(t)
	h := e.pending(t, "feat/x")
	o, _, ok := e.s.Offer(h.ID)
	if !ok {
		t.Fatal("no offer")
	}
	if _, err := e.s.Decide(h.ID, o.Hash(), policy.Choice{Effect: policy.EffectDeny}, "web:k"); err != nil {
		t.Fatal(err)
	}
	if d := e.s.Apply(e.cfg).Evaluate(e.action("feat/x")); d.Tier != policy.Deny {
		t.Fatalf("tier %s", d.Tier)
	}
	_ = e.store.Close()
	if d := e.s.Apply(e.cfg).Evaluate(e.action("feat/x")); d.Tier != policy.Deny {
		t.Fatalf("the deny was dropped: tier %s", d.Tier)
	}
}
