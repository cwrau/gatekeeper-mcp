package devices

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/rules"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

type rememberHarness struct {
	*harness
	m       *approval.Manager
	svc     *rules.Service
	sess    session.Session
	plain   *device
	confirm *device
}

func newRememberHarness(t *testing.T) *rememberHarness {
	t.Helper()
	m := approval.NewManager(time.Minute, "https://gate.example.com", nil)
	t.Cleanup(func() { _ = m.Close() })
	svc := &rules.Service{Config: func() *policy.Config { return nil }}
	h := newHarnessWith(t, func(o *Options) { o.Approvals, o.Rules = m, svc })
	al, err := audit.Open(filepath.Join(t.TempDir(), "a", "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	svc.Store, svc.Approvals, svc.Audit = h.store, m, al
	sess, _, err := h.store.Register("aoe:0123456789abcdef", "", []session.PathPair{{Container: "/w", Host: "/h"}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	plain, ck := h.enrollConfirm("phone")
	return &rememberHarness{harness: h, m: m, svc: svc, sess: sess, plain: plain, confirm: &device{name: "phone", key: ck, h: h}}
}

func (h *rememberHarness) pending() (*approval.Handle, approval.Desc) {
	a := policy.Action{
		Tool: "git_push", SessionID: h.sess.ID, SessionLabel: h.sess.Label, Args: map[string]string{"branch": "feat/x", "force": "false"},
		Facts: func(n string) (string, bool) {
			v, ok := map[string]string{"repo": "github.com/me/app", "owner": "me", "host": "github.com", "protected": "false"}[n]
			return v, ok
		},
	}
	o := h.svc.NewOffer(&policy.Config{}, h.sess, a, policy.Decision{Tier: policy.Tier2, Rememberable: true, AskedBy: "default"})
	desc := approval.Desc{Tool: "git_push", Facts: map[string]string{"branch": "feat/x"}}
	hd := h.m.ReserveMeta(h.sess.ID, 2, desc, approval.Meta{Remember: o, SessionLabel: h.sess.Label})
	hd.Announce()
	return hd, desc
}

func (h *rememberHarness) offer(t *testing.T) *OfferItem {
	t.Helper()
	q := queueOf(t, h.plain, "/device/v1/queue")
	if len(q.Approvals) != 1 || q.Approvals[0].Remember == nil {
		t.Fatalf("queue %+v", q.Approvals)
	}
	return q.Approvals[0].Remember
}

func defaults(o *OfferItem, effect string) policy.Choice {
	c := policy.Choice{Effect: effect}
	for _, g := range o.Groups {
		switch g.ID {
		case "who":
			c.Who = g.Default
		case "covers":
			c.Covers = g.Default
		case "match":
			c.Match = g.Default
		case "where":
			c.Where = g.Default
		case "until":
			c.Until = g.Default
		case "then":
			if effect == policy.EffectAllow {
				c.Then = g.Default
			}
		}
	}
	return c
}

func (h *rememberHarness) stored(t *testing.T) []rules.Entry {
	t.Helper()
	l, err := h.svc.List()
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestPreviewNamesTheRuleWithoutCreatingIt(t *testing.T) {
	h := newRememberHarness(t)
	hd, _ := h.pending()
	o := h.offer(t)
	if len(o.Hash) != 64 || !o.Allow {
		t.Fatalf("offer %+v", o)
	}
	r := h.plain.call(http.MethodPost, "/device/v1/approvals/"+hd.ID+"/preview", RememberRequest{Offer: o.Hash, Choice: defaults(o, "allow")})
	var p PreviewResponse
	if r.status != http.StatusOK || json.Unmarshal(r.body, &p) != nil || !strings.HasPrefix(p.Text, "Allow") || p.Broad {
		t.Fatalf("preview %d %s", r.status, r.body)
	}
	if len(h.stored(t)) != 0 {
		t.Fatal("a preview stored a rule")
	}
	if _, ok := h.m.LookupID(hd.ID); !ok {
		t.Fatal("a preview settled the approval")
	}
	bad := defaults(o, "allow")
	bad.Who = "everyone"
	if r := h.plain.call(http.MethodPost, "/device/v1/approvals/"+hd.ID+"/preview", RememberRequest{Offer: o.Hash, Choice: bad}); r.status != http.StatusBadRequest {
		t.Fatalf("unoffered choice: %d %s", r.status, r.body)
	}
}

func TestDecideAndRememberNeedsTheConfirmKey(t *testing.T) {
	h := newRememberHarness(t)
	hd, desc := h.pending()
	o := h.offer(t)
	path := "/device/v1/approvals/" + hd.ID
	body := DecisionRequest{Hash: desc.Hash(), Remember: &RememberRequest{Offer: o.Hash, Choice: defaults(o, "allow")}}
	if r := h.plain.call(http.MethodPost, path+"/approve", body); r.status != http.StatusForbidden {
		t.Fatalf("device key: %d %s", r.status, r.body)
	}
	if r := h.confirm.call(http.MethodPost, path+"/deny", body); r.status != http.StatusBadRequest {
		t.Fatalf("allow rule on a deny: %d %s", r.status, r.body)
	}
	stale := DecisionRequest{Hash: desc.Hash(), Remember: &RememberRequest{Offer: strings.Repeat("a", 64), Choice: defaults(o, "allow")}}
	if r := h.confirm.call(http.MethodPost, path+"/approve", stale); r.status != http.StatusConflict {
		t.Fatalf("other offer: %d %s", r.status, r.body)
	}
	if len(h.stored(t)) != 0 {
		t.Fatal("a refused request stored a rule")
	}
	if r := h.confirm.call(http.MethodPost, path+"/approve", body); r.status != http.StatusOK {
		t.Fatalf("approve: %d %s", r.status, r.body)
	}
	if res := hd.Wait(context.Background()); res.Outcome != approval.Approved || res.Channel != "device:phone" {
		t.Fatalf("result %+v", res)
	}
	if l := h.stored(t); len(l) != 1 || l[0].Effect != policy.EffectAllow {
		t.Fatalf("rules %+v", l)
	}
}

func TestDeviceListsAndDeletesRules(t *testing.T) {
	h := newRememberHarness(t)
	for _, effect := range []string{"allow", "deny"} {
		hd, desc := h.pending()
		o := h.offer(t)
		verb := map[string]string{"allow": "approve", "deny": "deny"}[effect]
		body := DecisionRequest{Hash: desc.Hash(), Remember: &RememberRequest{Offer: o.Hash, Choice: defaults(o, effect)}}
		if r := h.confirm.call(http.MethodPost, "/device/v1/approvals/"+hd.ID+"/"+verb, body); r.status != http.StatusOK {
			t.Fatalf("%s: %d %s", verb, r.status, r.body)
		}
	}
	r := h.plain.call(http.MethodGet, "/device/v1/rules", nil)
	var list RulesResponse
	if r.status != http.StatusOK || json.Unmarshal(r.body, &list) != nil || len(list.Rules) != 2 {
		t.Fatalf("list %d %s", r.status, r.body)
	}
	for _, rule := range list.Rules {
		path := "/device/v1/rules/" + rule.ID + "/delete"
		if res := h.plain.call(http.MethodPost, path, struct{}{}); res.status != http.StatusForbidden {
			t.Fatalf("delete with the device key: %d %s", res.status, res.body)
		}
		if res := h.confirm.call(http.MethodPost, path, struct{}{}); res.status != http.StatusOK {
			t.Fatalf("delete: %d %s", res.status, res.body)
		}
	}
	if len(h.stored(t)) != 0 {
		t.Fatal("rules left")
	}
	if res := h.confirm.call(http.MethodPost, "/device/v1/rules/aaaaaaaaaaaa/delete", struct{}{}); res.status != http.StatusNotFound {
		t.Fatalf("unknown rule: %d %s", res.status, res.body)
	}
}
