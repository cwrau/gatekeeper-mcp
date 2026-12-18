package devices

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
)

func approvalHarness(t *testing.T) (*harness, *approval.Manager) {
	t.Helper()
	m := approval.NewManager(time.Minute, "https://gate.example.com", nil)
	t.Cleanup(func() { _ = m.Close() })
	h := newHarnessWith(t, func(o *Options) { o.Approvals = m })
	return h, m
}

func queueOf(t *testing.T, d *device, path string) QueueResponse {
	t.Helper()
	res := d.call(http.MethodGet, path, nil)
	var q QueueResponse
	if res.status != http.StatusOK || json.Unmarshal(res.body, &q) != nil {
		t.Fatalf("queue %d %s", res.status, res.body)
	}
	return q
}

func TestQueueListsApprovalsAndActions(t *testing.T) {
	h, m := approvalHarness(t)
	d := h.enroll("phone")
	q := queueOf(t, d, "/device/v1/queue")
	if q.Approvals == nil || len(q.Approvals) != 0 || q.Actions == nil || len(q.Actions) != 0 {
		t.Fatalf("empty queue %+v", q)
	}
	desc := approval.Desc{Tool: "mcp:example__write", Facts: map[string]string{"zeta": "z", "args": "{\"path\":\"a\u202eb\"}", "host": "laptop"}}
	hd := m.ReserveMeta("s1", 2, desc, approval.Meta{Rule: "writes", SessionLabel: "work"})
	q2 := queueOf(t, d, "/device/v1/queue")
	if len(q2.Approvals) != 1 || q2.Version == q.Version {
		t.Fatalf("queue %+v", q2)
	}
	a := q2.Approvals[0]
	if a.ID != hd.ID || a.Tool != desc.Tool || a.Session != "s1" || a.SessionLabel != "work" || a.Rule != "writes" || a.Tier != 2 || a.Hash != desc.Hash() {
		t.Fatalf("item %+v", a)
	}
	if len(a.Facts) != 3 || a.Facts[0] != (Fact{"args", "{\"path\":\"a\u202eb\"}"}) || a.Facts[1].Key != "host" || a.Facts[2].Key != "zeta" {
		t.Fatalf("facts %+v", a.Facts)
	}
	if a.ExpiresAt.IsZero() || a.RequestedAt.IsZero() {
		t.Fatalf("times %+v", a)
	}
	m.PutAction(approval.ActionView{ID: "bbbbbbbbbbbb", Kind: "oauth_login", Summary: "log in to example", ExpiresAt: time.Now().Add(time.Minute)})
	q3 := queueOf(t, d, "/device/v1/queue")
	if len(q3.Actions) != 1 || q3.Actions[0].ID != "bbbbbbbbbbbb" || q3.Actions[0].Summary != "log in to example" || q3.Actions[0].Kind != "oauth_login" || q3.Version == q2.Version {
		t.Fatalf("actions %+v", q3.Actions)
	}
}

func TestQueueLongPollWakesOnApproval(t *testing.T) {
	h, m := approvalHarness(t)
	d := h.enroll("phone")
	q := queueOf(t, d, "/device/v1/queue")
	done := make(chan QueueResponse, 1)
	go func() {
		var r QueueResponse
		_ = json.Unmarshal(d.call(http.MethodGet, "/device/v1/queue?wait=30&seen="+q.Version, nil).body, &r)
		done <- r
	}()
	time.Sleep(100 * time.Millisecond)
	m.Create("s1", 1, approval.Desc{Tool: "git_push"})
	select {
	case r := <-done:
		if len(r.Approvals) != 1 {
			t.Fatalf("queue %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long poll did not wake")
	}
}

func TestDecideApprovalNeedsTheConfirmKeyAndTheShownContent(t *testing.T) {
	h, m := approvalHarness(t)
	d, ck := h.enrollConfirm("phone")
	confirm := &device{name: "phone", key: ck, h: h}
	desc := approval.Desc{Tool: "git_push", Facts: map[string]string{"repo": "example/repo"}}
	hd := m.Create("s1", 1, desc)
	path := "/device/v1/approvals/" + hd.ID
	if r := d.call(http.MethodPost, path+"/approve", DecisionRequest{Hash: desc.Hash()}); r.status != http.StatusForbidden {
		t.Fatalf("device key: %d %s", r.status, r.body)
	}
	if !h.audit.has("device_approval", "refused") {
		t.Fatal("refusal not audited")
	}
	other := approval.Desc{Tool: "git_push", Facts: map[string]string{"repo": "example/other"}}
	if r := confirm.call(http.MethodPost, path+"/approve", DecisionRequest{Hash: other.Hash()}); r.status != http.StatusConflict {
		t.Fatalf("other content: %d %s", r.status, r.body)
	}
	if r := confirm.call(http.MethodPost, path+"/approve", DecisionRequest{Hash: desc.Hash(), Reason: "ok"}); r.status != http.StatusBadRequest {
		t.Fatalf("reason on approve: %d %s", r.status, r.body)
	}
	if r := confirm.call(http.MethodPost, path+"/deny", DecisionRequest{Hash: desc.Hash(), Reason: strings.Repeat("x", 201)}); r.status != http.StatusBadRequest {
		t.Fatalf("long reason: %d %s", r.status, r.body)
	}
	if r := confirm.call(http.MethodPost, path+"/deny", map[string]string{"hash": desc.Hash(), "extra": "x"}); r.status != http.StatusBadRequest {
		t.Fatalf("unknown field: %d %s", r.status, r.body)
	}
	if _, ok := m.LookupID(hd.ID); !ok {
		t.Fatal("a refused decision settled the approval")
	}
	r := confirm.call(http.MethodPost, path+"/deny", DecisionRequest{Hash: desc.Hash(), Reason: " not now "})
	if r.status != http.StatusOK || !strings.Contains(string(r.body), "denied") {
		t.Fatalf("deny: %d %s", r.status, r.body)
	}
	res := hd.Wait(context.Background())
	if res.Outcome != approval.Denied || res.Channel != "device:phone" || res.Reason != "not now" {
		t.Fatalf("result %+v", res)
	}
	if r := confirm.call(http.MethodPost, path+"/approve", DecisionRequest{Hash: desc.Hash()}); r.status != http.StatusNotFound {
		t.Fatalf("second decision: %d %s", r.status, r.body)
	}
	hd = m.Create("s1", 1, desc)
	if r := confirm.call(http.MethodPost, "/device/v1/approvals/"+hd.ID+"/approve", DecisionRequest{Hash: desc.Hash()}); r.status != http.StatusOK {
		t.Fatalf("approve: %d %s", r.status, r.body)
	}
	if res := hd.Wait(context.Background()); res.Outcome != approval.Approved || res.Channel != "device:phone" {
		t.Fatalf("result %+v", res)
	}
	if !h.audit.has("device_approval", "decided") {
		t.Fatal("decision not audited")
	}
}

func TestDecisionRoutes(t *testing.T) {
	h, _ := approvalHarness(t)
	_, ck := h.enrollConfirm("phone")
	confirm := &device{name: "phone", key: ck, h: h}
	body := DecisionRequest{Hash: strings.Repeat("a", 64)}
	if r := confirm.call(http.MethodPost, "/device/v1/approvals/cccccccccccc/approve", body); r.status != http.StatusNotFound {
		t.Fatalf("unknown approval: %d", r.status)
	}
	for _, p := range []string{"cccccccccccc/allow", "cccccccccccc", "CCCCCCCCCCCC/approve", "cccccccccccc/approve/x"} {
		if r := confirm.call(http.MethodPost, "/device/v1/approvals/"+p, body); r.status != http.StatusNotFound {
			t.Fatalf("%s: %d", p, r.status)
		}
	}
	if r := confirm.call(http.MethodPost, "/device/v1/approvals/cccccccccccc/approve", DecisionRequest{Hash: "xyz"}); r.status != http.StatusBadRequest {
		t.Fatalf("bad hash: %d", r.status)
	}
	plain := newHarness(t)
	d2, ck2 := plain.enrollConfirm("phone")
	c2 := &device{name: "phone", key: ck2, h: plain}
	if r := c2.call(http.MethodPost, "/device/v1/approvals/cccccccccccc/approve", body); r.status != http.StatusNotFound {
		t.Fatalf("without approvals: %d", r.status)
	}
	if q := queueOf(t, d2, "/device/v1/queue"); q.Approvals == nil || q.Actions == nil {
		t.Fatalf("lists must be empty, not null: %+v", q)
	}
}

type seenRecorder struct {
	*approval.Manager
	mu   sync.Mutex
	seen []string
}

func (r *seenRecorder) MarkSeen(ids []string) {
	r.mu.Lock()
	r.seen = append(r.seen, ids...)
	r.mu.Unlock()
	r.Manager.MarkSeen(ids)
}

func TestOnlyADeviceThatCanDecideMarksApprovalsSeen(t *testing.T) {
	m := approval.NewManager(time.Minute, "https://gate.example.com", nil)
	t.Cleanup(func() { _ = m.Close() })
	rec := &seenRecorder{Manager: m}
	h := newHarnessWith(t, func(o *Options) { o.Approvals = rec })
	tablet := h.enroll("tablet")
	phone, _ := h.enrollConfirm("phone")
	queueOf(t, phone, "/device/v1/queue")
	hd := m.Create("s1", 1, approval.Desc{Tool: "git_push"})
	queueOf(t, tablet, "/device/v1/queue")
	rec.mu.Lock()
	n := len(rec.seen)
	rec.mu.Unlock()
	if n != 0 {
		t.Fatalf("seen without an approval or by a device without confirm key: %v", rec.seen)
	}
	queueOf(t, phone, "/device/v1/queue")
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.seen) != 1 || rec.seen[0] != hd.ID {
		t.Fatalf("seen %v", rec.seen)
	}
}

func TestApprovalReachableNeedsPushAndAConfirmKey(t *testing.T) {
	h := newHarness(t)
	_, target := newUA(t)
	req := PushRequest{Endpoint: target.Endpoint, P256DH: base64.RawURLEncoding.EncodeToString(target.P256DH), Auth: base64.RawURLEncoding.EncodeToString(target.Auth)}
	d := h.enroll("tablet")
	if r := d.call(http.MethodPost, "/device/v1/push", req); r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if !h.svc.PushReachable() || h.svc.ApprovalReachable() {
		t.Fatal("a device without confirm key cannot decide")
	}
	p, _ := h.enrollConfirm("phone")
	if h.svc.ApprovalReachable() {
		t.Fatal("confirm key without push endpoint")
	}
	if r := p.call(http.MethodPost, "/device/v1/push", req); r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if !h.svc.ApprovalReachable() {
		t.Fatal("confirm key and push endpoint")
	}
	if ok, err := h.svc.Revoke("phone"); !ok || err != nil {
		t.Fatalf("revoke %v %v", ok, err)
	}
	if h.svc.ApprovalReachable() {
		t.Fatal("revoked device")
	}
}
