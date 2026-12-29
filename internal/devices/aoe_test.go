package devices

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/aoe"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/pinremote"
)

const aoeID = "0f826efecdbc4eb4"

func aoeHarness(t *testing.T, opt func(*Options)) *device {
	t.Helper()
	h := newHarnessWith(t, func(o *Options) {
		o.AoE = &aoe.Sessions{Origin: "https://aoe.example.com", Title: func(string) string { return "Fix the build" }}
		opt(o)
	})
	return h.enroll("phone")
}

func wantAoE(t *testing.T, got *aoe.Session) {
	t.Helper()
	if got == nil || *got != (aoe.Session{ID: aoeID, Title: "Fix the build", URL: "https://aoe.example.com/session/" + aoeID}) {
		t.Fatalf("aoe session %+v", got)
	}
}

func viewAoE(t *testing.T, d *device, path string) *aoe.Session {
	t.Helper()
	res := d.call(http.MethodGet, path, nil)
	var v struct {
		ID         string       `json:"id"`
		AoESession *aoe.Session `json:"aoe_session"`
	}
	if res.status != http.StatusOK || json.Unmarshal(res.body, &v) != nil || v.ID != "aaaaaaaaaaaa" {
		t.Fatalf("%d %s", res.status, res.body)
	}
	return v.AoESession
}

func TestQueueNamesTheAoESession(t *testing.T) {
	m := approval.NewManager(time.Minute, "https://gate.example.com", nil)
	t.Cleanup(func() { _ = m.Close() })
	d := aoeHarness(t, func(o *Options) { o.Approvals = m })
	m.ReserveMeta("s1", 2, approval.Desc{Tool: "git_push"}, approval.Meta{SessionLabel: "aoe:" + aoeID})
	wantAoE(t, queueOf(t, d, "/device/v1/queue").Approvals[0].AoESession)
}

func TestSigningViewNamesTheAoESession(t *testing.T) {
	_, f := phoneHarness(t)
	d := aoeHarness(t, func(o *Options) { o.Phone = f })
	f.view.Session = "aoe:" + aoeID
	wantAoE(t, viewAoE(t, d, "/device/v1/sign/aaaaaaaaaaaa"))
	f.view.Session = "laptop/aoe:" + aoeID
	if got := viewAoE(t, d, "/device/v1/sign/aaaaaaaaaaaa"); got != nil {
		t.Fatalf("session of a remote host linked: %+v", got)
	}
}

func TestPINViewNamesTheAoESession(t *testing.T) {
	_, f := pinHarness(t)
	d := aoeHarness(t, func(o *Options) { o.PIN = f })
	f.view.Session = "aoe:" + aoeID
	wantAoE(t, viewAoE(t, d, "/device/v1/pin/aaaaaaaaaaaa"))
	f.view.Session, f.view.SSH = "", &pinremote.SSHLogin{Caller: "aoe session " + aoeID}
	wantAoE(t, viewAoE(t, d, "/device/v1/pin/aaaaaaaaaaaa"))
	f.view.SSH, f.view.Terminal = nil, &pinremote.TerminalPrompt{Caller: "aoe session " + aoeID}
	wantAoE(t, viewAoE(t, d, "/device/v1/pin/aaaaaaaaaaaa"))
	f.view.Terminal = nil
	f.view.SSH = &pinremote.SSHLogin{Caller: "backup.service"}
	if got := viewAoE(t, d, "/device/v1/pin/aaaaaaaaaaaa"); got != nil {
		t.Fatalf("%+v", got)
	}
}
