package gate

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func checkSandboxed(t *testing.T, what string, recs []audit.Record, want bool) {
	t.Helper()
	if len(recs) == 0 {
		t.Fatalf("%s: no records", what)
	}
	for _, r := range recs {
		if r.Sandboxed == nil || *r.Sandboxed != want {
			t.Fatalf("%s: record %+v, want sandboxed %v", what, r, want)
		}
	}
}

func TestAuditRecordsCarrySandboxed(t *testing.T) {
	for _, unsandboxed := range []bool{false, true} {
		e := newEnv(t, policy.Tier0, time.Second)
		r := req(ok)
		r.Session.Unsandboxed = unsandboxed
		if _, err := e.g.Do(context.Background(), r); err != nil {
			t.Fatal(err)
		}
		_ = e.g.Reject(r.Session, "git_push", nil, "no")
		_ = e.g.RecordTamper(r.Session, "git_push", nil, "changed")
		recs := e.records(t)
		if len(recs) != 4 {
			t.Fatalf("records = %+v", recs)
		}
		checkSandboxed(t, "do/reject/tamper", recs, !unsandboxed)
	}
}

func TestRateLimitedRecordCarriesSandboxed(t *testing.T) {
	e, _, _ := limitEnv(t, policy.Tier0)
	s := session.Session{ID: "s1", Label: "a", Unsandboxed: true}
	var err error
	for range DefaultToolCallBurst + 1 {
		err = e.g.Admit(s, "git_commit", nil)
	}
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v", err)
	}
	checkSandboxed(t, "rate-limited", rateRecords(t, e), false)
}
