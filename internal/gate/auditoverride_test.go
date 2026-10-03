package gate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/policy"
)

const sentinel = "S3NTINEL-ARGUMENT-VALUE"

func overrideReq(run func(context.Context) (Output, error)) Request {
	r := req(run)
	r.Desc.Facts = map[string]string{"arguments": sentinel}
	r.AuditFacts = map[string]string{"arg_names": "body", "args_sha256": "abc"}
	return r
}

func TestAuditFactsOverrideKeepsValuesOutOfTheAuditLog(t *testing.T) {
	for _, tier := range []policy.Tier{policy.Tier0, policy.Tier1, policy.Deny} {
		e := newEnv(t, tier, time.Second)
		_, _ = e.g.Do(context.Background(), overrideReq(ok))
		recs := e.records(t)
		if len(recs) == 0 {
			t.Fatalf("tier %v: no audit records", tier)
		}
		for _, r := range recs {
			if _, leaked := r.Facts["arguments"]; leaked {
				t.Errorf("tier %v: record %q carries the approval facts: %v", tier, r.Phase, r.Facts)
			}
			if got := r.Facts["arg_names"]; got != "body" {
				t.Errorf("tier %v: record %q facts = %v, want the audit override", tier, r.Phase, r.Facts)
			}
			if strings.Contains(r.Error, sentinel) {
				t.Errorf("tier %v: sentinel leaked into the error field", tier)
			}
		}
	}
}

func TestWithoutAuditFactsTheDescriptionIsAudited(t *testing.T) {
	e := newEnv(t, policy.Tier0, time.Second)
	r := req(ok)
	r.Desc.Facts = map[string]string{"k": "v"}
	if _, err := e.g.Do(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	for _, rec := range e.records(t) {
		if rec.Facts["k"] != "v" {
			t.Fatalf("record %q lost Desc.Facts: %v", rec.Phase, rec.Facts)
		}
	}
}
