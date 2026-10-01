package gate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
)

func TestAuditValueBound(t *testing.T) {
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	at := strings.Repeat("a", maxAuditFact)
	if got := auditValue(at); got != at {
		t.Fatalf("value of %d bytes changed", len(at))
	}
	over := at + "b"
	if got, want := auditValue(over), strings.Repeat("a", auditFactKeep)+"…[513 bytes, sha256:"+sum(over)+"]"; got != want {
		t.Fatalf("513 bytes: got %q, want %q", got, want)
	}
	for _, r := range []string{"é", "€", "😀"} {
		// The rune straddles the cut at auditFactKeep.
		v := strings.Repeat("x", auditFactKeep-1) + r + strings.Repeat("y", 600)
		got := auditValue(v)
		prefix, _, found := strings.Cut(got, "…[")
		if !found || prefix != strings.Repeat("x", auditFactKeep-1) || !utf8.ValidString(got) {
			t.Fatalf("%q: prefix %q", r, prefix)
		}
		if !strings.HasSuffix(got, fmt.Sprintf("…[%d bytes, sha256:%s]", len(v), sum(v))) {
			t.Fatalf("%q: suffix of %q", r, got)
		}
	}
	if got := auditFacts(map[string]string{"short": "s", "long": over}); got["short"] != "s" || got["long"] != auditValue(over) {
		t.Fatalf("auditFacts = %v", got)
	}
}

func TestBigFactsAreBoundedInTheAuditOnly(t *testing.T) {
	big := strings.Repeat("m", 16<<10-len("END")) + "END"
	h := sha256.Sum256([]byte(big))
	wantFact := strings.Repeat("m", auditFactKeep) + fmt.Sprintf("…[%d bytes, sha256:%s]", len(big), hex.EncodeToString(h[:]))

	e, _, dn := limitEnv(t, policy.Tier2)
	r := req(ok)
	r.Desc.Facts = map[string]string{"message": big, "repo": "/h/p"}
	var page string
	dn.set(func(n approval.Notification) {
		views := e.mgr.PendingViews()
		if len(views) != 1 || views[0].Desc.Facts["message"] != big || views[0].Desc.Hash() != r.Desc.Hash() {
			t.Errorf("pending view lost the full text")
		}
		u, err := url.Parse(n.URL)
		if err != nil {
			t.Error(err)
			return
		}
		rec := httptest.NewRecorder()
		e.mgr.PageHandler(approval.NewRateLimiter(10, time.Minute), "").ServeHTTP(rec, httptest.NewRequest(http.MethodGet, u.Path, nil))
		page = rec.Body.String()
		if err := e.mgr.DecideID(n.ID, true, "admin-cli"); err != nil {
			t.Error(err)
		}
	})
	// Approval of the full text matches the request hash, so the action runs.
	if _, err := e.g.Do(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	// The page breaks long runs with <wbr> only.
	if !strings.Contains(strings.ReplaceAll(page, "<wbr>", ""), big) {
		t.Fatalf("approval page does not show the full text (%d bytes)", len(page))
	}
	raw, err := os.ReadFile(e.audit)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	if len(lines) != 3 {
		t.Fatalf("%d audit records", len(lines))
	}
	for _, l := range lines {
		if len(l) > 1024 {
			t.Fatalf("audit record of %d bytes", len(l))
		}
		var rec audit.Record
		if err := json.Unmarshal(l, &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Facts["message"] != wantFact || rec.Facts["repo"] != "/h/p" {
			t.Fatalf("audited facts = %v", rec.Facts)
		}
	}
	if r.Desc.Facts["message"] != big {
		t.Fatal("the request's facts were modified")
	}
}
