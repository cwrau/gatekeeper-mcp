package e2e

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// A hostile agent loops tier 2 pushes and cancels each right after the human
// was notified: the notifications stay bounded and the rest is refused as
// rate limited (and audited, one record per limit and minute).
func TestCancelAndRetryLoopIsRateLimited(t *testing.T) {
	w := newWorld(t)
	s := w.start(t)
	reg := w.register(t, s, "agent-1")
	cs := connect(t, s, reg.Token)

	start := time.Now()
	const maxAttempts = 400
	attempts, notified, limited := 0, 0, 0
	for i := 0; i < maxAttempts && !toolCallLimited(t, w); i++ {
		attempts++
		before := len(w.notif.byKind("approval"))
		ctx, cancel := context.WithCancel(context.Background())
		ch := make(chan callResult, 1)
		go func() {
			res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "git_push", Arguments: pushArgs("fork", "main")})
			ch <- callResult{res, err}
		}()
		var r callResult
		deadline := time.After(waitFor)
	wait:
		for {
			select {
			case r = <-ch:
				break wait
			case <-deadline:
				cancel()
				t.Fatalf("attempt %d: no result and no notification", i)
			case <-time.After(2 * time.Millisecond):
				if len(w.notif.byKind("approval")) > before {
					notified++
					cancel()
					r = <-ch
					break wait
				}
			}
		}
		cancel()
		if r.err == nil && r.res.IsError && strings.Contains(textOf(r.res), "rate limit exceeded") {
			limited++
		}
	}
	elapsed := time.Since(start)
	// Burst 3, refilled at 6 per minute.
	if bound := 3 + int(elapsed.Seconds()/10) + 1; notified > bound || len(w.notif.byKind("approval")) > bound {
		t.Fatalf("%d notifications in %v, bound %d", notified, elapsed, bound)
	}
	if limited != attempts-notified {
		t.Fatalf("%d attempts refused as rate limited, want %d (notified %d)", limited, attempts-notified, notified)
	}
	tiers := map[string]int{}
	for _, r := range w.records(t) {
		if r.Decision == "rate-limited" {
			if r.Tool != "git_push" || r.SessionID != reg.ID || r.Error != "rate limit exceeded; slow down" {
				t.Fatalf("record = %+v", r)
			}
			tiers[r.Tier]++
		}
	}
	// The tier 2 limit refused first; past the tool call burst, the tool call limit.
	if tiers["2"] != 1 || tiers[""] != 1 {
		t.Fatalf("rate-limited records by tier = %v", tiers)
	}
	if got := refOf(t, w.forkBare, "refs/heads/main"); got != "" {
		t.Fatal("pushed without approval")
	}
	if v, err := s.admin.Pending(); err != nil || len(v) != 0 {
		t.Fatalf("pending = %+v (%v)", v, err)
	}
}

func toolCallLimited(t *testing.T, w *world) bool {
	t.Helper()
	for _, r := range w.records(t) {
		if r.Decision == "rate-limited" && r.Tier == "" {
			return true
		}
	}
	return false
}

// The configured limits are what the running server enforces.
func TestConfiguredToolCallLimitIsEnforced(t *testing.T) {
	w := newWorld(t)
	w.writeConfig(t, func(m map[string]any) {
		m["limits"] = map[string]any{"tool_calls_per_minute": 2, "tier2_requests_per_minute": 1}
	})
	s := w.start(t)
	cs := connect(t, s, w.register(t, s, "agent-1").Token)
	for range 2 {
		mustSucceed(t, call(t, cs, "git_fetch", map[string]any{"repo_path": "/workspace", "remote": "fork"}))
	}
	w.mustFail(t, call(t, cs, "git_fetch", map[string]any{"repo_path": "/workspace", "remote": "fork"}), "rate limit exceeded")
	if r := w.lastRecord(t, "git_fetch"); r.Decision != "rate-limited" {
		t.Fatalf("audit = %+v", r)
	}
}
