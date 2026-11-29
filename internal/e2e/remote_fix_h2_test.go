package e2e

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remoteproxy"
)

func liveSessions(t *testing.T, s *server, host string) int {
	t.Helper()
	list, err := s.admin.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, v := range list {
		if v.Host == host {
			n++
		}
	}
	return n
}

func statusMessage(t *testing.T, err error, code int) string {
	t.Helper()
	var se *remoteproxy.StatusError
	if !errors.As(err, &se) || se.Code != code {
		t.Fatalf("err = %v, want HTTP %d", err, code)
	}
	return se.Message
}

func TestRemoteFixSessionChurn(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	rw.reconfigure(t, withHost(hostA, map[string]any{"max_sessions": 2}))
	s := rw.startHosts(t)
	a := rw.enroll(t, s, hostA)
	b := rw.enroll(t, s, hostB)
	ctx, cancel := context.WithTimeout(context.Background(), remoteWait)
	defer cancel()

	s1, err := a.client.CreateSession(ctx, "one", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.client.CreateSession(ctx, "two", "", time.Hour); err != nil {
		t.Fatal(err)
	}
	_, err = a.client.CreateSession(ctx, "three", "", time.Hour)
	if msg := statusMessage(t, err, http.StatusTooManyRequests); !strings.Contains(msg, "too many sessions for this host") {
		t.Fatalf("third create: %q", msg)
	}
	if n := liveSessions(t, s, hostA); n != 2 {
		t.Fatalf("live sessions = %d, want the cap of 2", n)
	}
	if err := a.client.DeleteSession(ctx, s1.ID); err != nil {
		t.Fatal(err)
	}
	_, err = a.client.CreateSession(ctx, "four", "", time.Hour)
	if msg := statusMessage(t, err, http.StatusTooManyRequests); msg != hostRateText {
		t.Fatalf("create after the burst: %q, want %q", msg, hostRateText)
	}

	succeeded := 0
	for i := range 12 {
		created, err := a.client.CreateSession(ctx, "churn", "", time.Hour)
		if err == nil {
			succeeded++
			if derr := a.client.DeleteSession(ctx, created.ID); derr != nil {
				t.Fatal(derr)
			}
		} else if msg := statusMessage(t, err, http.StatusTooManyRequests); msg != hostRateText {
			t.Fatalf("churn %d: %q", i, msg)
		}
		if n := liveSessions(t, s, hostA); n > 2 {
			t.Fatalf("churn %d: %d live sessions, cap is 2", i, n)
		}
	}
	if succeeded > 1 {
		t.Fatalf("%d of 12 churned creates succeeded, the per-host create rate allows at most the refill", succeeded)
	}

	for i := range 2 {
		if _, err := b.client.CreateSession(ctx, "other", "", time.Hour); err != nil {
			t.Fatalf("host B create %d is affected by host A's churn: %v", i, err)
		}
	}
	local := connect(t, s, rw.register(t, s, "local-agent").Token)
	sh(t, rw.proj, "switch", "-q", "-c", "feat/local")
	rw.stage(t, "l.txt", "local\n")
	mustSucceed(t, call(t, local, "git_commit", commitArgs("feat: local")))
}

func TestRemoteFixTier2BucketSurvivesChurn(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: []any{namedTier2Rule("a needs a human", hostA), namedTier2Rule("b needs a human", hostB)}})
	rw.reconfigure(t, withHost(hostA, map[string]any{"tier2_per_minute": 3, "max_pending": 10}))
	s := rw.startHosts(t)
	a := rw.enroll(t, s, hostA)
	b := rw.enroll(t, s, hostB)
	pa := rw.newProxy(t, a)
	pb := rw.newProxy(t, b)
	repoA := rw.newRepo(t, "proj-a", "")
	repoB := rw.newRepo(t, "proj-b", "")
	tokA, remoteA := pa.register(t, "lab", repoA)
	cs := pa.connect(t, tokA)

	for i := range 3 {
		stageFile(t, repoA, "f.txt", strings.Repeat("x", i+1)+"\n")
		ch := remoteCallAsync(cs, "feat: tier2")
		pv := s.pendingOne(t)
		if err := s.admin.Decide(pv.ID, false); err != nil {
			t.Fatal(err)
		}
		res := remoteAwait(t, ch)
		if !res.IsError || !strings.Contains(textOf(res), "denied") {
			t.Fatalf("request %d: %v %q", i, res.IsError, textOf(res))
		}
	}
	stageFile(t, repoA, "f.txt", "fourth\n")
	res := pa.commit(t, tokA, "feat: fourth")
	if !res.IsError || !strings.Contains(textOf(res), gate.ErrRateLimited.Error()) {
		t.Fatalf("fourth request: %v %q, want the rate limit", res.IsError, textOf(res))
	}
	rw.assertPathFree(t, textOf(res))
	if pend, err := s.admin.Pending(); err != nil || len(pend) != 0 {
		t.Fatalf("pending after the rate-limited request: %+v %v", pend, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), remoteWait)
	defer cancel()
	if err := a.client.DeleteSession(ctx, remoteA); err != nil {
		t.Fatal(err)
	}
	tokA2, _ := pa.register(t, "lab-again", repoA)
	res = pa.commit(t, tokA2, "feat: fifth")
	if !res.IsError || !strings.Contains(textOf(res), gate.ErrRateLimited.Error()) {
		t.Fatalf("request in the recreated session: %v %q, want the host bucket to still refuse", res.IsError, textOf(res))
	}
	if pend, err := s.admin.Pending(); err != nil || len(pend) != 0 {
		t.Fatalf("pending after the recreated session's request: %+v %v", pend, err)
	}

	tokB, _ := pb.register(t, "lab-b", repoB)
	stageFile(t, repoB, "f.txt", "b\n")
	chB := remoteCallAsync(pb.connect(t, tokB), "feat: b")
	pv := s.pendingOne(t)
	if pv.Facts["session_host"] != hostB {
		t.Fatalf("pending = %+v, want host B's request", pv)
	}
	if err := s.admin.Decide(pv.ID, true); err != nil {
		t.Fatal(err)
	}
	if res := remoteAwait(t, chB); res.IsError {
		t.Fatalf("host B is affected by host A's bucket: %s", textOf(res))
	}

	local := connect(t, s, rw.register(t, s, "local-agent").Token)
	sh(t, rw.proj, "switch", "-q", "-c", "feat/local")
	rw.stage(t, "l.txt", "local\n")
	mustSucceed(t, call(t, local, "git_commit", commitArgs("feat: local")))
}

func TestRemoteFixPendingCapIsPerHost(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: []any{namedTier2Rule("a needs a human", hostA), namedTier2Rule("b needs a human", hostB)}})
	rw.reconfigure(t, withHost(hostA, map[string]any{"tier2_per_minute": 60, "max_pending": 2}))
	s := rw.startHosts(t)
	a := rw.enroll(t, s, hostA)
	b := rw.enroll(t, s, hostB)
	pa := rw.newProxy(t, a)
	pb := rw.newProxy(t, b)

	var sessions []string
	var repos []string
	for i := range 3 {
		repo := rw.newRepo(t, "proj-a"+string(rune('0'+i)), "")
		tok, _ := pa.register(t, "lab", repo)
		stageFile(t, repo, "f.txt", "x\n")
		repos = append(repos, repo)
		sessions = append(sessions, tok)
	}
	heads := []string{sh(t, repos[0], "rev-parse", "HEAD"), sh(t, repos[1], "rev-parse", "HEAD"), sh(t, repos[2], "rev-parse", "HEAD")}
	ch1 := remoteCallAsync(pa.connect(t, sessions[0]), "feat: one")
	ch2 := remoteCallAsync(pa.connect(t, sessions[1]), "feat: two")
	waitPending(t, s, 2)

	res := pa.commit(t, sessions[2], "feat: three")
	if !res.IsError || !strings.Contains(textOf(res), gate.ErrTooManyPending.Error()) || !strings.Contains(textOf(res), "for this host") {
		t.Fatalf("third session's request: %v %q, want the per-host pending cap", res.IsError, textOf(res))
	}
	rw.assertPathFree(t, textOf(res))
	if pend := s.pendingList(t); len(pend) != 2 {
		t.Fatalf("pending = %d, want the cap of 2", len(pend))
	}

	repoB := rw.newRepo(t, "proj-b", "")
	tokB, _ := pb.register(t, "lab-b", repoB)
	stageFile(t, repoB, "f.txt", "b\n")
	chB := remoteCallAsync(pb.connect(t, tokB), "feat: b")
	waitPending(t, s, 3)

	local := connect(t, s, rw.register(t, s, "local-agent").Token)
	sh(t, rw.proj, "switch", "-q", "-c", "feat/local")
	rw.stage(t, "l.txt", "local\n")
	mustSucceed(t, call(t, local, "git_commit", commitArgs("feat: local")))

	for _, pv := range s.pendingList(t) {
		if err := s.admin.Decide(pv.ID, false); err != nil {
			t.Fatal(err)
		}
	}
	for i, ch := range []<-chan callResult{ch1, ch2, chB} {
		if r := remoteAwait(t, ch); !r.IsError || !strings.Contains(textOf(r), "denied") {
			t.Fatalf("pending request %d: %v %q", i, r.IsError, textOf(r))
		}
	}
	for i, repo := range repos {
		if got := sh(t, repo, "rev-parse", "HEAD"); got != heads[i] {
			t.Fatalf("repo %d moved to %s although nothing was approved", i, got)
		}
	}
}

func TestRemoteFixHostRequestAndCallRates(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	rw.reconfigure(t, withHost(hostA, map[string]any{"calls_per_minute": 5}))
	s := rw.startHosts(t)
	a := rw.enroll(t, s, hostA)
	b := rw.enroll(t, s, hostB)
	sa, sb := hostSigner(a), hostSigner(b)
	bogus := strings.Repeat("0", 32)
	callBody := []byte(`{"session":"` + bogus + `","tool":"git_commit","args":{}}`)

	for i := range 5 {
		if code, body := rawHostCall(t, s.addrs.Hosts, &sa, http.MethodPost, hostproto.PathCalls, callBody); code != http.StatusNotFound {
			t.Fatalf("call %d = %d %q, want 404 unknown session", i, code, body)
		}
	}
	code, body := rawHostCall(t, s.addrs.Hosts, &sa, http.MethodPost, hostproto.PathCalls, callBody)
	if code != http.StatusTooManyRequests || !strings.Contains(body, hostRateText) {
		t.Fatalf("sixth call = %d %q, want 429 %q", code, body, hostRateText)
	}
	if code, body := rawHostCall(t, s.addrs.Hosts, &sb, http.MethodPost, hostproto.PathCalls, callBody); code != http.StatusNotFound {
		t.Fatalf("host B call = %d %q: host A's call rate leaks to host B", code, body)
	}

	limited := 0
	for range 80 {
		code, body := rawHostCall(t, s.addrs.Hosts, &sa, http.MethodDelete, hostproto.SessionPath(bogus), nil)
		switch code {
		case http.StatusNotFound:
		case http.StatusTooManyRequests:
			if !strings.Contains(body, hostRateText) {
				t.Fatalf("429 body = %q", body)
			}
			limited++
		default:
			t.Fatalf("delete = %d %q", code, body)
		}
	}
	if limited == 0 {
		t.Fatal("80 authenticated requests in a burst were never limited per host")
	}
	if code, body := rawHostCall(t, s.addrs.Hosts, &sb, http.MethodDelete, hostproto.SessionPath(bogus), nil); code != http.StatusNotFound {
		t.Fatalf("host B delete = %d %q: host A's request flood leaks to host B", code, body)
	}
}
