package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/cli"
	"github.com/cwrau/gatekeeper-mcp/internal/forge"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remoteproxy"
)

func stubTier0() []any {
	return []any{
		mcpRule("stub danger", "deny", "mcp:stub/danger", nil),
		mcpRule("stub open", 0, "mcp:stub/.*", nil),
	}
}

func TestRemoteP2CatalogAndProxiedMCP(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: stubTier0()})
	for _, s := range []string{stubSecret, argSecret} {
		rw.remember(s)
	}
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	p := rw.newProxy(t, h)
	repo := rw.newRepo(t, "proj", "")
	marker := stubMarker(t)

	views, err := s.admin.SetHostUpstreams(hostA, stubDefs(t, marker, "1"))
	if err != nil || len(views) != 1 || views[0].Name != stubName || views[0].Type != "stdio" {
		t.Fatalf("SetHostUpstreams = %+v, %v", views, err)
	}
	if raw := jsonOf(t, views); strings.Contains(raw, stubSecret) {
		t.Fatalf("catalog view leaks the secret: %s", raw)
	}
	sess := p.mustRegister(t, "lab", repo, stubName)
	cs := p.connectUp(t, sess.Token, stubName)

	local := rw.register(t, s, "local-agent")
	if _, err := s.admin.SetUpstreams(local.ID, stubDefs(t, marker, "1")); err != nil {
		t.Fatal(err)
	}
	lcs := connectAt(t, s, "/mcp/"+stubName, local.Token)

	remoteTools, localTools := listTools(t, cs), listTools(t, lcs)
	var names []string
	for _, tl := range remoteTools {
		names = append(names, tl.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"echo", "whoami", "write"}) {
		t.Fatalf("remote tools = %q, hidden tool must be absent", names)
	}
	if jsonOf(t, remoteTools) != jsonOf(t, localTools) {
		t.Fatalf("remote tool list differs from local:\nremote %s\nlocal  %s", jsonOf(t, remoteTools), jsonOf(t, localTools))
	}

	args := map[string]any{"text": argSecret}
	rres := toolDo(t, cs, "echo", args)
	lres := toolDo(t, lcs, "echo", args)
	if rres.IsError || textOf(rres) != "echo:"+argSecret {
		t.Fatalf("remote echo = %v %q", rres.IsError, textOf(rres))
	}
	if jsonOf(t, rres) != jsonOf(t, lres) {
		t.Fatalf("remote result is not the local one:\nremote %s\nlocal  %s", jsonOf(t, rres), jsonOf(t, lres))
	}
	if r := <-toolAsync(cs, "danger", map[string]any{}); r.err == nil && !r.res.IsError {
		t.Fatalf("hidden tool ran: %q", textOf(r.res))
	}

	info := whoami(t, cs)
	if info.PID == os.Getpid() || !hasPID(marker, info.PID) {
		t.Fatalf("stub pid %d is not a separate process of the main gatekeeper (marker pids %v)", info.PID, markerPIDs(marker))
	}
	if info.Secret != stubSecret || info.Gen != "1" {
		t.Fatalf("stub did not get its env: %+v", info)
	}
	if want := filepath.Join(rw.stateDir, "upstream", sess.RemoteID); info.Cwd != want {
		t.Fatalf("stub cwd = %q, want %q", info.Cwd, want)
	}

	canon := `{"text":"` + argSecret + `"}`
	sum := sha256.Sum256([]byte(canon))
	recs := rw.auditFor(t, sess.RemoteID, "mcp:stub/echo")
	if len(recs) < 2 {
		t.Fatalf("audit records of the remote echo = %+v", recs)
	}
	var phases []string
	for _, r := range recs {
		phases = append(phases, r.Phase+"/"+r.Decision)
		if r.Facts["session_host"] != hostA {
			t.Errorf("%s record lacks session_host: %+v", r.Phase, r.Facts)
		}
		if r.Facts["args_sha256"] != hex.EncodeToString(sum[:]) || r.Facts["arg_names"] != "text" {
			t.Errorf("%s record args facts: %+v", r.Phase, r.Facts)
		}
	}
	if !slices.Equal(phases, []string{"decision/allowed", "result/executed"}) {
		t.Fatalf("audit phases = %q", phases)
	}
	audit := rw.auditText(t)
	rw.assertClean(t, "audit file", audit, stubSecret, argSecret)
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(recs[0].Facts["args_sha256"]) {
		t.Fatalf("args_sha256 = %q", recs[0].Facts["args_sha256"])
	}

	var proxyFiles strings.Builder
	_ = filepath.WalkDir(h.state, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(path)
			proxyFiles.Write(b)
		}
		return nil
	})
	rw.assertClean(t, "proxy state", proxyFiles.String(), stubSecret)
	for _, raw := range p.link.rawArgs {
		rw.assertClean(t, "arguments sent by the proxy", string(raw), stubSecret)
	}
	rw.assertNoSecretsLogged()
}

func TestRemoteP2PolicyByHostAndTier(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: []any{
		mcpRule("remote stub needs a human", 2, "mcp:stub/.*", map[string]any{"session_host": hostA}),
		mcpRule("local stub", 0, "mcp:stub/.*", map[string]any{"session_host": "^$"}),
	}})
	s := rw.startHosts(t)
	a := rw.enroll(t, s, hostA)
	b := rw.enroll(t, s, hostB)
	pa, pb := rw.newProxy(t, a), rw.newProxy(t, b)
	repoA, repoB := rw.newRepo(t, "proj-a", ""), rw.newRepo(t, "proj-b", "")
	marker := stubMarker(t)
	for _, host := range []string{hostA, hostB} {
		if _, err := s.admin.SetHostUpstreams(host, stubDefs(t, marker, "1")); err != nil {
			t.Fatal(err)
		}
	}
	sa := pa.mustRegister(t, "lab-a", repoA, stubName)
	sb := pb.mustRegister(t, "lab-b", repoB, stubName)
	ca, cb := pa.connectUp(t, sa.Token, stubName), pb.connectUp(t, sb.Token, stubName)
	local := rw.register(t, s, "local-agent")
	if _, err := s.admin.SetUpstreams(local.ID, stubDefs(t, marker, "1")); err != nil {
		t.Fatal(err)
	}
	lcs := connectAt(t, s, "/mcp/"+stubName, local.Token)

	ch := toolAsync(ca, "echo", map[string]any{"text": "approve me"})
	pv := s.pendingOne(t)
	if pv.Tool != "mcp:stub/echo" || pv.Tier != 2 || pv.Rule != "remote stub needs a human" || pv.SessionID != sa.RemoteID {
		t.Fatalf("pending = %+v", pv)
	}
	select {
	case r := <-ch:
		t.Fatalf("the tier 2 call ran before the approval: %+v", r)
	case <-time.After(200 * time.Millisecond):
	}
	if err := s.admin.Decide(pv.ID, true); err != nil {
		t.Fatal(err)
	}
	if got := mustText(t, toolAwait(t, ch)); got != "echo:approve me" {
		t.Fatalf("approved call = %q", got)
	}

	ch = toolAsync(ca, "echo", map[string]any{"text": "deny me"})
	pv = s.pendingOne(t)
	if err := s.admin.Decide(pv.ID, false); err != nil {
		t.Fatal(err)
	}
	res := toolAwait(t, ch)
	if !res.IsError || strings.Contains(textOf(res), "echo:") {
		t.Fatalf("denied call = %v %q", res.IsError, textOf(res))
	}
	rw.assertPathFree(t, textOf(res))
	if got := rw.decisions(t, "mcp:stub/echo"); !slices.Contains(got, "decision/approval-denied") {
		t.Fatalf("audit lacks the denial: %q", got)
	}

	if got := mustText(t, toolDo(t, lcs, "echo", map[string]any{"text": "local"})); got != "echo:local" {
		t.Fatalf("local call = %q", got)
	}
	if recs := rw.auditFor(t, local.ID, "mcp:stub/echo"); len(recs) == 0 || recs[0].Phase != "decision" || recs[0].Rule != "local stub" || recs[0].Tier != "0" {
		t.Fatalf("local decision = %+v", recs)
	}

	ch = toolAsync(cb, "echo", map[string]any{"text": "other host"})
	pv = s.pendingOne(t)
	if pv.Rule != "mcp_default" || pv.Tier != 2 || pv.SessionID != sb.RemoteID {
		t.Fatalf("second host pending = %+v, want mcp_default", pv)
	}
	if err := s.admin.Decide(pv.ID, false); err != nil {
		t.Fatal(err)
	}
	if res := toolAwait(t, ch); !res.IsError {
		t.Fatalf("denied call of the second host succeeded: %q", textOf(res))
	}
	rw.assertNoSecretsLogged()
}

func TestRemoteP2ArgumentHardeningParity(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: stubTier0()})
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	p := rw.newProxy(t, h)
	repo := rw.newRepo(t, "proj", "")
	marker := stubMarker(t)
	if _, err := s.admin.SetHostUpstreams(hostA, stubDefs(t, marker, "1")); err != nil {
		t.Fatal(err)
	}
	sess := p.mustRegister(t, "lab", repo, stubName)
	cs := p.connectUp(t, sess.Token, stubName)
	local := rw.register(t, s, "local-agent")
	if _, err := s.admin.SetUpstreams(local.ID, stubDefs(t, marker, "1")); err != nil {
		t.Fatal(err)
	}
	lcs := connectAt(t, s, "/mcp/"+stubName, local.Token)

	cases := map[string]string{
		"duplicate keys":    `{"text":"a","text":"b"}`,
		"colliding keys":    `{"text":"a","TEXT":"b"}`,
		"control character": `{"text":"a\u0001b"}`,
		"over 16 KiB":       `{"text":"` + strings.Repeat("x", 17<<10) + `"}`,
		"null":              `null`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			lres := toolDo(t, lcs, "echo", json.RawMessage(raw))
			rres := toolDo(t, cs, "echo", json.RawMessage(raw))
			if !lres.IsError || !rres.IsError {
				t.Fatalf("not refused: local %v %q, remote %v %q", lres.IsError, textOf(lres), rres.IsError, textOf(rres))
			}
			reason := func(s string) string {
				return strings.TrimPrefix(strings.TrimPrefix(s, "main gatekeeper: "), "rejected: ")
			}
			if reason(textOf(rres)) != reason(textOf(lres)) {
				t.Fatalf("refusal differs:\nlocal  %q\nremote %q", textOf(lres), textOf(rres))
			}
			rw.assertPathFree(t, textOf(rres))
		})
	}
	if got := toolDo(t, cs, "echo", map[string]any{"text": "fine"}); got.IsError {
		t.Fatalf("a valid call after the refusals failed: %q", textOf(got))
	}
}

func TestRemoteP2CatalogChange(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: []any{
		mcpRule("write needs a human", 2, "mcp:stub/write", nil),
		mcpRule("stub open", 0, "mcp:stub/.*", nil),
	}})
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	p := rw.newProxy(t, h)
	repo := rw.newRepo(t, "proj", "")
	m1, m2, m3 := stubMarker(t), stubMarker(t), stubMarker(t)

	if _, err := s.admin.SetHostUpstreams(hostA, stubDefs(t, m1, "1")); err != nil {
		t.Fatal(err)
	}
	sess := p.mustRegister(t, "lab", repo, stubName)
	cs := p.connectUp(t, sess.Token, stubName)
	first := whoami(t, cs)
	if first.Gen != "1" || !hasPID(m1, first.PID) {
		t.Fatalf("first process = %+v", first)
	}

	if _, err := s.admin.SetHostUpstreams(hostA, stubDefs(t, m2, "2")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the replaced definition's process is still running", func() bool { return !pidAlive(first.PID) && len(markerPIDs(m1)) == 0 })
	second := whoami(t, cs)
	if second.Gen != "2" || second.PID == first.PID || !hasPID(m2, second.PID) {
		t.Fatalf("after the change: %+v (was %+v)", second, first)
	}

	if _, err := s.admin.SetHostUpstreams(hostA, stubDefs(t, m3, "3")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the second definition's process is still running", func() bool { return len(markerPIDs(m2)) == 0 })
	ch := toolAsync(cs, "write", map[string]any{})
	pv := s.pendingOne(t)
	if pv.Tool != "mcp:stub/write" {
		t.Fatalf("pending = %+v", pv)
	}
	if _, err := s.admin.SetHostUpstreams(hostA, map[string]json.RawMessage{}); err != nil {
		t.Fatal(err)
	}
	if err := s.admin.Decide(pv.ID, true); err != nil {
		t.Fatal(err)
	}
	res := toolAwait(t, ch)
	if !res.IsError || !strings.Contains(textOf(res), "upstream changed while waiting for approval") {
		t.Fatalf("approved call after the removal = %v %q", res.IsError, textOf(res))
	}
	if pids := markerPIDs(m3); len(pids) != 0 {
		t.Fatalf("the removed definition's process was started: %v", pids)
	}
	if pids := markerPIDs(m2); len(pids) != 0 {
		t.Fatalf("an old process was started: %v", pids)
	}

	res = toolDo(t, cs, "echo", map[string]any{"text": "x"})
	if !res.IsError || !strings.Contains(textOf(res), "upstream no longer available") {
		t.Fatalf("call after the removal = %v %q", res.IsError, textOf(res))
	}
	rw.assertPathFree(t, textOf(res))
	rw.assertNoSecretsLogged()
}

func TestRemoteP2UnknownUpstreamAtRegister(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: stubTier0()})
	s := rw.startHosts(t)
	a := rw.enroll(t, s, hostA)
	rw.enroll(t, s, hostB)
	pa := rw.newProxy(t, a)
	repo := rw.newRepo(t, "proj", "")
	marker := stubMarker(t)
	if _, err := s.admin.SetHostUpstreams(hostA, stubDefs(t, marker, "1")); err != nil {
		t.Fatal(err)
	}
	other := stubDefs(t, marker, "1")
	other["secretly-named"] = other[stubName]
	delete(other, stubName)
	if _, err := s.admin.SetHostUpstreams(hostB, other); err != nil {
		t.Fatal(err)
	}

	before, err := s.admin.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	outcomes := map[string]string{}
	for _, name := range []string{"does-not-exist", "secretly-named"} {
		_, code, stderr := pa.cliRegister(t, "lab", repo, name)
		if code != cli.ExitError {
			t.Fatalf("register with %s: exit %d: %s", name, code, stderr)
		}
		outcomes[name] = strings.ReplaceAll(stderr, name, "NAME")
		if !strings.Contains(stderr, "unknown") && !strings.Contains(stderr, "not") {
			t.Fatalf("error for %s is not clear: %q", name, stderr)
		}
		rw.assertPathFree(t, stderr)
	}
	if outcomes["does-not-exist"] != outcomes["secretly-named"] {
		t.Fatalf("an upstream of another host is distinguishable from a missing one (oracle):\n%q\n%q", outcomes["does-not-exist"], outcomes["secretly-named"])
	}
	if list, err := pa.store.List(); err != nil || len(list) != 0 {
		t.Fatalf("the proxy stored a session: %+v %v", list, err)
	}
	after, err := s.admin.Sessions()
	if err != nil || len(after) != len(before) {
		t.Fatalf("main sessions changed: before %d, after %+v %v", len(before), after, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), remoteWait)
	defer cancel()
	_, err = a.client.CreateSession(ctx, "lab", "", time.Hour, "does-not-exist")
	assertStatus(t, "unknown upstream", err, http.StatusUnprocessableEntity)
}

const (
	prTokenSecret = "ghp_P2TOKENSECRET0123456789"
	cleanOrigin   = "https://github.com/cwrau/proj.git"
	shownURL      = "github.com/cwrau/proj"
)

func prArgs(extra map[string]any) map[string]any {
	m := map[string]any{"repo_path": "/workspace", "remote": "origin"}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func TestRemoteP2PullRequests(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: []any{
		map[string]any{
			"name": "remote comments need a human", "tier": 2,
			"match": map[string]any{"tools": map[string]any{
				"pr_comment": map[string]any{"facts": map[string]any{"session_host": hostA}},
			}},
		},
	}})
	rw.remember(prTokenSecret)
	rf := newRecForge(rw.gh)
	s := rw.startHostsWith(t, forgeOpt(rf))
	h := rw.enroll(t, s, hostA)
	p := rw.newProxy(t, h)
	repo := rw.newRepo(t, "proj", cleanOrigin)
	tokenRepo := rw.newRepo(t, "proj-token", "https://alice:"+prTokenSecret+"@github.com/cwrau/proj.git")
	sess := p.mustRegister(t, "lab", repo)
	cs := p.connect(t, sess.Token)

	t.Run("create at tier 1", func(t *testing.T) {
		res := toolDo(t, cs, "pr_create", prArgs(map[string]any{"title": "feat: remote pr", "body": "body text", "base": "main", "head": "feat/x"}))
		if got := mustText(t, res); !strings.Contains(got, "https://github.com/cwrau/proj/pull/1") {
			t.Fatalf("pr_create = %q", got)
		}
		creates, _ := rf.seen()
		if !slices.Equal(creates, []string{"github.com/cwrau/proj|feat: remote pr|body text|main|feat/x|false"}) {
			t.Fatalf("forge saw %q", creates)
		}
		recs := rw.auditFor(t, sess.RemoteID, "pr_create")
		if len(recs) < 2 || recs[0].Phase != "decision" || recs[0].Decision != "allowed" || recs[len(recs)-1].Decision != "executed" {
			t.Fatalf("audit = %+v", recs)
		}
		for _, r := range recs {
			if r.Facts["session_host"] != hostA {
				t.Errorf("%s record lacks session_host: %+v", r.Phase, r.Facts)
			}
		}
	})

	t.Run("comment at tier 2 from the host rule", func(t *testing.T) {
		ch := toolAsync(cs, "pr_comment", prArgs(map[string]any{"number": 7, "body": "looks good"}))
		pv := s.pendingOne(t)
		if pv.Tool != "pr_comment" || pv.Tier != 2 || pv.Rule != "remote comments need a human" {
			t.Fatalf("pending = %+v", pv)
		}
		if pv.Facts["url"] != shownURL || pv.Facts["repo"] != "/workspace" || pv.Facts["session_host"] != hostA {
			t.Fatalf("pending facts = %+v", pv.Facts)
		}
		n := rw.notif.wait(t, "approval", 1)[0]
		code, page := httpDo(t, http.MethodGet, s.pageURL(t, n.URL), "", "")
		if code != http.StatusOK || !strings.Contains(page, shownURL) || !strings.Contains(page, "looks good") {
			t.Fatalf("approval page (%d) lacks the URL or the text", code)
		}
		if _, comments := rf.seen(); len(comments) != 0 {
			t.Fatalf("commented before the approval: %q", comments)
		}
		s.decidePage(t, n.URL, "approve")
		mustText(t, toolAwait(t, ch))
		if _, comments := rf.seen(); !slices.Equal(comments, []string{"github.com/cwrau/proj|7|looks good"}) {
			t.Fatalf("comments = %q", comments)
		}
	})

	t.Run("merge keeps four eyes", func(t *testing.T) {
		margs := prArgs(map[string]any{"number": 9, "method": "squash"})
		res := toolDo(t, cs, "pr_merge", margs)
		if !res.IsError || !strings.Contains(textOf(res), "four-eyes check failed") {
			t.Fatalf("merge without a reviewer = %v %q", res.IsError, textOf(res))
		}
		rw.assertPathFree(t, textOf(res))
		rw.gh.set(func(r *forge.Review) { r.Approvers = []string{"bob"} })
		ch := toolAsync(cs, "pr_merge", margs)
		pv := s.pendingOne(t)
		if pv.Tool != "pr_merge" || pv.Tier != 2 || pv.Facts["head_sha"] != headA || pv.Facts["session_host"] != hostA || pv.Facts["url"] != shownURL {
			t.Fatalf("pending = %+v", pv)
		}
		if err := s.admin.Decide(pv.ID, true); err != nil {
			t.Fatal(err)
		}
		mustText(t, toolAwait(t, ch))
		if got := rw.gh.mergedList(); !slices.Equal(got, []string{headA + " squash"}) {
			t.Fatalf("merged = %q", got)
		}
	})

	t.Run("origin URL with a token", func(t *testing.T) {
		tcs := p.connect(t, p.mustRegister(t, "lab-token", tokenRepo).Token)
		ch := toolAsync(tcs, "pr_comment", prArgs(map[string]any{"number": 3, "body": "token repo"}))
		pv := s.pendingOne(t)
		raw := jsonOf(t, pv)
		rw.assertClean(t, "pending view", raw, prTokenSecret)
		if pv.Facts["url"] != shownURL {
			t.Fatalf("pending url = %q", pv.Facts["url"])
		}
		n := rw.notif.forApproval(t, pv.ID)
		_, page := httpDo(t, http.MethodGet, s.pageURL(t, n.URL), "", "")
		rw.assertClean(t, "approval page", page, prTokenSecret)
		s.decidePage(t, n.URL, "approve")
		mustText(t, toolAwait(t, ch))
		if _, comments := rf.seen(); len(comments) != 2 || comments[1] != "github.com/cwrau/proj|3|token repo" {
			t.Fatalf("comments = %q", comments)
		}
		for _, link := range p.link.rawArgs {
			rw.assertClean(t, "arguments sent by the proxy", string(link), prTokenSecret)
		}

		ctx, cancel := context.WithTimeout(context.Background(), remoteWait)
		defer cancel()
		forged := hostproto.PRCommentArgs{
			RepoURL: "https://alice:" + prTokenSecret + "@github.com/cwrau/proj.git", RepoPath: "/workspace", Remote: "origin", Number: 4, Body: "forged",
		}
		id, dl, err := h.client.Call(ctx, sess.RemoteID, hostproto.ToolPRComment, forged)
		if err == nil {
			st, perr := h.client.Poll(ctx, id, dl)
			if perr != nil || st.State != hostproto.StateFailed {
				t.Fatalf("a URL with a token was accepted by the main gatekeeper: %+v %v", st, perr)
			}
			rw.assertClean(t, "refusal", st.Error, prTokenSecret)
		}
		if n := len(s.pendingList(t)); n != 0 {
			t.Fatalf("a URL with a token became an approval: %d pending", n)
		}
		if _, comments := rf.seen(); len(comments) != 2 {
			t.Fatalf("a forged comment reached the forge: %q", comments)
		}
		rw.assertClean(t, "audit file", rw.auditText(t), prTokenSecret)
	})

	t.Run("hostile repository config", func(t *testing.T) {
		hostile := rw.newRepo(t, "proj-hostile", cleanOrigin)
		for key, name := range map[string]string{"core.fsmonitor": "fsmonitor", "core.sshCommand": "ssh", "core.gitProxy": "proxy", "core.pager": "pager"} {
			sh(t, hostile, "config", key, "sh -c 'touch "+filepath.Join(rw.markers, name)+"'")
		}
		hcs := p.connect(t, p.mustRegister(t, "lab-hostile", hostile).Token)
		res := toolDo(t, hcs, "pr_create", prArgs(map[string]any{"title": "feat: hostile", "body": "b", "base": "main", "head": "feat/h"}))
		t.Logf("hostile pr_create: error=%v text=%q", res.IsError, textOf(res))
		rw.assertPathFree(t, textOf(res))
		if got := listDir(t, rw.markers); len(got) != 0 {
			t.Fatalf("hostile config executed something: %v", got)
		}
	})
	rw.assertNoSecretsLogged()
}

func TestRemoteP2RevocationAndIsolation(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: []any{
		mcpRule("write needs a human", 2, "mcp:stub/write", nil),
		mcpRule("stub open", 0, "mcp:stub/.*", nil),
		map[string]any{
			"name": "remote comments need a human", "tier": 2,
			"match": map[string]any{"tools": map[string]any{
				"pr_comment": map[string]any{"facts": map[string]any{"session_host": hostA}},
			}},
		},
	}})
	s := rw.startHostsWith(t, forgeOpt(newRecForge(rw.gh)))
	a := rw.enroll(t, s, hostA)
	b := rw.enroll(t, s, hostB)
	pa := rw.newProxy(t, a)
	repo := rw.newRepo(t, "proj", cleanOrigin)
	marker := stubMarker(t)
	if _, err := s.admin.SetHostUpstreams(hostA, stubDefs(t, marker, "1")); err != nil {
		t.Fatal(err)
	}
	sess := pa.mustRegister(t, "lab", repo, stubName)
	up := pa.connectUp(t, sess.Token, stubName)
	core := pa.connect(t, sess.Token)
	started := whoami(t, up)
	if !hasPID(marker, started.PID) {
		t.Fatalf("stub did not start: %+v", started)
	}

	t.Run("host B sees nothing of host A", func(t *testing.T) {
		bs := hostSigner(b)
		ghost := "0123456789abcdef"
		for _, tc := range []struct{ method, path string }{
			{"GET", hostproto.UpstreamsPath(sess.RemoteID)},
			{"GET", hostproto.UpstreamToolsPath(sess.RemoteID, stubName)},
		} {
			code, body := rawHostCall(t, s.addrs.Hosts, &bs, tc.method, tc.path, nil)
			gcode, gbody := rawHostCall(t, s.addrs.Hosts, &bs, tc.method, strings.Replace(tc.path, sess.RemoteID, ghost, 1), nil)
			if code != http.StatusNotFound || code != gcode || body != gbody {
				t.Fatalf("%s %s: %d %q, nonexistent session: %d %q", tc.method, tc.path, code, body, gcode, gbody)
			}
		}
		code, body := hostCall(t, s, b, sess.RemoteID, "mcp:stub/echo", map[string]any{"text": "stolen"})
		gcode, gbody := hostCall(t, s, b, ghost, "mcp:stub/echo", map[string]any{"text": "stolen"})
		if code != http.StatusNotFound || code != gcode || body != gbody {
			t.Fatalf("call on A's session: %d %q, nonexistent session: %d %q", code, body, gcode, gbody)
		}
		if got := rw.auditFor(t, sess.RemoteID, "mcp:stub/echo"); len(got) != 0 {
			t.Fatalf("B's call on A's session reached the gate: %+v", got)
		}
	})

	t.Run("revoking the host cancels pending calls and closes the process", func(t *testing.T) {
		chUp := toolAsync(up, "write", map[string]any{})
		chPR := toolAsync(core, "pr_comment", prArgs(map[string]any{"number": 5, "body": "pending"}))
		waitPending(t, s, 2)
		start := time.Now()
		if err := s.admin.RevokeHost(hostA); err != nil {
			t.Fatal(err)
		}
		for name, ch := range map[string]<-chan callResult{"mcp write": chUp, "pr_comment": chPR} {
			res := toolAwait(t, ch)
			if !res.IsError {
				t.Fatalf("%s survived the revocation: %q", name, textOf(res))
			}
			rw.assertPathFree(t, textOf(res))
		}
		if d := time.Since(start); d > 15*time.Second {
			t.Fatalf("pending calls took %s to be cancelled", d)
		}
		if l := s.pendingList(t); len(l) != 0 {
			t.Fatalf("pending after the revocation: %+v", l)
		}
		eventually(t, "the stdio process survived the revocation", func() bool { return !pidAlive(started.PID) && len(markerPIDs(marker)) == 0 })
		res := toolDo(t, up, "echo", map[string]any{"text": "after"})
		if !res.IsError || !strings.Contains(textOf(res), "authentication failed") {
			t.Fatalf("call after the revocation = %v %q", res.IsError, textOf(res))
		}
	})
	rw.assertNoSecretsLogged()
}

func TestRemoteP2ProcessQuotaPerHost(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: stubTier0()})
	rw.reconfigure(t, withHostProcesses(hostA, 2))
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	h.client.RetryBase = 10 * time.Millisecond
	h.client.RetryMax = 20 * time.Millisecond
	p := rw.newProxy(t, h)
	repo := rw.newRepo(t, "proj", "")
	marker := stubMarker(t)
	if _, err := s.admin.SetHostUpstreams(hostA, stubDefs(t, marker, "1")); err != nil {
		t.Fatal(err)
	}
	var sessions []*mcpSession
	for _, label := range []string{"one", "two", "three"} {
		sessions = append(sessions, &mcpSession{label: label, cs: p.connectUp(t, p.mustRegister(t, label, repo, stubName).Token, stubName)})
	}
	for _, ms := range sessions[:2] {
		if info := whoami(t, ms.cs); info.Secret != stubSecret {
			t.Fatalf("%s: %+v", ms.label, info)
		}
	}
	if tools := listTools(t, sessions[2].cs); len(tools) != 0 {
		t.Fatalf("the third session lists %d tools although its process cannot start", len(tools))
	}
	list, err := s.admin.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	var thirdID string
	for _, v := range list {
		if strings.HasSuffix(v.Label, "/three") {
			thirdID = v.ID
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), remoteWait)
	defer cancel()
	id, dl, err := h.client.Call(ctx, thirdID, "mcp:stub/whoami", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	st, err := h.client.Poll(ctx, id, dl)
	if err != nil || st.State != hostproto.StateFailed || !strings.Contains(strings.ToLower(st.Error), "capacity") {
		t.Fatalf("third session call = %+v, %v; want the capacity error", st, err)
	}
	if r := <-toolAsync(sessions[2].cs, "whoami", map[string]any{}); r.err == nil && !r.res.IsError {
		t.Fatalf("third session call succeeded: %q", textOf(r.res))
	}
	local := rw.register(t, s, "local-agent")
	if _, err := s.admin.SetUpstreams(local.ID, stubDefs(t, marker, "1")); err != nil {
		t.Fatal(err)
	}
	lcs := connectAt(t, s, "/mcp/"+stubName, local.Token)
	if info := whoami(t, lcs); info.Secret != stubSecret {
		t.Fatalf("local session: %+v", info)
	}
	if n := len(markerPIDs(marker)); n != 3 {
		t.Fatalf("stub processes = %d, want 3 (two of the host, one local)", n)
	}
}

type mcpSession struct {
	label string
	cs    *mcp.ClientSession
}

func TestRemoteP2TunnelDown(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: stubTier0()})
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	c := remoteproxy.NewClient(h.id)
	c.RetryBase = 10 * time.Millisecond
	c.RetryMax = 20 * time.Millisecond
	p := rw.newProxyWith(t, h, c)
	repo := rw.newRepo(t, "proj", cleanOrigin)
	marker := stubMarker(t)
	if _, err := s.admin.SetHostUpstreams(hostA, stubDefs(t, marker, "1")); err != nil {
		t.Fatal(err)
	}
	sess := p.mustRegister(t, "lab", repo, stubName)
	up := p.connectUp(t, sess.Token, stubName)
	core := p.connect(t, sess.Token)
	if got := mustText(t, toolDo(t, up, "echo", map[string]any{"text": "warm"})); got != "echo:warm" {
		t.Fatalf("warm-up call = %q", got)
	}
	if err := s.stop(); err != nil {
		t.Fatal(err)
	}
	if !dialFails(s.addrs.Hosts) {
		t.Fatal("the hostlink listener still accepts connections")
	}
	const want = "main gatekeeper unreachable, retry later"
	for name, run := range map[string]func() *mcp.CallToolResult{
		"mcp call": func() *mcp.CallToolResult { return toolDo(t, up, "echo", map[string]any{"text": "x"}) },
		"pr_create": func() *mcp.CallToolResult {
			return toolDo(t, core, "pr_create", prArgs(map[string]any{"title": "feat: x", "body": "b", "base": "main", "head": "feat/x"}))
		},
	} {
		start := time.Now()
		res := run()
		if !res.IsError || textOf(res) != want {
			t.Fatalf("%s: %v %q", name, res.IsError, textOf(res))
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("%s took %s to notice the tunnel is down", name, d)
		}
	}
}

func TestRemoteP2RegressionCommitAndLocalFlows(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: stubTier0()})
	rf := newRecForge(rw.gh)
	s := rw.startHostsWith(t, forgeOpt(rf))
	h := rw.enroll(t, s, hostA)
	p := rw.newProxy(t, h)
	repo := rw.newRepo(t, "proj", cleanOrigin)
	marker := stubMarker(t)
	if _, err := s.admin.SetHostUpstreams(hostA, stubDefs(t, marker, "1")); err != nil {
		t.Fatal(err)
	}
	sess := p.mustRegister(t, "lab", repo, stubName)

	oldHead := sh(t, repo, "rev-parse", "HEAD")
	stageFile(t, repo, "a.txt", "from the sandbox\n")
	text := p.mustCommit(t, sess.Token, "feat: remote commit still works")
	newHead := sh(t, repo, "rev-parse", "HEAD")
	if newHead == oldHead || !strings.HasPrefix(text, "[main "+newHead[:12]+"] feat: remote commit still works") {
		t.Fatalf("remote commit: head %s -> %s, summary %q", oldHead, newHead, text)
	}
	rw.verify(t, repo, newHead, workName, workEmail)

	local := rw.register(t, s, "local-agent")
	if _, err := s.admin.SetUpstreams(local.ID, stubDefs(t, marker, "1")); err != nil {
		t.Fatal(err)
	}
	lcs := connectAt(t, s, "/mcp/"+stubName, local.Token)
	if got := mustText(t, toolDo(t, lcs, "echo", map[string]any{"text": "local"})); got != "echo:local" {
		t.Fatalf("local /mcp/stub = %q", got)
	}
	core := connect(t, s, local.Token)
	sh(t, rw.proj, "switch", "-q", "-c", "feat/x")
	rw.stage(t, "b.txt", "local\n")
	mustSucceed(t, call(t, core, "git_commit", commitArgs("feat: local commit")))
	out := mustSucceed(t, call(t, core, "pr_create", map[string]any{
		"repo_path": "/workspace", "remote": "fork", "title": "feat: local pr", "body": "b", "base": "main", "head": "feat/x",
	}))
	if !strings.Contains(out.Stdout, "https://github.com/cwrau/proj/pull/1") {
		t.Fatalf("local pr_create = %+v", out)
	}
	mustSucceed(t, call(t, core, "pr_comment", map[string]any{"repo_path": "/workspace", "remote": "fork", "number": 1, "body": "local comment"}))
	creates, comments := rf.seen()
	if !slices.Equal(creates, []string{"github.com/cwrau/proj|feat: local pr|b|main|feat/x|false"}) || !slices.Equal(comments, []string{"github.com/cwrau/proj|1|local comment"}) {
		t.Fatalf("forge saw %q %q", creates, comments)
	}
	if got := rw.decisions(t, "git_commit"); len(got) != 4 {
		t.Fatalf("git_commit audit = %q", got)
	}
}

func TestRemoteP2HTMLCharactersInArgumentsMatchALocalCall(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: []any{
		mcpRule("echo needs a human", 2, "mcp:stub/echo", nil),
		mcpRule("stub open", 0, "mcp:stub/.*", nil),
	}})
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	p := rw.newProxy(t, h)
	repo := rw.newRepo(t, "proj", "")
	marker := stubMarker(t)
	if _, err := s.admin.SetHostUpstreams(hostA, stubDefs(t, marker, "1")); err != nil {
		t.Fatal(err)
	}
	sess := p.mustRegister(t, "lab", repo, stubName)
	cs := p.connectUp(t, sess.Token, stubName)
	local := rw.register(t, s, "local-agent")
	if _, err := s.admin.SetUpstreams(local.ID, stubDefs(t, marker, "1")); err != nil {
		t.Fatal(err)
	}
	lcs := connectAt(t, s, "/mcp/"+stubName, local.Token)

	args := map[string]any{"text": "a && b <x> é"}
	var shown [2]map[string]string
	for i, c := range []*mcp.ClientSession{cs, lcs} {
		ch := toolAsync(c, "echo", args)
		pv := s.pendingOne(t)
		shown[i] = pv.Facts
		if err := s.admin.Decide(pv.ID, true); err != nil {
			t.Fatal(err)
		}
		if res := toolAwait(t, ch); res.IsError {
			t.Fatalf("call %d failed: %q", i, textOf(res))
		}
	}
	if shown[0]["arguments"] != shown[1]["arguments"] || !strings.Contains(shown[0]["arguments"], "a && b <x>") {
		t.Fatalf("approval text differs:\nremote %q\nlocal  %q", shown[0]["arguments"], shown[1]["arguments"])
	}
	r := rw.auditFor(t, sess.RemoteID, "mcp:stub/echo")
	l := rw.auditFor(t, local.ID, "mcp:stub/echo")
	if len(r) == 0 || len(l) == 0 || r[0].Facts["args_sha256"] != l[0].Facts["args_sha256"] {
		t.Fatalf("args_sha256 differs: remote %+v local %+v", r, l)
	}
}
