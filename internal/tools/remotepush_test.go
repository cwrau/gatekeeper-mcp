package tools

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
)

const (
	pushURL    = "https://example.test/me/proj.git"
	zeroBundle = "0000000000000000000000000000000000000000000000000000000000000000"
	aliceName  = "Alice Ünï"
	aliceMail  = "alice@example.org"
	aliceDate  = "1700000000 +0130"
)

type pushFx struct{ *remoteFx }

func newPushFx(t *testing.T, maxDiff int64) *pushFx {
	t.Helper()
	rf := newRemoteFixture(t, maxDiff)
	rf.deps.MaxDiffBytes = func(string) int64 { return maxDiff }
	p := &pushFx{rf}
	p.installPushHook(t, "#!/bin/sh\nexit 0\n")
	return p
}

func (p *pushFx) ctx() context.Context { return WithBundleSHA256(bg(), zeroBundle) }

func (p *pushFx) commit(t *testing.T, msg string, files map[string]string) string {
	t.Helper()
	for name, body := range files {
		mustWrite(t, filepath.Join(p.src, name), body, 0o644)
	}
	sh(t, p.src, "add", "-A")
	cmd := exec.Command("git", "-C", p.src, "commit", "-q", "--allow-empty", "-m", msg)
	cmd.Env = append(gitEnv(), "GIT_AUTHOR_NAME="+aliceName, "GIT_AUTHOR_EMAIL="+aliceMail, "GIT_AUTHOR_DATE="+aliceDate, "GIT_COMMITTER_DATE="+aliceDate)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("commit: %v\n%s", err, out)
	}
	return sh(t, p.src, "rev-parse", "HEAD")
}

func (p *pushFx) upload(t *testing.T) {
	t.Helper()
	bundle := filepath.Join(t.TempDir(), "b.bundle")
	sh(t, p.src, "bundle", "create", "-q", bundle, "main")
	if err := p.repo.Import(bg(), bundle); err != nil {
		t.Fatal(err)
	}
}

func (p *pushFx) args(tip string) hostproto.PushArgs {
	return hostproto.PushArgs{RepoID: remoteRepoID, RepoURL: pushURL, UploadID: strings.Repeat("a", 32), RepoPath: "/home/sandbox/proj",
		Remote: "fork", Branch: "feat/x", Tip: tip}
}

func (p *pushFx) push(t *testing.T, tip string) (PushResult, error) {
	t.Helper()
	return p.deps.RemotePush(p.ctx(), p.rsess, p.args(tip))
}

func (p *pushFx) mustPush(t *testing.T, tip string) PushResult {
	t.Helper()
	res, err := p.push(t, tip)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func (p *pushFx) remoteBranch(branch string) string {
	return execGit(p.bare, "rev-parse", "--verify", "-q", "refs/heads/"+branch)
}

func (p *pushFx) subs() []string { return p.runner.subcommands() }

func rawHeader(raw []byte, prefix string) []string {
	head, _, _ := bytes.Cut(raw, []byte("\n\n"))
	var out []string
	for l := range strings.SplitSeq(string(head), "\n") {
		if v, ok := strings.CutPrefix(l, prefix); ok {
			out = append(out, v)
		}
	}
	return out
}

func TestRemotePushResignsAnUnsignedChainAndKeepsAuthors(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: one\n\nbody line", map[string]string{"a.txt": "1\n"})
	c2 := p.commit(t, "feat: two", map[string]string{"b.txt": "2\n"})
	c3 := p.commit(t, "feat: three", map[string]string{"c.txt": "3\n"})
	p.upload(t)

	res := p.mustPush(t, c3)
	if len(res.Resigned) != 3 || res.NewTip == c3 || res.NewTip != res.Resigned[2].New {
		t.Fatalf("%+v", res)
	}
	olds := []string{c1, c2, c3}
	prev := ""
	for i, r := range res.Resigned {
		if r.Old != olds[i] || r.New == r.Old {
			t.Fatalf("entry %d: %+v", i, r)
		}
		oldRaw := []byte(sh(t, p.src, "cat-file", "commit", r.Old))
		if !slices.Equal(rawHeader(r.Object, "author "), rawHeader(oldRaw, "author ")) || !slices.Equal(rawHeader(r.Object, "tree "), rawHeader(oldRaw, "tree ")) {
			t.Fatalf("entry %d lost author or tree:\n%s\n---\n%s", i, r.Object, oldRaw)
		}
		if commitMessageOf(r.Object) != commitMessageOf(oldRaw)+"\n" {
			t.Fatalf("entry %d message differs", i)
		}
		wantParents := []string(nil)
		if prev != "" {
			wantParents = []string{prev}
		}
		if got := rawHeader(r.Object, "parent "); !slices.Equal(got, wantParents) {
			t.Fatalf("entry %d parents %v want %v", i, got, wantParents)
		}
		if cm := rawHeader(r.Object, "committer "); len(cm) != 1 || !strings.HasPrefix(cm[0], "Host <host@example.com> ") {
			t.Fatalf("committer %v", cm)
		}
		prev = r.New
		if !p.repo.IsSigned(r.New, "example-host", remoteRepoID) || p.repo.IsSigned(r.Old, "example-host", remoteRepoID) {
			t.Fatalf("signed table wrong for entry %d", i)
		}
	}
	if got := p.remoteBranch("feat/x"); got != res.NewTip {
		t.Fatalf("remote has %q, want %q", got, res.NewTip)
	}
	if got := sh(t, p.repo.Dir, "rev-parse", "refs/remotes/fork/feat/x"); got != res.NewTip {
		t.Fatalf("tracking ref %q", got)
	}
}

func TestRemotePushKeepsCommitsTheGatekeeperAlreadySigned(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: one", map[string]string{"a.txt": "1\n"})
	c2 := p.commit(t, "feat: two", map[string]string{"b.txt": "2\n"})
	p.upload(t)
	for _, c := range []string{c1, c2} {
		if err := p.repo.RecordSigned(c, "example-host", "h1", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	res := p.mustPush(t, c2)
	if len(res.Resigned) != 0 || res.NewTip != c2 {
		t.Fatalf("%+v", res)
	}
	if got := p.remoteBranch("feat/x"); got != c2 {
		t.Fatalf("remote has %q", got)
	}
}

func TestRemotePushOnlyRecreatesWhatIsUnsignedAndItsDescendants(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: one", map[string]string{"a.txt": "1\n"})
	c2 := p.commit(t, "feat: two", map[string]string{"b.txt": "2\n"})
	c3 := p.commit(t, "feat: three", map[string]string{"c.txt": "3\n"})
	p.upload(t)
	if err := p.repo.RecordSigned(c1, "example-host", "h1", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := p.repo.RecordSigned(c3, "example-host", "h1", time.Now()); err != nil {
		t.Fatal(err)
	}
	res := p.mustPush(t, c3)
	if len(res.Resigned) != 2 || res.Resigned[0].Old != c2 || res.Resigned[1].Old != c3 {
		t.Fatalf("%+v", res.Resigned)
	}
	if got := rawHeader(res.Resigned[0].Object, "parent "); !slices.Equal(got, []string{c1}) {
		t.Fatalf("a signed parent must stay: %v", got)
	}
}

func TestRemotePushSignaturesOfAnotherHostDoNotCount(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: one", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	if err := p.repo.RecordSigned(c1, "other-host", "h9", time.Now()); err != nil {
		t.Fatal(err)
	}
	if res := p.mustPush(t, c1); len(res.Resigned) != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestRemotePushNewBranchOffTheDefaultBranchOnlyResignsTheNewCommits(t *testing.T) {
	p := newPushFx(t, 0)
	base := p.commit(t, "chore: base", map[string]string{"a.txt": "base\n"})
	sh(t, p.src, "push", "-q", p.bare, "main")
	c1 := p.commit(t, "feat: one", map[string]string{"b.txt": "1\n"})
	c2 := p.commit(t, "feat: two", map[string]string{"c.txt": "2\n"})
	p.upload(t)
	res := p.mustPush(t, c2)
	if len(res.Resigned) != 2 || res.Resigned[0].Old != c1 || res.Resigned[1].Old != c2 {
		t.Fatalf("%+v", res.Resigned)
	}
	if got := rawHeader(res.Resigned[0].Object, "parent "); !slices.Equal(got, []string{base}) {
		t.Fatalf("parent %v, want the unchanged default branch tip %s", got, base)
	}
	if got := sh(t, p.repo.Dir, "rev-parse", "refs/remotes/fork/main"); got != base {
		t.Fatalf("default branch tracking ref %q", got)
	}
}

func TestRemotePushExistingBranchUsesItsTrackingTipAsTheBoundary(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: one", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	first := p.mustPush(t, c1)
	sh(t, p.src, "fetch", "-q", p.bare, "feat/x:refs/heads/feat/x")
	sh(t, p.src, "switch", "-q", "-C", "main", first.NewTip)
	c2 := p.commit(t, "feat: two", map[string]string{"b.txt": "2\n"})
	p.upload(t)
	res := p.mustPush(t, c2)
	if len(res.Resigned) != 1 || res.Resigned[0].Old != c2 {
		t.Fatalf("%+v", res.Resigned)
	}
	if got := rawHeader(res.Resigned[0].Object, "parent "); !slices.Equal(got, []string{first.NewTip}) {
		t.Fatalf("parent %v", got)
	}
}

func TestRemotePushRootCommit(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "chore: root", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	res := p.mustPush(t, c1)
	if len(res.Resigned) != 1 || len(rawHeader(res.Resigned[0].Object, "parent ")) != 0 {
		t.Fatalf("%+v", res)
	}
	if p.remoteBranch("feat/x") != res.NewTip {
		t.Fatal("not pushed")
	}
}

func TestRemotePushMergeCommitKeepsBothMappedParents(t *testing.T) {
	p := newPushFx(t, 0)
	base := p.commit(t, "chore: base", map[string]string{"a.txt": "base\n"})
	sh(t, p.src, "switch", "-q", "-c", "side")
	side := p.commit(t, "feat: side", map[string]string{"s.txt": "s\n"})
	sh(t, p.src, "switch", "-q", "main")
	mainC := p.commit(t, "feat: main", map[string]string{"m.txt": "m\n"})
	cmd := exec.Command("git", "-C", p.src, "merge", "-q", "--no-ff", "-m", "merge side", "side")
	cmd.Env = gitEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	merge := sh(t, p.src, "rev-parse", "HEAD")
	p.upload(t)
	res := p.mustPush(t, merge)
	if len(res.Resigned) != 4 {
		t.Fatalf("%d entries", len(res.Resigned))
	}
	idx := map[string]string{}
	for _, r := range res.Resigned {
		idx[r.Old] = r.New
	}
	last := res.Resigned[3]
	if last.Old != merge || !slices.Equal(rawHeader(last.Object, "parent "), []string{idx[mainC], idx[side]}) || idx[base] == "" {
		t.Fatalf("merge parents %v, map %v", rawHeader(last.Object, "parent "), idx)
	}
}

func TestRemotePushAboveTheResignCapIsRefusedAndNothingIsDone(t *testing.T) {
	p := newPushFx(t, 0)
	p.cfg.RemoteHosts = map[string]policy.RemoteHost{"example-host": {MaxResign: 2}}
	var tip string
	for i := range 3 {
		tip = p.commit(t, "feat: n"+string(rune('a'+i)), map[string]string{"f" + string(rune('a'+i)): "x\n"})
	}
	p.upload(t)
	_, err := p.push(t, tip)
	if err == nil || err.Error() != "rejected: "+msgTooManyResign {
		t.Fatalf("err = %v", err)
	}
	if p.remoteBranch("feat/x") != "" || slices.Contains(p.subs(), "commit-tree") {
		t.Fatalf("work was done: %v", p.subs())
	}
	if recs := p.toolRecords(t, "git_push"); len(recs) == 0 || recs[len(recs)-1].Decision != "denied" {
		t.Fatalf("records %+v", recs)
	}
}

func TestRemotePushDefaultAndHardMaximumOfResignIs50(t *testing.T) {
	p := newPushFx(t, 0)
	p.cfg.RemoteHosts = map[string]policy.RemoteHost{"example-host": {MaxResign: 500}}
	var tip string
	for i := range 51 {
		tip = p.commit(t, "feat: c", map[string]string{"f": strings.Repeat("x", i+1)})
	}
	p.upload(t)
	if _, err := p.push(t, tip); err == nil || !strings.Contains(err.Error(), msgTooManyResign) {
		t.Fatalf("err = %v", err)
	}
	if p.remoteBranch("feat/x") != "" {
		t.Fatal("pushed")
	}
}

func TestRemotePushRefusesAHugeDiffBeforeAnything(t *testing.T) {
	p := newPushFx(t, 2048)
	c1 := p.commit(t, "feat: big", map[string]string{"big.txt": strings.Repeat("0123456789\n", 1000)})
	p.upload(t)
	_, err := p.push(t, c1)
	if err == nil || err.Error() != "rejected: the change is too large to record and sign" {
		t.Fatalf("err = %v", err)
	}
	if p.remoteBranch("feat/x") != "" || slices.Contains(p.subs(), "commit-tree") || slices.Contains(p.subs(), "push") {
		t.Fatalf("work was done: %v", p.subs())
	}
	r := p.lastRecord(t, "git_push")
	if r.Decision != "denied" || r.SessionID != "h1" {
		t.Fatalf("%+v", r)
	}
}

func TestRemotePushRefusesWhenTheDiffsTogetherExceedTheCap(t *testing.T) {
	p := newPushFx(t, 3000)
	p.commit(t, "feat: a", map[string]string{"a.txt": strings.Repeat("0123456789\n", 120)})
	c2 := p.commit(t, "feat: b", map[string]string{"b.txt": strings.Repeat("0123456789\n", 120)})
	p.upload(t)
	if _, err := p.push(t, c2); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("err = %v", err)
	}
	if p.remoteBranch("feat/x") != "" {
		t.Fatal("pushed")
	}
}

func TestRemotePushStoresEveryRecreatedDiffBeforeTheDecision(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "one\n"})
	c2 := p.commit(t, "feat: b", map[string]string{"a.txt": "two\n"})
	p.upload(t)
	d1, err := p.repo.Diff(bg(), "", sh(t, p.src, "rev-parse", c1+"^{tree}"))
	if err != nil {
		t.Fatal(err)
	}
	d2, err := p.repo.Diff(bg(), c1, sh(t, p.src, "rev-parse", c2+"^{tree}"))
	if err != nil {
		t.Fatal(err)
	}
	p.mustPush(t, c2)
	for _, d := range []scratch.Patch{d1, d2} {
		got := readStoredDiff(t, p.hostDiffDir(), d.SHA256)
		if !bytes.Equal(got, d.Bytes) {
			t.Fatalf("stored diff %s differs", d.SHA256)
		}
	}
	recs := p.toolRecords(t, "git_push")
	dec := recs[0]
	if dec.Phase != "decision" || dec.Facts["resign_count"] != "2" || dec.Facts["new_commits"] != "2" || len(dec.Facts["resign_diffs_sha256"]) != 64 ||
		dec.Facts["session_host"] != "example-host" || dec.Facts["repo_id"] != remoteRepoID || dec.Facts["repo_url"] != "example.test/me/proj.git" && dec.Facts["repo_url"] != pushURL ||
		dec.Facts["branch"] != "feat/x" || dec.Facts["tip"] != c2 || dec.Facts["bundle_sha256"] != zeroBundle || dec.Facts["force"] != "false" || dec.Facts["remote_tip"] != noRemoteBranch {
		t.Fatalf("decision facts %+v", dec.Facts)
	}
	if !strings.Contains(dec.Facts["commits"], c1[:7]+" feat: a") || !strings.Contains(dec.Facts["commits"], c2[:7]+" feat: b") {
		t.Fatalf("commits fact %q", dec.Facts["commits"])
	}
	last := recs[len(recs)-1]
	if last.Phase != "result" || last.Decision != "executed" || !strings.Contains(last.Facts["resigned"], c1[:7]) || last.Facts["bundle_sha256"] != zeroBundle {
		t.Fatalf("result %+v", last)
	}
}

func TestRemotePushCommitListIsSanitisedAndBounded(t *testing.T) {
	p := newPushFx(t, 0)
	p.commit(t, "feat: evil\x1b[31m red \u202eRTL\ttab", map[string]string{"a.txt": "1\n"})
	tip := p.commit(t, strings.Repeat("long ", 400), map[string]string{"b.txt": "1\n"})
	p.upload(t)
	p.mustPush(t, tip)
	facts := p.toolRecords(t, "git_push")[0].Facts["commits"]
	for _, r := range facts {
		if r < 0x20 && r != '\n' || r == 0x7f || r == 0x1b || r == 0x202e {
			t.Fatalf("control character %q in %q", r, facts)
		}
	}
	if strings.Count(facts, "\n") > 50 || len(facts) > 8<<10 {
		t.Fatalf("unbounded commits fact: %d bytes", len(facts))
	}
}

func TestRemotePushDeniedByPolicyDoesNoWork(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	a := p.args(c1)
	a.RepoURL = "https://example.test/stranger/proj.git"
	before := len(p.subs())
	_, err := p.deps.RemotePush(p.ctx(), p.rsess, a)
	if !errors.Is(err, gate.ErrDenied) {
		t.Fatalf("err = %v", err)
	}
	if after := p.subs(); len(after) != before {
		t.Fatalf("git ran for a denied push: %v", after[before:])
	}
	r := p.lastRecord(t, "git_push")
	if r.Decision != "denied" || r.Facts["diff_stat"] != "" || r.Facts["resign_diffs_sha256"] != "" {
		t.Fatalf("%+v", r)
	}
	if entries, _ := os.ReadDir(p.hostDiffDir()); len(entries) != 0 {
		t.Fatalf("diffs stored for a denied push: %v", entries)
	}
}

func TestRemotePushOfAnInactiveSessionDoesNoWork(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	p.deps.Gate.Active = func(string) bool { return false }
	before := len(p.subs())
	if _, err := p.push(t, c1); !errors.Is(err, gate.ErrInactive) {
		t.Fatalf("err = %v", err)
	}
	if len(p.subs()) != before || p.remoteBranch("feat/x") != "" {
		t.Fatalf("work for an inactive session: %v", p.subs())
	}
}

func TestRemotePushWithoutUploadRefusesATipThatIsNotAKnownTip(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	loose := sh(t, p.repo.Dir, "commit-tree", "-m", "loose", sh(t, p.src, "rev-parse", c1+"^{tree}"))
	const want = "rejected: tip is not available: upload it first"
	if _, err := p.deps.RemotePush(bg(), p.rsess, p.args(loose)); err == nil || err.Error() != want {
		t.Fatalf("loose commit: err = %v", err)
	}
	if _, err := p.deps.RemotePush(bg(), p.rsess, p.args(strings.Repeat("e", 40))); err == nil || err.Error() != want {
		t.Fatalf("missing tip: err = %v", err)
	}
	if p.remoteBranch("feat/x") != "" || slices.Contains(p.subs(), "fetch") {
		t.Fatalf("work was done: %v", p.subs())
	}
}

func TestRemotePushRightAfterARemoteCommitNeedsNoUpload(t *testing.T) {
	p := newPushFx(t, 0)
	_, t1 := p.commitSource(t, map[string]string{"a.txt": "one\n"})
	res, err := p.deps.RemoteCommit(bg(), p.rsess, p.remoteFx.args("", t1))
	if err != nil {
		t.Fatal(err)
	}
	out, err := p.deps.RemotePush(bg(), p.rsess, p.args(res.SHA))
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Resigned) != 0 || out.NewTip != res.SHA || p.remoteBranch("feat/x") != res.SHA {
		t.Fatalf("%+v", out)
	}
	if r := p.toolRecords(t, "git_push")[0]; r.Facts["bundle_sha256"] != "" {
		t.Fatalf("facts %+v", r.Facts)
	}
}

func TestRemotePushWithAnUploadAuditsTheBundleHash(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	p.mustPush(t, c1)
	if r := p.toolRecords(t, "git_push")[0]; r.Facts["bundle_sha256"] != zeroBundle {
		t.Fatalf("facts %+v", r.Facts)
	}
}

func TestRemotePushTipThatWasNeverUploaded(t *testing.T) {
	p := newPushFx(t, 0)
	p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	_, err := p.push(t, strings.Repeat("e", 40))
	if err == nil || !strings.Contains(err.Error(), "tip is not available: upload it first") {
		t.Fatalf("err = %v", err)
	}
}

func TestRemotePushInputValidation(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	cases := map[string]func(*hostproto.PushArgs){
		"remote name":     func(a *hostproto.PushArgs) { a.Remote = "-x" },
		"empty remote":    func(a *hostproto.PushArgs) { a.Remote = "" },
		"branch":          func(a *hostproto.PushArgs) { a.Branch = "a..b" },
		"branch HEAD":     func(a *hostproto.PushArgs) { a.Branch = "HEAD" },
		"branch refs":     func(a *hostproto.PushArgs) { a.Branch = "refs/heads/x" },
		"short tip":       func(a *hostproto.PushArgs) { a.Tip = "abc" },
		"upper tip":       func(a *hostproto.PushArgs) { a.Tip = strings.ToUpper(c1) },
		"repo id":         func(a *hostproto.PushArgs) { a.RepoID = "x" },
		"credentials":     func(a *hostproto.PushArgs) { a.RepoURL = "https://u:secret@example.test/me/proj.git" },
		"scheme":          func(a *hostproto.PushArgs) { a.RepoURL = "file:///etc" },
		"config key":      func(a *hostproto.PushArgs) { a.Config = map[string]string{"credential.helper": "!x"} },
		"repo path ctrl":  func(a *hostproto.PushArgs) { a.RepoPath = "/a\nb" },
		"too many config": func(a *hostproto.PushArgs) { a.Config = manyConfig(100) },
	}
	for name, mod := range cases {
		a := p.args(c1)
		mod(&a)
		if _, err := p.deps.RemotePush(p.ctx(), p.rsess, a); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: credentials echoed: %v", name, err)
		}
	}
	if p.remoteBranch("feat/x") != "" {
		t.Fatal("something was pushed")
	}
	for _, r := range p.toolRecords(t, "git_push") {
		for _, v := range r.Facts {
			if strings.Contains(v, "secret") {
				t.Fatalf("credentials audited: %+v", r)
			}
		}
	}
}

func manyConfig(n int) map[string]string {
	m := map[string]string{}
	for i := range n {
		m["user.k"+strings.Repeat("a", i%5)+string(rune('a'+i%26))+string(rune('a'+i/26))] = "v"
	}
	return m
}

func TestRemotePushNeedsAHostSession(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	if _, err := p.deps.RemotePush(p.ctx(), p.sess, p.args(c1)); err == nil {
		t.Fatal("a local session was accepted")
	}
}

func TestRemotePushSessionHostReachesThePolicy(t *testing.T) {
	p := newPushFx(t, 0)
	p.prependRules(t, "  - name: this host\n    tier: deny\n    match:\n      tools:\n        git_push:\n          facts:\n            session_host: example-host\n")
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	if _, err := p.push(t, c1); !errors.Is(err, gate.ErrDenied) {
		t.Fatalf("err = %v", err)
	}
}

func TestRemotePushWithoutAnIdentityBindingIsRefusedWithAFixedText(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	mgr, err := scratch.NewManager(filepath.Join(p.root, "state2"), func(string) (scratch.Config, bool) {
		return scratch.Config{MaxDiffBytes: 1 << 20}, true
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	p.deps.Scratch = mgr
	_, perr := p.push(t, c1)
	if perr == nil || perr.Error() != "rejected: "+scratch.ErrNoIdentity.Error() {
		t.Fatalf("err = %v", perr)
	}
	if slices.Contains(p.subs(), "fetch") || slices.Contains(p.subs(), "push") {
		t.Fatalf("network work without an identity binding: %v", p.subs())
	}
}

func TestRemotePushScratchFailuresAreFixedTexts(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	p.deps.Scratch = nil
	_, err := p.push(t, c1)
	if err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("err = %v", err)
	}
}

func (p *pushFx) hookSetup(t *testing.T) (c1, logPath string) {
	t.Helper()
	p.commit(t, "chore: base", map[string]string{"a.txt": "base\n"})
	sh(t, p.src, "push", "-q", p.bare, "main")
	c1 = p.commit(t, "feat: one", map[string]string{"b.txt": "1\n"})
	p.upload(t)
	logPath = filepath.Join(p.root, "hook.log")
	hook := filepath.Join(p.root, "pre-push.sh")
	mustWrite(t, hook, "#!/bin/sh\n{ echo \"remote=$1\"; git for-each-ref --format='%(refname)=%(objectname)' refs/remotes; } >> "+logPath+"\n", 0o755)
	p.writeGlobalConfig(t, "[hook \"gk\"]\n\tevent = pre-push\n\tcommand = "+hook+"\n")
	return c1, logPath
}

func TestRemotePushPreHookRunsWithHostGitHooksNone(t *testing.T) {
	p := newPushFx(t, 0)
	c1, logPath := p.hookSetup(t)
	p.cfg.GitHooks = "host"
	p.cfg.RemoteHosts = map[string]policy.RemoteHost{"example-host": {GitHooks: "none"}}
	p.mustPush(t, c1)
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("the pre-push hook did not run with git_hooks none (%v)", err)
	}
}

func TestRemotePushPreHookRunsWhenTheGlobalSettingIsNone(t *testing.T) {
	p := newPushFx(t, 0)
	c1, logPath := p.hookSetup(t)
	p.cfg.GitHooks = "none"
	p.cfg.RemoteHosts = map[string]policy.RemoteHost{"example-host": {GitHooks: "inherit"}}
	p.mustPush(t, c1)
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("the pre-push hook did not run with the global git_hooks none (%v)", err)
	}
}

func TestRemotePushPreHookSeesTheTrackingRefsWithInherit(t *testing.T) {
	p := newPushFx(t, 0)
	c1, logPath := p.hookSetup(t)
	p.inheritHostHooks()
	p.mustPush(t, c1)
	got := string(readFile(t, logPath))
	base := sh(t, p.bare, "rev-parse", "refs/heads/main")
	if !strings.Contains(got, "remote=fork") || !strings.Contains(got, "refs/remotes/fork/main="+base) {
		t.Fatalf("hook saw %q", got)
	}
}

func TestRemotePushScratchWorkTreeIsEmptyWhilePushHooksRun(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: one", map[string]string{"b.txt": "1\n"})
	p.upload(t)
	mustWrite(t, filepath.Join(p.repo.Dir, "remote-chosen.txt"), "x", 0o644)
	logPath := filepath.Join(p.root, "ls.log")
	hook := filepath.Join(p.root, "pre-push.sh")
	mustWrite(t, hook, "#!/bin/sh\nls -A >> "+logPath+"\n", 0o755)
	p.writeGlobalConfig(t, "[hook \"gk\"]\n\tevent = pre-push\n\tcommand = "+hook+"\n")
	p.inheritHostHooks()
	p.mustPush(t, c1)
	got := strings.Fields(string(readFile(t, logPath)))
	if len(got) == 0 || slices.ContainsFunc(got, func(s string) bool { return s != ".git" }) {
		t.Fatalf("work tree during the hook: %q", got)
	}
}

func TestRemotePushFailingPreHookBlocksThePushAndShowsOnlyHookStderrWithInherit(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: one", map[string]string{"b.txt": "1\n"})
	p.upload(t)
	hook := filepath.Join(p.root, "pre-push.sh")
	mustWrite(t, hook, "#!/bin/sh\nprintf '  ERROR policy-says-no here\\n' >&2\nexit 1\n", 0o755)
	p.writeGlobalConfig(t, "[hook \"gk\"]\n\tevent = pre-push\n\tcommand = "+hook+"\n")
	p.inheritHostHooks()
	res, err := p.push(t, c1)
	if err == nil || !strings.Contains(err.Error(), "policy-says-no") || len(res.Resigned) != 0 || res.NewTip != "" {
		t.Fatalf("res %+v err %v", res, err)
	}
	if p.remoteBranch("feat/x") != "" {
		t.Fatal("pushed past a failing hook")
	}
	p.cfg.RemoteHosts = map[string]policy.RemoteHost{"example-host": {GitHooks: "none"}}
	if _, err := p.push(t, c1); err == nil || !strings.Contains(err.Error(), "policy-says-no") {
		t.Fatalf("git_hooks none switched the pre-push hook off: %v", err)
	}
}

func TestRemotePushFailureDoesNotLeakGitOutput(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: one", map[string]string{"b.txt": "1\n"})
	p.upload(t)
	hook := filepath.Join(p.bare, "hooks", "pre-receive")
	mustWrite(t, hook, "#!/bin/sh\necho SECRET-FORGE-DETAIL >&2\nexit 1\n", 0o755)
	_, err := p.push(t, c1)
	if err == nil || strings.Contains(err.Error(), "SECRET-FORGE-DETAIL") || err.Error() != "rejected: "+msgPushFailed && !strings.Contains(err.Error(), msgPushFailed) {
		t.Fatalf("err = %v", err)
	}
	r := p.lastRecord(t, "git_push")
	if r.Decision != "failed" || !strings.Contains(r.Error, "SECRET-FORGE-DETAIL") {
		t.Fatalf("the detail belongs into the audit: %+v", r)
	}
}

func forcePushFx(t *testing.T) (*pushFx, string, string) {
	t.Helper()
	p := newPushFx(t, 0)
	a := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	first := p.mustPush(t, a)
	sh(t, p.src, "checkout", "-q", "--orphan", "other")
	b := p.commit(t, "feat: other history", map[string]string{"z.txt": "z\n"})
	sh(t, p.src, "branch", "-q", "-M", "main")
	p.upload(t)
	return p, first.NewTip, b
}

func countSub(p *pushFx, sub string) int {
	n := 0
	for _, s := range p.subs() {
		if s == sub {
			n++
		}
	}
	return n
}

func forceAsync(p *pushFx, tip string) chan error {
	done := make(chan error, 1)
	go func() {
		a := p.args(tip)
		a.Force = true
		_, err := p.deps.RemotePush(p.ctx(), p.rsess, a)
		done <- err
	}()
	return done
}

func TestRemoteForcePushNeedsApprovalAndShowsTheRemoteTip(t *testing.T) {
	p, remoteTip, b := forcePushFx(t)
	done := forceAsync(p, b)
	id := p.approvalID(t)
	v := p.fixture.mgr.PendingViews()
	if len(v) != 1 || v[0].Desc.Facts["remote_tip"] != remoteTip || v[0].Desc.Facts["tip"] != b || v[0].Desc.Facts["force"] != "true" {
		t.Fatalf("pending %+v", v)
	}
	if err := p.fixture.mgr.DecideID(id, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := p.remoteBranch("feat/x"); got == remoteTip || got == "" {
		t.Fatalf("remote %q", got)
	}
}

func TestRemoteForcePushRemoteMovedDuringApprovalIsRefused(t *testing.T) {
	p, _, b := forcePushFx(t)
	pushes := countSub(p, "push")
	done := forceAsync(p, b)
	id := p.approvalID(t)
	clone, c := newClone(t)
	cmd := exec.Command("git", "-C", clone, "push", "-q", "--force", p.bare, "main:feat/x")
	cmd.Env = gitEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if err := p.fixture.mgr.DecideID(id, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, gate.ErrStateChanged) {
		t.Fatalf("err = %v", err)
	}
	if got := p.remoteBranch("feat/x"); got != c {
		t.Fatalf("remote overwritten: %s", got)
	}
	if countSub(p, "push") != pushes {
		t.Fatal("git push ran after the state changed")
	}
}

func TestRemoteForcePushLeaseHoldsIfTheRemoteMovesAfterTheCheck(t *testing.T) {
	p, _, b := forcePushFx(t)
	clone, c := newClone(t)
	p.runner.mu.Lock()
	p.runner.before = func(sub string) {
		if sub == "push" {
			cmd := exec.Command("git", "-C", clone, "push", "-q", "--force", p.bare, "main:feat/x")
			cmd.Env = gitEnv()
			_ = cmd.Run()
		}
	}
	p.runner.mu.Unlock()
	done := forceAsync(p, b)
	id := p.approvalID(t)
	if err := p.fixture.mgr.DecideID(id, true, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("force push succeeded over a moved remote")
	}
	if got := p.remoteBranch("feat/x"); got != c {
		t.Fatalf("remote overwritten: %s", got)
	}
}

func TestRemotePushNonFastForwardIsRejectedByTheRemote(t *testing.T) {
	p, _, b := forcePushFx(t)
	_, err := p.push(t, b)
	if err == nil {
		t.Fatal("non-fast-forward push accepted")
	}
}

func TestRemotePushProtectedBranchNeedsApproval(t *testing.T) {
	p := newPushFx(t, 0)
	p.facts.set(func(f *fakeFacts) { f.protected["example.test/me/proj#feat/x"] = true })
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	done := make(chan error, 1)
	go func() { _, err := p.push(t, c1); done <- err }()
	id := p.approvalID(t)
	if err := p.fixture.mgr.DecideID(id, false, "admin-cli"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, gate.ErrApprovalDenied) {
		t.Fatalf("err = %v", err)
	}
	if p.remoteBranch("feat/x") != "" || slices.Contains(p.subs(), "commit-tree") {
		t.Fatalf("work after a denied approval: %v", p.subs())
	}
}

func TestRemotePushScratchQuotaIsAFixedText(t *testing.T) {
	p := newPushFx(t, 0)
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	mgr, err := scratch.NewManager(filepath.Join(p.root, "state3"), func(string) (scratch.Config, bool) {
		return scratch.Config{Dir: p.scratchDir, MaxScratchBytes: 1 << 10, MaxDiffBytes: 1 << 20}, true
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	p.deps.Scratch = mgr
	_, perr := p.push(t, c1)
	if perr == nil || perr.Error() != "rejected: "+msgQuota {
		t.Fatalf("err = %v", perr)
	}
}

func TestRemotePushResignedObjectsAreBoundedBeforePushing(t *testing.T) {
	p := newPushFx(t, 0)
	msg := strings.Repeat("m", 30<<10)
	var tip string
	for i := range 20 {
		tip = p.commit(t, msg+string(rune('a'+i)), map[string]string{"f": strings.Repeat("x", i+1)})
	}
	p.upload(t)
	res, err := p.push(t, tip)
	if err != nil {
		t.Fatal(err)
	}
	var total int
	for _, r := range res.Resigned {
		total += len(r.Object)
	}
	if total > maxResignedBytes {
		t.Fatalf("resigned bytes %d over the cap", total)
	}
}

func TestRemotePushRecordsEachSignatureWhenItIsMade(t *testing.T) {
	p := newPushFx(t, 0)
	p.commit(t, "feat: one", map[string]string{"a": "1\n"})
	p.commit(t, "feat: two", map[string]string{"b": "2\n"})
	tip := p.commit(t, "feat: three", map[string]string{"c": "3\n"})
	p.upload(t)
	calls := 0
	p.runner.before = func(sub string) {
		if sub != "commit-tree" {
			return
		}
		calls++
		n, err := p.mgr.SignedSince("example-host", time.Unix(0, 0))
		if err != nil || n != calls-1 {
			t.Errorf("before signature %d: %d recorded, err %v", calls, n, err)
		}
	}
	p.mustPush(t, tip)
	if calls != 3 {
		t.Fatalf("%d signatures", calls)
	}
}

func TestRemotePushPartialSigningFailureIsAuditedAndRecorded(t *testing.T) {
	p := newPushFx(t, 0)
	p.commit(t, "feat: one", map[string]string{"a": "1\n"})
	p.commit(t, "feat: two", map[string]string{"b": "2\n"})
	tip := p.commit(t, "feat: three", map[string]string{"c": "3\n"})
	p.upload(t)
	calls := 0
	p.runner.after = func(sub string) {
		if sub != "commit-tree" {
			return
		}
		if calls++; calls == 2 {
			_ = p.mgr.Close()
		}
	}
	if _, err := p.push(t, tip); err == nil {
		t.Fatal("push succeeded")
	}
	if p.remoteBranch("feat/x") != "" {
		t.Fatal("pushed")
	}
	var resigned string
	for _, r := range p.toolRecords(t, "git_push") {
		if v := r.Facts["resigned"]; v != "" {
			resigned = v
		}
	}
	if got := len(strings.Split(resigned, ",")); resigned == "" || got != 1 {
		t.Fatalf("audit resigned = %q", resigned)
	}
}

func TestRemotePushSignatureBudgetPerDay(t *testing.T) {
	p := newPushFx(t, 0)
	p.cfg.RemoteHosts = map[string]policy.RemoteHost{"example-host": {MaxSignaturesPerDay: 3}}
	p.commit(t, "feat: one", map[string]string{"a": "1\n"})
	c2 := p.commit(t, "feat: two", map[string]string{"b": "2\n"})
	p.upload(t)
	p.mustPush(t, c2)
	p.commit(t, "feat: three", map[string]string{"c": "3\n"})
	c4 := p.commit(t, "feat: four", map[string]string{"d": "4\n"})
	p.upload(t)
	before := len(p.runner.argsOf("commit-tree"))
	_, err := p.push(t, c4)
	if err == nil || err.Error() != "rejected: "+msgSignBudget {
		t.Fatalf("err = %v", err)
	}
	if len(p.runner.argsOf("commit-tree")) != before {
		t.Fatal("signed above the budget")
	}
	if recs := p.toolRecords(t, "git_push"); recs[len(recs)-1].Decision != "denied" {
		t.Fatalf("records %+v", recs)
	}
	if err := p.repo.RecordSigned(strings.Repeat("c", 40), "example-host", "old", time.Now().Add(-25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	n, err := p.mgr.SignedSince("example-host", time.Now().Add(-24*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("rolling 24 h count = %d, err %v", n, err)
	}
}

func TestRemotePushPrepareHasADeadline(t *testing.T) {
	p := newPushFx(t, 0)
	tip := p.commit(t, "feat: one", map[string]string{"a": "1\n"})
	p.upload(t)
	old := prepareTimeout
	prepareTimeout = 100 * time.Millisecond
	t.Cleanup(func() { prepareTimeout = old })
	p.runner.before = func(sub string) {
		if sub == "ls-remote" {
			time.Sleep(400 * time.Millisecond)
		}
	}
	start := time.Now()
	_, err := p.push(t, tip)
	if err == nil || err.Error() != "rejected: "+msgPrepareTimeout {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 30*time.Second {
		t.Fatal("too slow")
	}
	if p.remoteBranch("feat/x") != "" {
		t.Fatal("pushed")
	}
}

func TestRemoteNetworkGitRunsWithAStallTimeout(t *testing.T) {
	p := newPushFx(t, 0)
	tip := p.commit(t, "feat: one", map[string]string{"a": "1\n"})
	p.upload(t)
	p.mustPush(t, tip)
	calls := p.runner.argsOf("ls-remote")
	if len(calls) == 0 {
		t.Fatal("no ls-remote")
	}
	for _, want := range []string{"http.lowSpeedLimit=1000", "http.lowSpeedTime=60"} {
		if !slices.Contains(calls[0], want) {
			t.Fatalf("ls-remote lacks %s: %v", want, calls[0])
		}
	}
}

func diffFiles(t *testing.T, dir string) int {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return len(ents)
}

func TestRemotePushThatSignedNothingLeavesNoDiffsBehind(t *testing.T) {
	p := newPushFx(t, 3000)
	p.commit(t, "feat: a", map[string]string{"a.txt": strings.Repeat("0123456789\n", 120)})
	c2 := p.commit(t, "feat: b", map[string]string{"b.txt": strings.Repeat("0123456789\n", 120)})
	p.upload(t)
	if _, err := p.push(t, c2); err == nil {
		t.Fatal("push succeeded")
	}
	if n := diffFiles(t, p.hostDiffDir()); n != 0 {
		t.Fatalf("%d diff files left by a push that signed nothing", n)
	}
}

func TestRemotePushThatSignedKeepsItsDiffs(t *testing.T) {
	p := newPushFx(t, 0)
	c2 := p.commit(t, "feat: b", map[string]string{"b.txt": "x\n"})
	p.upload(t)
	p.mustPush(t, c2)
	if n := diffFiles(t, p.hostDiffDir()); n != 1 {
		t.Fatalf("%d diff files", n)
	}
}
