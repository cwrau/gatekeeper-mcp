package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/cli"
)

var repoDirRe = regexp.MustCompile(`^[a-f0-9]{32}$`)

func scratchRepoDirs(t *testing.T, hostDir string) []string {
	t.Helper()
	ents, err := os.ReadDir(hostDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && repoDirRe.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestRemoteFixDiskQuota(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	rw.reconfigure(t, withHost(hostA, map[string]any{"max_scratch_mib": 1}))
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	p := rw.newFixProxy(t, h, fixProxyOpts{})
	hostDir := rw.hostScratchDir(hostA)
	const limit = 1 << 20

	idleName := strings.Repeat("ab", 16)
	idle := filepath.Join(hostDir, idleName)
	mustMkdir(t, idle, 0o755)
	sh(t, idle, "init", "-q", "-b", "main")
	mustWrite(t, filepath.Join(idle, ".git", "pad.bin"), randomText(7, 800<<10), 0o644)
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(idle, ".git"), old, old); err != nil {
		t.Fatal(err)
	}
	if got := treeBytes(t, hostDir); got < 800<<10 {
		t.Fatalf("seeded idle repo is only %d bytes", got)
	}

	const repos = 6
	paths := map[string]string{}
	var containers []string
	for i := range repos {
		name := fmt.Sprintf("proj%d", i)
		paths[fmt.Sprintf("/ws%d", i)] = rw.newRepo(t, name, "")
		containers = append(containers, fmt.Sprintf("/ws%d", i))
	}
	token, _ := p.registerRepos(t, "lab", paths)
	cs := p.connect(t, token)

	ok, refused := 0, 0
	var maxBundle int64
	for i, c := range containers {
		repo := paths[c]
		head := sh(t, repo, "rev-parse", "HEAD")
		stageFile(t, repo, "payload.txt", randomText(uint64(100+i), 100<<10))
		res := commitIn(t, cs, c, fmt.Sprintf("feat: payload %d", i))
		_, uploads := p.link.snapshot()
		for _, u := range uploads {
			maxBundle = max(maxBundle, u)
		}
		if res.IsError {
			want := quotaText
			if textOf(res) == "main gatekeeper: rejected: host storage quota exceeded" {
				want = textOf(res)
			}
			rw.failedWith(t, res, want)
			if got := sh(t, repo, "rev-parse", "HEAD"); got != head {
				t.Fatalf("refused commit moved the branch of %s", c)
			}
			refused++
		} else {
			ok++
		}
		if size := treeBytes(t, hostDir); size > limit+3*maxBundle {
			t.Fatalf("after commit %d the host scratch dir is %d bytes, budget %d plus three bundles of %d", i, size, limit, maxBundle)
		}
		t.Logf("commit %d: error=%v scratch=%d bytes (budget %d, largest bundle %d)", i, res.IsError, treeBytes(t, hostDir), limit, maxBundle)
	}
	if ok == 0 || refused == 0 {
		t.Fatalf("ok = %d, refused = %d: want at least one of each", ok, refused)
	}
	if _, err := os.Stat(idle); err == nil {
		t.Fatal("the idle scratch repository was not evicted to make room")
	}
	if rows := rw.signedRows(t, hostA); rows != ok {
		t.Fatalf("signed_commits rows = %d, want %d", rows, ok)
	}
	logs := rw.logs.String()
	if !strings.Contains(logs, "evicted an idle scratch repository") {
		t.Fatalf("no eviction was logged:\n%s", logs)
	}

	diffsDir := filepath.Join(rw.stateDir, "diffs", hostA)
	diffsBefore := filesUnder(t, diffsDir)
	if len(diffsBefore) != ok {
		t.Fatalf("diff files = %d, want %d", len(diffsBefore), ok)
	}
	live := scratchRepoDirs(t, hostDir)
	if len(live) == 0 {
		t.Fatal("no live scratch repos before the prune")
	}

	if code, _, errb := rw.cliRun(t, s, "host", "prune", "-socket", s.addrs.AdminSocket, "no-such-host"); code == cli.ExitOK {
		t.Fatalf("pruning an unknown host succeeded: %s", errb)
	}
	code, out, errb := rw.cliRun(t, s, "host", "prune", "-socket", s.addrs.AdminSocket, hostA)
	if code != cli.ExitOK {
		t.Fatalf("host prune: exit %d: %s", code, errb)
	}
	var pr struct {
		Name    string `json:"name"`
		Removed int    `json:"removed"`
		Busy    int    `json:"busy"`
	}
	if err := json.Unmarshal([]byte(out), &pr); err != nil {
		t.Fatalf("prune output %q: %v", out, err)
	}
	if pr.Name != hostA || pr.Removed != len(live) || pr.Busy != 0 {
		t.Fatalf("prune result = %+v, want %d removed, none busy", pr, len(live))
	}
	if left := scratchRepoDirs(t, hostDir); len(left) != 0 {
		t.Fatalf("scratch repos left after the prune: %v", left)
	}
	if got := filesUnder(t, diffsDir); !slices.Equal(got, diffsBefore) {
		t.Fatalf("the prune touched the diff store:\nbefore %v\nafter  %v", diffsBefore, got)
	}
	if rows := rw.signedRows(t, hostA); rows != ok {
		t.Fatalf("signed_commits rows after the prune = %d, want %d", rows, ok)
	}

	repo := paths[containers[0]]
	if refOf(t, repo, "HEAD") == "" {
		t.Fatal("sandbox repo has no HEAD")
	}
	stageFile(t, repo, "after-prune.txt", "after the prune\n")
	if res := commitIn(t, cs, containers[0], "feat: after prune"); res.IsError {
		t.Fatalf("commit after the prune failed: %s", textOf(res))
	}
}

func TestRemoteFixDiffStoreQuota(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	rw.reconfigure(t, withHost(hostA, map[string]any{"max_diff_store_mib": 1}))
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	p := rw.newFixProxy(t, h, fixProxyOpts{})
	repo := rw.newRepo(t, "proj", "")
	token, remoteID := p.register(t, "lab", repo)
	cs := p.connect(t, token)
	diffsDir := filepath.Join(rw.stateDir, "diffs", hostA)
	const limit = 1 << 20

	ok := 0
	var refusal string
	for i := range 8 {
		before := filesUnder(t, diffsDir)
		head := sh(t, repo, "rev-parse", "HEAD")
		stageFile(t, repo, fmt.Sprintf("blob%d.txt", i), randomText(uint64(200+i), 400<<10))
		res := commitIn(t, cs, "/workspace", fmt.Sprintf("feat: blob %d", i))
		if size := treeBytes(t, diffsDir); size > limit {
			t.Fatalf("diff store is %d bytes, budget %d", size, limit)
		}
		if !res.IsError {
			ok++
			continue
		}
		refusal = textOf(res)
		t.Logf("refusal after %d commits: %q", ok, refusal)
		rw.assertPathFree(t, refusal)
		if !strings.Contains(refusal, "host storage quota exceeded") {
			t.Fatalf("refusal = %q", refusal)
		}
		if strings.ContainsAny(refusal, "0123456789") {
			t.Fatalf("refusal carries byte counts: %q", refusal)
		}
		if got := sh(t, repo, "rev-parse", "HEAD"); got != head {
			t.Fatal("the refused commit moved the branch")
		}
		if after := filesUnder(t, diffsDir); !slices.Equal(after, before) {
			t.Fatalf("the refusal changed the diff store:\nbefore %v\nafter  %v", before, after)
		}
		break
	}
	if ok == 0 || refusal == "" {
		t.Fatalf("ok = %d, refusal = %q: want commits first, then a refusal", ok, refusal)
	}
	if rows := rw.signedRows(t, hostA); rows != ok {
		t.Fatalf("signed_commits rows = %d, want %d: the refused call must not sign", rows, ok)
	}
	for _, f := range filesUnder(t, diffsDir) {
		if strings.Contains(filepath.Base(f), ".tmp-") {
			t.Fatalf("temporary diff file left behind: %s", f)
		}
	}
	var refusedRecord bool
	for _, r := range rw.sessionRecords(t, remoteID) {
		if r.Tool == "git_commit" && r.Decision == "denied" && strings.Contains(r.Error, "refusing to sign unrecorded content") {
			refusedRecord = true
		}
	}
	if !refusedRecord {
		t.Fatalf("no audit record of the refused diff: %+v", rw.sessionRecords(t, remoteID))
	}
}

func TestRemoteFixDailyUploadLimit(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	rw.reconfigure(t, withHost(hostA, map[string]any{"max_upload_mib_per_day": 1}))
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	p := rw.newFixProxy(t, h, fixProxyOpts{})

	paths := map[string]string{}
	var containers []string
	for i := range 8 {
		c := fmt.Sprintf("/ws%d", i)
		paths[c] = rw.newRepo(t, fmt.Sprintf("proj%d", i), "")
		containers = append(containers, c)
	}
	token, _ := p.registerRepos(t, "lab", paths)
	cs := p.connect(t, token)

	ok, first := 0, -1
	for i, c := range containers {
		repo := paths[c]
		head := sh(t, repo, "rev-parse", "HEAD")
		stageFile(t, repo, "f.txt", fmt.Sprintf("file %d\n", i))
		res := commitIn(t, cs, c, "feat: daily")
		if !res.IsError {
			ok++
			continue
		}
		if first < 0 {
			first = i
		}
		rw.failedWith(t, res, dailyText)
		if got := sh(t, repo, "rev-parse", "HEAD"); got != head {
			t.Fatal("the refused commit moved the branch")
		}
	}
	if ok == 0 || first < 0 {
		t.Fatalf("ok = %d, first refusal at %d: want commits first, then refusals", ok, first)
	}
	if rows := rw.signedRows(t, hostA); rows != ok {
		t.Fatalf("signed_commits rows = %d, want %d", rows, ok)
	}
	t.Logf("%d commits fit into the daily upload budget, then %q", ok, dailyText)
}
