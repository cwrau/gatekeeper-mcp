package e2e

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

func TestRemoteP3DownloadIsolation(t *testing.T) {
	w := newP3(t, p3Opts{})
	b := w.rworld.enroll(t, w.s, hostB)
	w.advanceRemote(t, "main", "main", "outside.bin", randomText(41, 64<<10))

	st, err := w.hostFetchCall(t, w.h, w.remote, hostproto.FetchArgs{
		RepoID: w.repoID(), RepoURL: forkURL, RepoPath: "/workspace", Remote: "origin",
	})
	if err != nil || st.State != hostproto.StateDone || st.Output == nil || st.Output.Download == nil {
		t.Fatalf("fetch call = %+v %v", st, err)
	}
	info := *st.Output.Download
	ctx, cancel := contextWithRemoteWait()
	defer cancel()
	tmp := resolvedTemp(t)

	foreign := info
	foreign.ID = strings.Repeat("ab", 16)
	errB := b.client.Download(ctx, info, filepath.Join(tmp, "b.bundle"))
	errRandom := b.client.Download(ctx, foreign, filepath.Join(tmp, "r.bundle"))
	requireStatus(t, "host B downloads host A's download", errB, http.StatusNotFound, p3UnknownDownload)
	requireStatus(t, "host B downloads a download that does not exist", errRandom, http.StatusNotFound, p3UnknownDownload)
	for _, f := range []string{"b.bundle", "r.bundle"} {
		if _, err := os.Stat(filepath.Join(tmp, f)); err == nil {
			t.Fatalf("%s was left behind by a refused download", f)
		}
	}

	sa, sb := hostSigner(w.h), hostSigner(b)
	codeB, bodyB := rawHostCall(t, w.s.addrs.Hosts, &sb, http.MethodGet, hostproto.DownloadChunkPath(info.ID, 0), nil)
	codeR, bodyR := rawHostCall(t, w.s.addrs.Hosts, &sb, http.MethodGet, hostproto.DownloadChunkPath(foreign.ID, 0), nil)
	codeN, bodyN := rawHostCall(t, w.s.addrs.Hosts, &sa, http.MethodGet, hostproto.DownloadChunkPath(info.ID, 99), nil)
	if codeB != http.StatusNotFound || codeR != codeB || codeN != codeB || bodyB != bodyR || bodyN != bodyB {
		t.Fatalf("chunk answers differ: %d %q / %d %q / %d %q", codeB, bodyB, codeR, bodyR, codeN, bodyN)
	}

	dest := filepath.Join(tmp, "a.bundle")
	if err := w.h.client.Download(ctx, info, dest); err != nil {
		t.Fatalf("the owner cannot download: %v", err)
	}
	if got := fileSHA256(t, dest); got != info.SHA256 {
		t.Fatalf("downloaded sha256 = %s, want %s", got, info.SHA256)
	}

	if err := w.h.client.DeleteSession(ctx, w.remote); err != nil {
		t.Fatal(err)
	}
	err = w.h.client.Download(ctx, info, filepath.Join(tmp, "gone.bundle"))
	requireStatus(t, "download after the session ended", err, http.StatusNotFound, p3UnknownDownload)
	if files := filesUnder(t, w.downloadsDir()); len(files) != 0 {
		t.Fatalf("download files left after the session ended: %v", files)
	}
}

func TestRemoteP3DownloadsCleanedAtStartup(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	dir := filepath.Join(rw.stateDir, "hostlink", "downloads", hostA)
	stale := filepath.Join(dir, strings.Repeat("ab", 16))
	mustWrite(t, stale, "stale bundle", 0o600)
	other := filepath.Join(rw.stateDir, "hostlink", "downloads", "gone-host", strings.Repeat("cd", 16))
	mustWrite(t, other, "stale bundle", 0o600)
	rw.startHosts(t)
	for _, p := range []string{stale, other} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("%s survived the startup", p)
		}
	}
}

func TestRemoteP3PushQuota(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	rw.reconfigure(t, withHost(hostA, map[string]any{"max_scratch_mib": 1}))
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	p := rw.newFixProxy(t, h, fixProxyOpts{})
	hostDir := rw.hostScratchDir(hostA)

	idle := filepath.Join(hostDir, strings.Repeat("ab", 16))
	mustMkdir(t, idle, 0o755)
	sh(t, idle, "init", "-q", "-b", "main")
	mustWrite(t, filepath.Join(idle, ".git", "pad.bin"), randomText(7, 800<<10), 0o644)
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(idle, ".git"), old, old); err != nil {
		t.Fatal(err)
	}

	const repos = 6
	paths := map[string]string{}
	var containers []string
	for i := range repos {
		c := fmt.Sprintf("/ws%d", i)
		paths[c] = rw.newRepo(t, fmt.Sprintf("proj%d", i), forkURL)
		containers = append(containers, c)
	}
	token, _ := p.registerRepos(t, "lab", paths)
	cs := p.connect(t, token)

	ok, refused := 0, 0
	for i, c := range containers {
		repo := paths[c]
		branch := fmt.Sprintf("feat/q%d", i)
		sh(t, repo, "switch", "-q", "-c", branch)
		mustWrite(t, filepath.Join(repo, "payload.txt"), randomText(uint64(200+i), 100<<10), 0o644)
		sh(t, repo, "add", "payload.txt")
		sh(t, repo, "commit", "-q", "--no-gpg-sign", "-m", "feat: payload")
		local := sh(t, repo, "rev-parse", "HEAD")
		refs := sh(t, rw.forkBare, "for-each-ref")
		res := toolDo(t, cs, "git_push", map[string]any{"repo_path": c, "remote": "origin", "branch": branch})
		if res.IsError {
			want := quotaText
			if textOf(res) == "main gatekeeper: rejected: host storage quota exceeded" {
				want = textOf(res)
			}
			rw.failedWith(t, res, want)
			if got := sh(t, rw.forkBare, "for-each-ref"); got != refs {
				t.Fatalf("refused push %d changed the remote", i)
			}
			if sh(t, repo, "rev-parse", "HEAD") != local {
				t.Fatalf("refused push %d moved the local branch", i)
			}
			refused++
		} else {
			ok++
		}
		if size := treeBytes(t, hostDir); size > (1<<20)+3*(512<<10) {
			t.Fatalf("after push %d the scratch dir is %d bytes", i, size)
		}
	}
	if ok == 0 || refused == 0 {
		t.Fatalf("ok = %d, refused = %d: want at least one of each", ok, refused)
	}
	if _, err := os.Stat(idle); err == nil {
		t.Fatal("the idle scratch repository was not evicted to make room")
	}
	if !strings.Contains(rw.logs.String(), "evicted an idle scratch repository") {
		t.Fatal("no eviction was logged")
	}
	for _, id := range scratchRepoDirs(t, hostDir) {
		entries := dirEntries(t, filepath.Join(hostDir, id))
		for _, n := range entries {
			if n != ".git" {
				t.Fatalf("scratch repo %s keeps %s in its work tree", id, n)
			}
		}
	}
}

func TestRemoteP3FetchQuota(t *testing.T) {
	w := newP3(t, p3Opts{over: []cfgOverride{withHost(hostA, map[string]any{"max_scratch_mib": 1, "max_upload_mib": 64})}})
	w.advanceRemote(t, "main", "main", "big.bin", randomText(51, 1536<<10))
	state, files := w.fullState(t), w.objectFiles(t)
	res := w.fetch(t)
	if !res.IsError {
		t.Fatalf("a fetch that grows the scratch repository past its quota succeeded: %s", textOf(res))
	}
	want := quotaText
	if got := textOf(res); got == "main gatekeeper: rejected: host storage quota exceeded" || got == "main gatekeeper: the fetch failed" {
		want = got
	}
	w.failedExact(t, res, want)
	w.agentUnchanged(t, state, files)
}
