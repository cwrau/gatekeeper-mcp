package e2e

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

func (w *p3w) advanceRemote(t *testing.T, branch, from, file, content string) string {
	t.Helper()
	parent := resolvedTemp(t)
	dir := filepath.Join(parent, "clone")
	sh(t, parent, "clone", "-q", w.forkBare, dir)
	sh(t, dir, "switch", "-q", "-C", branch, "origin/"+from)
	mustWrite(t, filepath.Join(dir, file), content, 0o644)
	sh(t, dir, "add", file)
	sh(t, dir, "-c", "user.name=Someone Else", "-c", "user.email=else@example.com", "commit", "-q", "--no-gpg-sign", "-m", "feat: from outside "+file)
	sh(t, dir, "push", "-q", "origin", "HEAD:refs/heads/"+branch)
	return sh(t, dir, "rev-parse", "HEAD")
}

func (w *p3w) objectIDs(t *testing.T, repo string, args ...string) []string {
	t.Helper()
	out := sh(t, repo, append([]string{"rev-list", "--objects"}, args...)...)
	var ids []string
	for l := range strings.SplitSeq(out, "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			ids = append(ids, f[0])
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func (w *p3w) objectFiles(t *testing.T) []string {
	t.Helper()
	root := filepath.Join(w.repo, ".git", "objects")
	var out []string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(root, p)
			out = append(out, rel)
		}
		return nil
	})
	slices.Sort(out)
	return out
}

func (w *p3w) agentUnchanged(t *testing.T, state string, files []string) {
	t.Helper()
	if got := w.fullState(t); got != state {
		t.Fatalf("the agent repository changed:\nbefore %s\nafter  %s", state, got)
	}
	if got := w.objectFiles(t); !slices.Equal(got, files) {
		t.Fatalf("object files changed (garbage in objects/?):\nbefore %v\nafter  %v", files, got)
	}
	if got := dirEntries(t, w.p.tmpDir()); len(got) != 0 {
		t.Fatalf("proxy temp files left behind: %v", got)
	}
}

func TestRemoteP3FetchBackSync(t *testing.T) {
	w := newP3(t, p3Opts{mitm: true})
	w.m.arm(isChunkGet, nil, false, false)

	mainTip := w.advanceRemote(t, "main", "main", "outside.bin", randomText(21, 200<<10))
	otherTip := w.advanceRemote(t, "feat/other", "main", "branch.txt", "a new branch\n")
	heads := sh(t, w.repo, "for-each-ref", "--format=%(refname) %(objectname)", "refs/heads")

	text := w.mustFetch(t)
	w.scanNoLaptopPaths(t, "fetch output", text)
	if !strings.Contains(text, "Fetched") {
		t.Fatalf("fetch output = %q", text)
	}
	if got := sh(t, w.repo, "rev-parse", "refs/remotes/origin/main"); got != mainTip {
		t.Fatalf("origin/main = %s, want %s", got, mainTip)
	}
	if got := sh(t, w.repo, "rev-parse", "refs/remotes/origin/feat/other"); got != otherTip {
		t.Fatalf("origin/feat/other = %s, want %s", got, otherTip)
	}
	if got := sh(t, w.repo, "for-each-ref", "--format=%(refname) %(objectname)", "refs/heads"); got != heads {
		t.Fatalf("local branches changed by a fetch:\n%s\n%s", heads, got)
	}
	sh(t, w.repo, "fsck", "--full", "--strict", "--no-dangling")
	want := w.objectIDs(t, w.forkBare, "--all")
	got := w.objectIDs(t, w.repo, "--all")
	if !slices.Equal(want, got) {
		t.Fatalf("the agent holds %d objects, the remote %d: not exactly the fetched objects", len(got), len(want))
	}
	first := w.m.chunkSizes()
	if len(first) != 1 || w.m.hits() != 1 {
		t.Fatalf("downloads of the first fetch: chunks %v, hits %d", first, w.m.hits())
	}
	if rows := w.signedRows(t, hostA); rows != 0 {
		t.Fatalf("signed_commits rows = %d for a fetch", rows)
	}
	if got := w.scratchWorktreeFiles(t); len(got) != 0 {
		t.Fatalf("scratch work tree holds files after a fetch: %v", got)
	}

	w.m.arm(isChunkGet, nil, false, false)
	state, files := w.fullState(t), w.objectFiles(t)
	if text := w.mustFetch(t); text != p3UpToDate {
		t.Fatalf("second fetch output = %q, want %q", text, p3UpToDate)
	}
	if w.m.hits() != 0 {
		t.Fatalf("a fetch with nothing new created %d download request(s)", w.m.hits())
	}
	w.agentUnchanged(t, state, files)

	w.m.arm(isChunkGet, nil, false, false)
	w.m.resetChunks()
	w.advanceRemote(t, "main", "main", "small.txt", "tiny\n")
	if text := w.mustFetch(t); !strings.Contains(text, "Fetched") {
		t.Fatalf("third fetch output = %q", text)
	}
	third := w.m.chunkSizes()
	if len(third) != 1 || third[0]*4 >= first[0] {
		t.Fatalf("incremental bundle %v is not much smaller than the first %v", third, first)
	}
	sh(t, w.repo, "fsck", "--full", "--strict", "--no-dangling")
	if !slices.Equal(w.objectIDs(t, w.forkBare, "--all"), w.objectIDs(t, w.repo, "--all")) {
		t.Fatal("the agent does not hold exactly the remote's objects after the third fetch")
	}
}

func TestRemoteP3FetchHostileDownload(t *testing.T) {
	type attackFn func(w *p3w)
	flip := func(_ *http.Request, status int, body []byte) (int, []byte) { return status, flipLast(body) }
	cut := func(_ *http.Request, status int, body []byte) (int, []byte) { return status, body[:len(body)-1] }
	info := func(fn func(d *hostproto.DownloadInfo)) attackFn {
		return func(w *p3w) {
			w.m.arm(isPollGet, func(_ *http.Request, status int, body []byte) (int, []byte) {
				return status, mapStatus(body, func(st *hostproto.CallStatus) {
					if st.Output.Download != nil {
						fn(st.Output.Download)
					}
				})
			}, true, false)
		}
	}
	const digestText = "main gatekeeper sent a download that does not match its digest"
	cases := []struct {
		name, want string
		arm        attackFn
	}{
		{"altered", digestText, func(w *p3w) { w.m.arm(isChunkGet, flip, false, false) }},
		{"hdrfix", unverifiedText, func(w *p3w) { w.m.armChunkHash(isChunkGet, flip) }},
		{"truncated", unverifiedText, func(w *p3w) { w.m.armChunkHash(isChunkGet, cut) }},
		{"unsigned", unverifiedText, func(w *p3w) { w.m.arm(isChunkGet, nil, false, true) }},
		{"digest", digestText, info(func(d *hostproto.DownloadInfo) { d.SHA256 = strings.Repeat("0", 64) })},
		{"zerosize", "main gatekeeper sent an invalid download", info(func(d *hostproto.DownloadInfo) { d.Size = 0 })},
		{"badsize", "main gatekeeper sent a chunk of the wrong size", info(func(d *hostproto.DownloadInfo) { d.Size *= 2 })},
		{"foreignid", "the download is no longer available, retry the fetch", info(func(d *hostproto.DownloadInfo) { d.ID = strings.Repeat("ab", 16) })},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newP3(t, p3Opts{mitm: true})
			w.advanceRemote(t, "main", "main", "outside.bin", randomText(22, 100<<10))
			state, files := w.fullState(t), w.objectFiles(t)
			tc.arm(w)
			res := w.fetch(t)
			if tc.want == "" {
				if !res.IsError {
					t.Fatal("the hostile download was accepted")
				}
				w.assertPathFree(t, textOf(res))
				t.Logf("agent saw %q", textOf(res))
			} else {
				w.failedExact(t, res, tc.want)
			}
			if w.m.hits() == 0 {
				t.Fatal("the attacker never saw a matching response")
			}
			w.agentUnchanged(t, state, files)

			w.m.disarm()
			if text := w.mustFetch(t); !strings.Contains(text, "Fetched") {
				t.Fatalf("honest control output = %q", text)
			}
			sh(t, w.repo, "fsck", "--full", "--strict", "--no-dangling")
		})
	}
}

func TestRemoteP3FetchHostileForge(t *testing.T) {
	for _, tc := range []struct{ name, entry, mode string }{
		{"dotgit", ".git", "100644"},
		{"linkmod", ".gitmodules", "120000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newP3(t, p3Opts{})
			blob := shStdin(t, w.forkBare, "x\n", "hash-object", "-w", "--stdin")
			tree := shStdin(t, w.forkBare, tc.mode+" blob "+blob+"\t"+tc.entry+"\n", "mktree")
			commit := sh(t, w.forkBare, "-c", "user.name=E", "-c", "user.email=e@example.com", "commit-tree", tree, "-p", w.baseSHA, "-m", "feat: hostile")
			sh(t, w.forkBare, "update-ref", "refs/heads/evil", commit)
			state, files := w.fullState(t), w.objectFiles(t)
			res := w.fetch(t)
			w.failedExact(t, res, "main gatekeeper: the fetch failed")
			if got := sh(t, w.scratchRepoDir(t), "for-each-ref"); strings.Contains(got, commit) {
				t.Fatalf("scratch refs hold the hostile commit: %s", got)
			}
			if objectExists(t, w.repo, commit) {
				t.Fatal("the hostile commit is in the agent repository")
			}
			w.agentUnchanged(t, state, files)
		})
	}
}

func TestRemoteP3FetchLimits(t *testing.T) {
	t.Run("daily download limit", func(t *testing.T) {
		w := newP3(t, p3Opts{over: []cfgOverride{withHost(hostA, map[string]any{"max_download_mib_per_day": 1})}})
		w.advanceRemote(t, "main", "main", "big.bin", randomText(31, 1536<<10))
		state, files := w.fullState(t), w.objectFiles(t)
		w.failedExact(t, w.fetch(t), p3DailyDownload)
		w.agentUnchanged(t, state, files)
	})

	t.Run("download size cap", func(t *testing.T) {
		w := newP3(t, p3Opts{over: []cfgOverride{withHost(hostA, map[string]any{"max_upload_mib": 1})}})
		w.advanceRemote(t, "main", "main", "big.bin", randomText(32, 2<<20))
		state, files := w.fullState(t), w.objectFiles(t)
		w.failedContaining(t, w.fetch(t), "the fetch result is too large")
		w.agentUnchanged(t, state, files)
	})

	t.Run("no identity binding", func(t *testing.T) {
		scratchRoot := filepath.Join(resolvedTemp(t), "scratch")
		w := newP3(t, p3Opts{over: []cfgOverride{func(m map[string]any) {
			h := m["remote_hosts"].(map[string]any)[hostA].(map[string]any)
			delete(h, "scratch_dir")
			h["scratch_rules"] = []any{map[string]any{"match": `example\.test/o/.*`, "dir": scratchRoot}}
		}}})
		w.advanceRemote(t, "main", "main", "x.txt", "x\n")
		state, files := w.fullState(t), w.objectFiles(t)
		w.failedContaining(t, w.fetch(t), noIdentityText)
		w.agentUnchanged(t, state, files)
		w.failedContaining(t, w.push(t, "main"), noIdentityText)
		w.agentUnchanged(t, state, files)
	})

	t.Run("revoke mid fetch", func(t *testing.T) {
		w := newP3(t, p3Opts{mitm: true})
		w.advanceRemote(t, "main", "main", "outside.txt", "outside\n")
		state, files := w.fullState(t), w.objectFiles(t)
		w.m.arm(isChunkGet, nil, false, false)
		reached, release := w.m.hold()
		ch := toolAsync(w.cs, "git_fetch", map[string]any{"repo_path": "/workspace", "remote": "origin"})
		select {
		case <-reached:
		case <-time.After(remoteWait):
			t.Fatal("the fetch never reached the download")
		}
		if err := w.s.admin.RevokeHost(hostA); err != nil {
			t.Fatal(err)
		}
		release()
		res := toolAwait(t, ch)
		w.failedExact(t, res, "main gatekeeper refused this host or session (authentication failed)")
		w.agentUnchanged(t, state, files)
		eventually(t, "the download of the revoked host is still on disk", func() bool {
			return len(filesUnder(t, w.downloadsDir())) == 0
		})
	})
}
