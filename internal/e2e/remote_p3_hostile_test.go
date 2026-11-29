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

const (
	p3ResignFailed   = "main gatekeeper: could not re-sign the commits"
	p3UnknownUpload  = "unknown upload: upload the objects again"
	p3RepoURLDiffers = "repo_url differs from the one the upload was created with"
	p3RepoIDDiffers  = "repo_id differs from the one the upload was created with"
)

func (w *p3w) scratchRepoDir(t *testing.T) string {
	t.Helper()
	ids := scratchRepoDirs(t, w.hostScratchDir(hostA))
	if len(ids) != 1 {
		t.Fatalf("scratch repos = %v, want exactly one", ids)
	}
	return filepath.Join(w.hostScratchDir(hostA), ids[0])
}

func (w *p3w) bundle(t *testing.T, name, ref string) string {
	t.Helper()
	path := filepath.Join(resolvedTemp(t), name+".bundle")
	sh(t, w.repo, "bundle", "create", "--quiet", path, ref)
	return path
}

func (w *p3w) uploadAs(t *testing.T, h *rhost, repoID, repoURL, bundle string) (string, error) {
	t.Helper()
	ctx, cancel := contextWithRemoteWait()
	defer cancel()
	return h.client.Upload(ctx, repoID, repoURL, bundle)
}

func (w *p3w) pushArgsFor(branch, tip, uploadID string) hostproto.PushArgs {
	return hostproto.PushArgs{
		RepoID: w.repoID(), RepoURL: forkURL, UploadID: uploadID, RepoPath: "/workspace",
		Remote: "origin", Branch: branch, Tip: tip,
	}
}

func requireStatus(t *testing.T, what string, err error, code int, msg string) {
	t.Helper()
	assertStatus(t, what, err, code)
	if got := statusMessage(t, err, code); got != msg {
		t.Fatalf("%s: message = %q, want %q", what, got, msg)
	}
}

func TestRemoteP3HostileUploadBinding(t *testing.T) {
	w := newP3(t, p3Opts{})
	b := w.rworld.enroll(t, w.s, hostB)
	ctx, cancel := contextWithRemoteWait()
	defer cancel()
	sessB, err := b.client.CreateSession(ctx, "lab-b", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	w.switchBranch(t, "feat/bound")
	orig := w.plainN(t, 2, "u")
	tip := orig[1].sha
	refs := w.bareRefs(t)

	up, err := w.uploadAs(t, w.h, w.repoID(), forkURL, w.bundle(t, "bound", "refs/heads/feat/bound"))
	if err != nil {
		t.Fatalf("upload: %v", err)
	}

	t.Run("another host", func(t *testing.T) {
		args := w.pushArgsFor("feat/bound", tip, up)
		_, err := w.hostPushCall(t, b, sessB.ID, args)
		requireStatus(t, "host B uses host A's upload", err, http.StatusUnprocessableEntity, p3UnknownUpload)
		if got := w.bareRefs(t); got != refs {
			t.Fatalf("remote changed:\n%s\n%s", refs, got)
		}
	})

	t.Run("another repo url", func(t *testing.T) {
		args := w.pushArgsFor("feat/bound", tip, up)
		args.RepoURL = upstreamURL
		_, err := w.hostPushCall(t, w.h, w.remote, args)
		requireStatus(t, "push for another repo_url", err, http.StatusUnprocessableEntity, p3RepoURLDiffers)
		if got := w.bareRefs(t); got != refs {
			t.Fatalf("remote changed:\n%s\n%s", refs, got)
		}
	})

	t.Run("another repo id", func(t *testing.T) {
		args := w.pushArgsFor("feat/bound", tip, up)
		args.RepoID = strings.Repeat("ef", 16)
		_, err := w.hostPushCall(t, w.h, w.remote, args)
		requireStatus(t, "push for another repo_id", err, http.StatusUnprocessableEntity, p3RepoIDDiffers)
		if got := w.bareRefs(t); got != refs {
			t.Fatalf("remote changed:\n%s\n%s", refs, got)
		}
	})

	t.Run("refused attempts keep the upload usable", func(t *testing.T) {
		st, err := w.hostPushCall(t, w.h, w.remote, w.pushArgsFor("feat/bound", tip, up))
		if err != nil || st.State != hostproto.StateDone {
			t.Fatalf("control push with the genuine binding: %+v %v", st, err)
		}
		if st.Output == nil || len(st.Output.Resigned) != 2 {
			t.Fatalf("control push result = %+v", st.Output)
		}
		_, err = w.hostPushCall(t, w.h, w.remote, w.pushArgsFor("feat/bound", tip, up))
		requireStatus(t, "second use of a consumed upload", err, http.StatusUnprocessableEntity, p3UnknownUpload)
	})
}

func TestRemoteP3HostileForgedTip(t *testing.T) {
	w := newP3(t, p3Opts{})
	w.switchBranch(t, "feat/forged")
	orig := w.plainN(t, 2, "f")
	refs := w.bareRefs(t)
	forged := strings.Repeat("ab", 20)

	st, err := w.hostPushCall(t, w.h, w.remote, w.pushArgsFor("feat/forged", forged, ""))
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if st.State != hostproto.StateFailed || st.Error != "rejected: tip is not available: upload it first" {
		t.Fatalf("forged tip without upload: %+v", st)
	}

	st, err = w.hostPushCall(t, w.h, w.remote, w.pushArgsFor("feat/forged", orig[1].sha, ""))
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if st.State != hostproto.StateFailed || st.Error != "rejected: tip is not available: upload it first" {
		t.Fatalf("a real but never uploaded tip: %+v", st)
	}

	up, err := w.uploadAs(t, w.h, w.repoID(), forkURL, w.bundle(t, "partial", "refs/heads/feat/forged"))
	if err != nil {
		t.Fatal(err)
	}
	st, err = w.hostPushCall(t, w.h, w.remote, w.pushArgsFor("feat/forged", forged, up))
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if st.State != hostproto.StateFailed || st.Error != "rejected: tip is not available: upload it first" {
		t.Fatalf("a tip that is not in the upload: %+v", st)
	}
	if got := w.bareRefs(t); got != refs {
		t.Fatalf("remote changed:\n%s\n%s", refs, got)
	}
	if rows := w.signedRows(t, hostA); rows != 0 {
		t.Fatalf("signed_commits rows = %d", rows)
	}
	if got := w.scratchWorktreeFiles(t); len(got) != 0 {
		t.Fatalf("scratch work tree holds files: %v", got)
	}

	res := w.push(t, "feat/forged")
	if res.IsError {
		t.Fatalf("a genuine push after the refused ones failed: %s", textOf(res))
	}
	w.assertResigned(t, orig, w.bareRange(t, "feat/forged"))
}

func (w *p3w) evilTree(t *testing.T, entry, mode string) string {
	t.Helper()
	blob := shStdin(t, w.repo, "x\n", "hash-object", "-w", "--stdin")
	return shStdin(t, w.repo, mode+" blob "+blob+"\t"+entry+"\n", "mktree")
}

func TestRemoteP3HostileBundles(t *testing.T) {
	for _, tc := range []struct{ name, entry, mode string }{
		{"dot git entry", ".git", "100644"},
		{"symlinked gitmodules", ".gitmodules", "120000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newP3(t, p3Opts{})
			tree := w.evilTree(t, tc.entry, tc.mode)
			author := p3AgentName + " <" + p3AgentEmail + "> 1700000000 +0000"
			evil := w.rawCommit(t, tree, []string{w.baseSHA}, author, author, []byte("feat: hostile tree\n"))
			w.setBranch(t, "feat/evil", evil)
			refs := w.bareRefs(t)
			state := w.fullState(t)

			_, err := w.uploadAs(t, w.h, w.repoID(), forkURL, w.bundle(t, "evil", "refs/heads/feat/evil"))
			if err == nil {
				t.Fatal("the hostile bundle was accepted at import")
			}
			t.Logf("direct upload: %v", err)
			dir := w.scratchRepoDir(t)
			if objectExists(t, dir, evil) {
				t.Fatal("the hostile commit is in the scratch repository")
			}
			if got := sh(t, dir, "for-each-ref"); strings.Contains(got, evil) {
				t.Fatalf("scratch refs hold the hostile commit: %s", got)
			}

			res := w.push(t, "feat/evil")
			if !res.IsError {
				t.Fatalf("push of a hostile tree succeeded: %s", textOf(res))
			}
			w.assertPathFree(t, textOf(res))
			t.Logf("push through the proxy: %q", textOf(res))
			if objectExists(t, dir, evil) {
				t.Fatal("the hostile commit reached the scratch repository through the proxy")
			}
			if got := w.bareRefs(t); got != refs {
				t.Fatalf("remote changed:\n%s\n%s", refs, got)
			}
			if got := w.fullState(t); got != state {
				t.Fatal("local repository changed")
			}
			if rows := w.signedRows(t, hostA); rows != 0 {
				t.Fatalf("signed_commits rows = %d", rows)
			}
			if got := w.scratchWorktreeFiles(t); len(got) != 0 {
				t.Fatalf("scratch work tree holds files: %v", got)
			}
		})
	}
}

func TestRemoteP3HostileCommitText(t *testing.T) {
	rlo, pdf, zwsp := string(rune(0x202e)), string(rune(0x202c)), string(rune(0x200b))
	evilMsg := "feat: " + rlo + "gnirts" + pdf + " \x1b[2J\x07<script>alert(1)</script> " + zwsp + "&amp;\n\nbody \x1b[31mred\n"
	evilAuthor := "Evil " + rlo + "Name" + pdf + " [31m <evil@example.com>"
	forbidden := []string{rlo, pdf, "\x1b", "\x07", zwsp}

	t.Run("approval page", func(t *testing.T) {
		w := newP3(t, p3Opts{})
		tree := sh(t, w.repo, "rev-parse", "HEAD^{tree}")
		author := evilAuthor + " 1700000000 +0000"
		evil := w.rawCommit(t, tree, []string{w.baseSHA}, author, author, []byte(evilMsg))
		w.setBranch(t, "main", evil)
		refs := w.bareRefs(t)

		ch := w.pushAsync("main", false)
		pv := w.s.pendingOne(t)
		var all strings.Builder
		for k, v := range pv.Facts {
			all.WriteString(k + "=" + v + "\n")
		}
		page := w.approvalPage(t, pv.ID)
		for _, f := range forbidden {
			if strings.Contains(all.String(), f) {
				t.Fatalf("the pending facts carry %q: %q", f, pv.Facts)
			}
			if strings.Contains(page, f) {
				t.Fatalf("the approval page carries %q raw", f)
			}
		}
		if strings.Contains(page, "<script>") || !strings.Contains(page, "&lt;script&gt;") {
			t.Fatal("the approval page does not escape the commit subject")
		}
		if !strings.Contains(pv.Facts["commits"], evil[:7]) {
			t.Fatalf("commits fact = %q", pv.Facts["commits"])
		}
		if err := w.s.admin.Decide(pv.ID, true); err != nil {
			t.Fatal(err)
		}
		res := toolAwait(t, ch)
		if res.IsError {
			w.failedExact(t, res, p3ResignFailed)
			if got := w.bareRefs(t); got != refs {
				t.Fatalf("remote changed after a refused hostile commit:\n%s\n%s", refs, got)
			}
			if sh(t, w.repo, "rev-parse", "refs/heads/main") != evil {
				t.Fatal("local branch moved after a refusal")
			}
			return
		}
		newTip := sh(t, w.forkBare, "rev-parse", "main")
		if got := sh(t, w.forkBare, "log", "-1", "--format=%B", newTip); got != strings.TrimSuffix(evilMsg, "\n")+"\n" && strings.TrimSpace(got) != strings.TrimSpace(evilMsg) {
			t.Fatalf("message changed: %q", got)
		}
		w.goodSignature(t, w.forkBare, newTip)
		t.Logf("hostile commit was re-signed; author on the remote: %q", sh(t, w.forkBare, "log", "-1", "--format=%an", newTip))
	})

	t.Run("nul and huge messages", func(t *testing.T) {
		w := newP3(t, p3Opts{})
		tree := sh(t, w.repo, "rev-parse", "HEAD^{tree}")
		author := p3AgentName + " <" + p3AgentEmail + "> 1700000000 +0000"
		cases := []struct {
			name       string
			msg        []byte
			want       string
			unsignable bool
		}{
			{"nul", []byte("feat: before\x00after\n"), "main gatekeeper: bundle rejected", false},
			{"huge", []byte("feat: huge\n\n" + strings.Repeat("a long line of text\n", 2200)), "", true},
			{"just-over", []byte("feat: edge\n\n" + strings.Repeat("x", 32<<10) + "\n"), "", true},
		}
		for _, tc := range cases {
			name := tc.name
			refs := w.bareRefs(t)
			c := w.rawCommit(t, tree, []string{w.baseSHA}, author, author, tc.msg)
			branch := "feat/" + name
			w.setBranch(t, branch, c)
			res := w.push(t, branch)
			if !res.IsError {
				t.Fatalf("%s: push succeeded", name)
			}
			want := tc.want
			if tc.unsignable {
				want = "main gatekeeper: rejected: a commit cannot be re-signed (" + c[:7] + ")"
			}
			w.failedExact(t, res, want)
			if len(w.s.pendingList(t)) != 0 {
				t.Fatalf("%s: an approval was asked for a commit that cannot be re-signed", name)
			}
			if got := w.bareRefs(t); got != refs {
				t.Fatalf("%s: remote changed", name)
			}
			if sh(t, w.repo, "rev-parse", "refs/heads/"+branch) != c {
				t.Fatalf("%s: local branch moved", name)
			}
		}
	})
}

func (w *p3w) fastImport(t *testing.T, branch string, n int) {
	t.Helper()
	var sb strings.Builder
	for i := range n {
		msg := fmt.Sprintf("feat: bulk %d\n", i)
		body := fmt.Sprintf("bulk %d\n", i)
		sb.WriteString("commit refs/heads/" + branch + "\n")
		fmt.Fprintf(&sb, "author %s <%s> %d +0000\ncommitter %s <%s> %d +0000\n", p3AgentName, p3AgentEmail, 1700000000+i, p3AgentName, p3AgentEmail, 1700000000+i)
		fmt.Fprintf(&sb, "data %d\n%s", len(msg), msg)
		if i == 0 {
			sb.WriteString("from " + w.baseSHA + "\n")
		}
		fmt.Fprintf(&sb, "M 100644 inline bulk.txt\ndata %d\n%s\n", len(body), body)
	}
	shStdin(t, w.repo, sb.String(), "fast-import", "--quiet")
}

func TestRemoteP3HostileHugeRange(t *testing.T) {
	w := newP3(t, p3Opts{})
	w.fastImport(t, "feat/bulk", 1001)
	if n := sh(t, w.repo, "rev-list", "--count", w.baseSHA+"..feat/bulk"); n != "1001" {
		t.Fatalf("setup: %s commits", n)
	}
	refs := w.bareRefs(t)
	state := w.fullState(t)
	w.failedExact(t, w.push(t, "feat/bulk"), p3TooManyCommits)
	if got := w.bareRefs(t); got != refs {
		t.Fatal("remote changed")
	}
	if got := w.fullState(t); got != state {
		t.Fatal("local repository changed")
	}
	if rows := w.signedRows(t, hostA); rows != 0 {
		t.Fatalf("signed_commits rows = %d", rows)
	}
}

func TestRemoteP3PushTwice(t *testing.T) {
	w := newP3(t, p3Opts{})
	w.switchBranch(t, "feat/twice")
	orig := w.plainN(t, 3, "t")
	w.mustPush(t, "feat/twice")
	newShas := w.bareRange(t, "feat/twice")
	w.assertResigned(t, orig, newShas)
	rows := w.signedRows(t, hostA)
	refs := w.bareRefs(t)
	uploads := w.uploads()
	state := w.fullState(t)

	text := w.mustPush(t, "feat/twice")
	if strings.Contains(text, "re-signed") {
		t.Fatalf("the second push re-signed again: %q", text)
	}
	if got := w.signedRows(t, hostA); got != rows {
		t.Fatalf("signed_commits rows = %d, want %d: double signing", got, rows)
	}
	if got := w.bareRefs(t); got != refs {
		t.Fatalf("remote changed:\n%s\n%s", refs, got)
	}
	if got := w.uploads(); got != uploads {
		t.Fatalf("second push uploaded %d bundle(s)", got-uploads)
	}
	if got := w.fullState(t); got != state {
		t.Fatal("local repository changed")
	}

	sh(t, w.repo, "update-ref", "refs/heads/feat/twice", orig[2].sha)
	res := w.push(t, "feat/twice")
	w.assertPathFree(t, textOf(res))
	if got := w.bareRefs(t); got != refs {
		t.Fatalf("remote changed by the repeated chain:\n%s\n%s", refs, got)
	}
	local := sh(t, w.repo, "rev-parse", "refs/heads/feat/twice")
	switch {
	case res.IsError && local != orig[2].sha:
		t.Fatal("the failed repeat moved the local branch")
	case !res.IsError && local != newShas[2]:
		t.Fatalf("the repeat reproduced the identical commits, but the local branch is %s, want %s", local, newShas[2])
	}
}

func TestRemoteP3HostileRepoConfig(t *testing.T) {
	w := newP3(t, p3Opts{})
	dir := resolvedTemp(t)
	marker := filepath.Join(dir, "ran")
	hookDir := filepath.Join(dir, "hooks")
	script := "#!/bin/sh\ntouch " + marker + "\nexit 0\n"
	mustWrite(t, filepath.Join(hookDir, "pre-push"), script, 0o755)
	mustWrite(t, filepath.Join(w.repo, ".git", "hooks", "pre-push"), script, 0o755)
	mustWrite(t, filepath.Join(dir, "trap.sh"), script, 0o755)
	trap := filepath.Join(dir, "trap.sh")
	mustWrite(t, filepath.Join(dir, "inc.cfg"), "[core]\n\tfsmonitor = "+trap+"\n", 0o644)

	armed := func(t *testing.T, name string, run func() error) {
		t.Helper()
		_ = os.Remove(marker)
		_ = run()
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("%s: positive control failed, the trap is not armed", name)
		}
		_ = os.Remove(marker)
	}

	t.Run("hook in the repository", func(t *testing.T) {
		ctl := filepath.Join(dir, "control.git")
		sh(t, dir, "init", "-q", "--bare", ctl)
		armed(t, "pre-push hook", func() error { return hostGit(w.repo, "push", "-q", ctl, "HEAD:refs/heads/ctl").Run() })
		w.switchBranch(t, "feat/hook")
		orig := w.plainN(t, 1, "h")
		w.mustPush(t, "feat/hook")
		w.assertResigned(t, orig, w.bareRange(t, "feat/hook"))
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("the pre-push hook of the repository ran on the laptop")
		}
	})

	t.Run("dangerous config keys", func(t *testing.T) {
		keys := [][2]string{
			{"core.fsmonitor", trap},
			{"core.hooksPath", hookDir},
			{"core.sshCommand", trap},
			{"core.gitProxy", trap},
			{"core.pager", trap},
			{"core.editor", trap},
			{"diff.external", trap},
			{"credential.helper", "!" + trap},
			{"alias.bundle", "!" + trap},
			{"alias.push", "!" + trap},
			{"remote.origin.receivepack", trap},
			{"remote.origin.uploadpack", trap},
			{"url.https://example.test/.insteadOf", forkURL},
			{"filter.evil.clean", trap},
			{"include.path", filepath.Join(dir, "inc.cfg")},
		}
		sh(t, w.repo, "config", "--local", "core.fsmonitor", trap)
		armed(t, "core.fsmonitor", func() error { return hostGit(w.repo, "status").Run() })
		sh(t, w.repo, "config", "--local", "--unset", "core.fsmonitor")
		for _, kv := range keys {
			t.Run(kv[0], func(t *testing.T) {
				w.switchBranch(t, "feat/cfg")
				w.plainN(t, 1, "c")
				state := w.fullState(t)
				refs := w.bareRefs(t)
				sh(t, w.repo, "config", "--local", kv[0], kv[1])
				defer sh(t, w.repo, "config", "--local", "--unset-all", kv[0])
				res := w.push(t, "feat/cfg")
				if _, err := os.Stat(marker); err == nil {
					t.Fatalf("%s: a program of the repository config ran on the laptop", kv[0])
				}
				w.assertPathFree(t, textOf(res))
				if res.IsError {
					if got := w.bareRefs(t); got != refs {
						t.Fatalf("%s: a refused push changed the remote", kv[0])
					}
					if got := w.fullState(t); got != state {
						t.Fatalf("%s: a refused push changed the agent repository", kv[0])
					}
				}
				sh(t, w.repo, "update-ref", "-d", "refs/heads/feat/cfg")
				sh(t, w.forkBare, "update-ref", "-d", "refs/heads/feat/cfg")
			})
		}
	})
}
