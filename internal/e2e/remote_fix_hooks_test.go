package e2e

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

func TestRemoteFixHooksDefaultNone(t *testing.T) {
	hookDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, name string, inherit bool) (globalRan, treeRan bool) {
		globalMarker := filepath.Join(hookDir, name+"-global")
		treeMarker := filepath.Join(hookDir, name+"-tree")
		hook := filepath.Join(hookDir, "hook-"+name)
		mustWrite(t, hook, "#!/bin/sh\necho ran > "+globalMarker+"\nexit 0\n", 0o755)
		rw := newRWorld(t, rcfg{gitHooks: "host", hostGit: "[hook \"e2e\"]\n\tevent = pre-commit\n\tcommand = " + hook})
		if !inherit {
			rw.reconfigure(t, withHost(hostA, map[string]any{"git_hooks": nil}))
		}
		s := rw.startHosts(t)
		p := rw.newFixProxy(t, rw.enroll(t, s, hostA), fixProxyOpts{})
		repo := rw.newRepo(t, "proj", "")
		token, _ := p.register(t, "lab", repo)

		trap := "#!/bin/sh\necho ran > " + treeMarker + "\n"
		for _, f := range []string{".githooks/pre-commit", ".husky/pre-commit", "scripts/pre-commit"} {
			mustWrite(t, filepath.Join(repo, f), trap, 0o755)
			sh(t, repo, "add", "--chmod=+x", f)
		}
		mustWrite(t, filepath.Join(repo, ".pre-commit-config.yaml"), "repos:\n- repo: local\n  hooks:\n  - id: x\n    name: x\n    entry: sh scripts/pre-commit\n    language: system\n", 0o644)
		mustWrite(t, filepath.Join(repo, "Makefile"), "all:\n\tsh scripts/pre-commit\n", 0o644)
		sh(t, repo, "add", ".pre-commit-config.yaml", "Makefile")
		head := sh(t, repo, "rev-parse", "HEAD")

		res := p.commit(t, token, "feat: tree with hook-like files")
		if res.IsError {
			t.Fatalf("commit failed: %s", textOf(res))
		}
		if sh(t, repo, "rev-parse", "HEAD") == head {
			t.Fatal("branch did not move")
		}
		rw.verify(t, repo, sh(t, repo, "rev-parse", "HEAD"), workName, workEmail)
		_, gerr := os.Stat(globalMarker)
		_, terr := os.Stat(treeMarker)
		return gerr == nil, terr == nil
	}

	t.Run("unset", func(t *testing.T) {
		global, tree := run(t, "default", false)
		if global {
			t.Fatal("the global pre-commit hook ran for a remote commit although the host's git_hooks is unset")
		}
		if tree {
			t.Fatal("a hook-like file of the uploaded tree ran")
		}
	})

	t.Run("inherit", func(t *testing.T) {
		global, tree := run(t, "inherit", true)
		if !global {
			t.Fatal("the global pre-commit hook did not run with git_hooks: inherit")
		}
		if tree {
			t.Fatal("a hook-like file of the uploaded tree ran")
		}
	})
}

func TestRemoteFixIdentityBinding(t *testing.T) {
	const ruleMatch = `example\.test/o/a|example\.test/o/ab`
	t.Run("norules", func(t *testing.T) {
		rw := newRWorld(t, rcfg{})
		scratchRoot := filepath.Join(rw.elseDir, "scratch")
		rw.reconfigure(t, func(m map[string]any) {
			for _, host := range []string{hostA, hostB} {
				h := m["remote_hosts"].(map[string]any)[host].(map[string]any)
				delete(h, "scratch_dir")
				h["scratch_rules"] = []any{map[string]any{"match": ruleMatch, "dir": scratchRoot}}
			}
		})
		s := rw.startHosts(t)
		h := rw.enroll(t, s, hostA)
		p := rw.newFixProxy(t, h, fixProxyOpts{})

		repos := map[string]string{
			"/ab":       rw.newRepo(t, "ab", "https://example.test/o/ab"),
			"/a":        rw.newRepo(t, "a", "https://example.test/o/a"),
			"/abc":      rw.newRepo(t, "abc", "https://example.test/o/abc"),
			"/noorigin": rw.newRepo(t, "noorigin", ""),
		}
		token, _ := p.registerRepos(t, "lab", repos)
		cs := p.connect(t, token)

		for _, c := range []string{"/ab", "/a"} {
			stageFile(t, repos[c], "f.txt", "x\n")
			res := commitIn(t, cs, c, "feat: matched")
			if res.IsError {
				t.Fatalf("%s: commit refused: %s", c, textOf(res))
			}
			rw.verify(t, repos[c], sh(t, repos[c], "rev-parse", "HEAD"), otherName, otherEmail)
		}
		for _, c := range []string{"/abc", "/noorigin"} {
			head := sh(t, repos[c], "rev-parse", "HEAD")
			stageFile(t, repos[c], "f.txt", "x\n")
			rw.failedWith(t, commitIn(t, cs, c, "feat: unmatched"), "main gatekeeper: "+noIdentityText)
			if got := sh(t, repos[c], "rev-parse", "HEAD"); got != head {
				t.Fatalf("%s: refused commit moved the branch", c)
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), remoteWait)
		defer cancel()
		repoID := strings.Repeat("cd", 16)
		_, err := h.client.Have(ctx, repoID, "https://example.test/o/abc")
		assertStatus(t, "have", err, http.StatusUnprocessableEntity)
		if msg := statusMessage(t, err, http.StatusUnprocessableEntity); msg != noIdentityText {
			t.Fatalf("have message = %q", msg)
		}
		bundle := filepath.Join(rw.root, "dummy.bundle")
		mustWrite(t, bundle, "not a bundle", 0o644)
		_, err = h.client.Upload(ctx, repoID, "https://example.test/o/abc", bundle)
		if msg := statusMessage(t, err, http.StatusUnprocessableEntity); msg != noIdentityText {
			t.Fatalf("upload message = %q", msg)
		}
		_, err = h.client.Have(ctx, repoID, "")
		if msg := statusMessage(t, err, http.StatusUnprocessableEntity); msg != noIdentityText {
			t.Fatalf("have without repo url message = %q", msg)
		}
		if _, err := os.Stat(filepath.Join(rw.workDir, "scratch")); err == nil {
			t.Fatal("an implicit default scratch dir was created under the work tree")
		}
		if got := scratchRepoDirs(t, filepath.Join(scratchRoot, hostA)); len(got) != 2 {
			t.Fatalf("scratch repos = %v, want only the two matched repositories", got)
		}
	})

	t.Run("explicit", func(t *testing.T) {
		rw := newRWorld(t, rcfg{})
		s := rw.startHosts(t)
		p := rw.newFixProxy(t, rw.enroll(t, s, hostA), fixProxyOpts{})
		repo := rw.newRepo(t, "proj", "https://example.test/o/abc")
		token, _ := p.register(t, "lab", repo)
		stageFile(t, repo, "f.txt", "x\n")
		if res := p.commit(t, token, "feat: explicit dir"); res.IsError {
			t.Fatalf("commit refused: %s", textOf(res))
		}
		rw.verify(t, repo, sh(t, repo, "rev-parse", "HEAD"), workName, workEmail)
		repo2 := rw.newRepo(t, "noorigin", "")
		token2, _ := p.register(t, "lab2", repo2)
		stageFile(t, repo2, "f.txt", "x\n")
		if res := p.commit(t, token2, "feat: no origin"); res.IsError {
			t.Fatalf("commit without origin refused: %s", textOf(res))
		}
	})
}

func TestRemoteFixFixedErrorTexts(t *testing.T) {
	t.Run("scratch", func(t *testing.T) {
		rw := newRWorld(t, rcfg{})
		s := rw.startHosts(t)
		h := rw.enroll(t, s, hostA)
		ctx, cancel := context.WithTimeout(context.Background(), remoteWait)
		defer cancel()

		src := filepath.Join(rw.root, "hostile-src")
		mustMkdir(t, src, 0o755)
		sh(t, src, "init", "-q", "-b", "main", "--template=")
		repoID := strings.Repeat("ab", 16)
		_, err := h.client.Upload(ctx, repoID, "", buildHostileBundle(t, rw, src))
		if msg := statusMessage(t, err, http.StatusUnprocessableEntity); msg != "bundle rejected" {
			t.Fatalf("hostile bundle message = %q", msg)
		}
		rw.assertPathFree(t, err.Error())

		garbage := filepath.Join(rw.root, "garbage.bundle")
		mustWrite(t, garbage, randomText(3, 4096), 0o644)
		_, err = h.client.Upload(ctx, strings.Repeat("cd", 16), "", garbage)
		if msg := statusMessage(t, err, http.StatusUnprocessableEntity); msg != "bundle rejected" {
			t.Fatalf("garbage bundle message = %q", msg)
		}
		rw.assertPathFree(t, err.Error())

		repo := rw.newRepo(t, "proj", "")
		bundle := filepath.Join(rw.root, "ok.bundle")
		sh(t, repo, "bundle", "create", bundle, "main")
		id := strings.Repeat("ef", 16)
		uploadID, err := h.client.Upload(ctx, id, "", bundle)
		if err != nil {
			t.Fatalf("valid upload: %v", err)
		}
		created, err := h.client.CreateSession(ctx, "lab", "", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		callID, dl, err := h.client.Call(ctx, created.ID, "git_commit", hostproto.CommitArgs{
			RepoID: id, UploadID: uploadID, Tree: strings.Repeat("1", 40), Message: "feat: x", Branch: "main",
		})
		if err != nil {
			t.Fatalf("call: %v", err)
		}
		st, err := h.client.Poll(ctx, callID, dl)
		if err != nil {
			t.Fatalf("poll: %v", err)
		}
		if st.State != hostproto.StateFailed {
			t.Fatalf("state = %+v, want failed", st)
		}
		t.Logf("failure text: %q", st.Error)
		rw.assertPathFree(t, st.Error)
		for _, bad := range []string{"fatal:", "git ", "exit ", "/"} {
			if strings.Contains(st.Error, bad) {
				t.Fatalf("failure text %q contains %q", st.Error, bad)
			}
		}
	})

	t.Run("hookerr", func(t *testing.T) {
		hookDir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		hook := filepath.Join(hookDir, "noisy")
		mustWrite(t, hook, "#!/bin/sh\necho \"hook-says-no cwd=$PWD home=$HOME gitdir=$GIT_DIR\" >&2\nexit 1\n", 0o755)
		extra := "[hook \"e2e\"]\n\tevent = pre-commit\n\tcommand = " + hook

		run := func(t *testing.T, inherit bool) string {
			rw := newRWorld(t, rcfg{gitHooks: "host", hostGit: extra})
			if !inherit {
				rw.reconfigure(t, withHost(hostA, map[string]any{"git_hooks": nil}))
			}
			s := rw.startHosts(t)
			p := rw.newFixProxy(t, rw.enroll(t, s, hostA), fixProxyOpts{})
			repo := rw.newRepo(t, "proj", "")
			token, _ := p.register(t, "lab", repo)
			stageFile(t, repo, "a.txt", "x\n")
			head := sh(t, repo, "rev-parse", "HEAD")
			res := p.commit(t, token, "feat: hook fails")
			if sh(t, repo, "rev-parse", "HEAD") != head && res.IsError {
				t.Fatal("refused commit moved the branch")
			}
			if inherit {
				if !res.IsError {
					t.Fatalf("a failing hook did not fail the commit: %s", textOf(res))
				}
				rw.assertPathFree(t, textOf(res))
			}
			if !inherit && res.IsError {
				t.Fatalf("hook ran or commit failed without inherit: %s", textOf(res))
			}
			return textOf(res)
		}
		text := run(t, true)
		t.Logf("hook failure text: %q", text)
		if !strings.Contains(text, "hook-says-no") || len(text) > 1500 {
			t.Fatalf("hook failure text = %q, want the bounded hook message", text)
		}
		run(t, false)
	})
}

func TestRemoteFixDeniedCommitComputesNoDiff(t *testing.T) {
	deny := map[string]any{
		"name": "b is denied", "tier": "deny",
		"match": map[string]any{"tools": map[string]any{
			"git_commit": map[string]any{"facts": map[string]any{"session_host": hostB}},
		}},
	}
	rw := newRWorld(t, rcfg{})
	rw.reconfigure(t, withRules(deny))
	s := rw.startHosts(t)
	a := rw.enroll(t, s, hostA)
	b := rw.enroll(t, s, hostB)
	pa := rw.newFixProxy(t, a, fixProxyOpts{})
	pb := rw.newFixProxy(t, b, fixProxyOpts{})
	repoA := rw.newRepo(t, "proj-a", "")
	repoB := rw.newRepo(t, "proj-b", "")
	tokA, _ := pa.register(t, "lab-a", repoA)
	tokB, remoteB := pb.register(t, "lab-b", repoB)

	stageFile(t, repoB, "f.txt", "denied\n")
	head := sh(t, repoB, "rev-parse", "HEAD")
	res := pb.commit(t, tokB, "feat: denied by policy")
	if !res.IsError || !strings.Contains(textOf(res), "denied") {
		t.Fatalf("denied commit = %v %q", res.IsError, textOf(res))
	}
	rw.assertPathFree(t, textOf(res))
	if got := sh(t, repoB, "rev-parse", "HEAD"); got != head {
		t.Fatal("denied commit moved the branch")
	}
	diffsB := filepath.Join(rw.stateDir, "diffs", hostB)
	if files := filesUnder(t, diffsB); len(files) != 0 {
		t.Fatalf("a denied call stored a diff: %v", files)
	}
	var seen bool
	for _, r := range rw.sessionRecords(t, remoteB) {
		if r.Tool != "git_commit" {
			continue
		}
		seen = true
		if r.Facts["diff_sha256"] != "" || r.Facts["diff_stat"] != "" {
			t.Fatalf("a denied call computed a diff: %+v", r.Facts)
		}
		if r.Decision == "allowed" {
			t.Fatalf("denied call has an allow record: %+v", r)
		}
		if r.Decision == "denied" && (r.Rule != "b is denied" || len(r.PolicyFacts) == 0) {
			t.Fatalf("denied record lost its rule or policy facts: %+v", r)
		}
	}
	if !seen {
		t.Fatal("no audit record of the denied call")
	}

	stageFile(t, repoA, "f.txt", "allowed\n")
	if res := pa.commit(t, tokA, "feat: allowed"); res.IsError {
		t.Fatalf("host A commit failed: %s", textOf(res))
	}
	if files := filesUnder(t, filepath.Join(rw.stateDir, "diffs", hostA)); len(files) != 1 {
		t.Fatalf("host A diff files = %v, want one", files)
	}
}

func TestRemoteFixUploadIDIsMandatoryAndOneShot(t *testing.T) {
	rw := newRWorld(t, rcfg{})
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	p := rw.newFixProxy(t, h, fixProxyOpts{})
	repo := rw.newRepo(t, "proj", "")
	token, remoteID := p.register(t, "lab", repo)
	stageFile(t, repo, "f.txt", "x\n")
	if res := p.commit(t, token, "feat: first"); res.IsError {
		t.Fatalf("commit: %s", textOf(res))
	}
	_, args, uploadID := p.link.waitCall(t)

	noUpload := args
	noUpload.UploadID = ""
	code, body := hostCall(t, s, h, remoteID, hostproto.ToolGitCommit, noUpload)
	if code != http.StatusBadRequest || !strings.Contains(body, "upload_id is required") {
		t.Fatalf("git_commit without upload_id = %d %q", code, body)
	}

	ctx, cancel := context.WithTimeout(context.Background(), remoteWait)
	defer cancel()
	again := args
	again.UploadID = uploadID
	_, _, err := h.client.Call(ctx, remoteID, hostproto.ToolGitCommit, again)
	assertStatus(t, "second use of the upload id", err, http.StatusUnprocessableEntity)
	if msg := statusMessage(t, err, http.StatusUnprocessableEntity); msg != "unknown upload: upload the objects again" {
		t.Fatalf("second use message = %q", msg)
	}

	sums := p.sums.bundleSums()
	if len(sums) != 1 {
		t.Fatalf("bundle sums = %v", sums)
	}
	var found bool
	for _, r := range rw.sessionRecords(t, remoteID) {
		if r.Tool == "git_commit" && r.Phase == "decision" && r.Facts["diff_sha256"] != "" {
			found = true
			if got := r.Facts["bundle_sha256"]; got != sums[0] {
				t.Fatalf("audit bundle_sha256 = %q, want the uploaded bundle's %q", got, sums[0])
			}
		}
	}
	if !found {
		t.Fatalf("no decision record with a diff: %+v", rw.sessionRecords(t, remoteID))
	}
}
