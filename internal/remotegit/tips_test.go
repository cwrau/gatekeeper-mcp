package remotegit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
)

func TestAdoptResignedVerifiesEverySignatureBeforeWritingAnything(t *testing.T) {
	keys := t.TempDir()
	goodPriv, goodPub := sshKey(t, keys, "good")
	badPriv, _ := sshKey(t, keys, "bad")
	signers := filepath.Join(keys, "allowed_signers")
	write(t, signers, "* "+goodPub+"\n")
	v := Verifier{SSHAllowedSigners: signers}
	ctx := context.Background()

	s := newScenario(t)
	s.signKey = goodPriv
	s.chain(nil)
	if err := AdoptResignedVerified(ctx, gitexec.OSRunner{}, s.repo, "main", s.oldTip(), s.res, s.newTip, v); err != nil {
		t.Fatalf("good signatures: %v", err)
	}
	if runGit(t, s.dir, "rev-parse", "main") != s.newTip {
		t.Fatal("branch not moved")
	}

	for name, key := range map[string]string{"forged key": badPriv, "fake signature": ""} {
		t.Run(name, func(t *testing.T) {
			s := newScenario(t)
			s.signKey = key
			s.chain(nil)
			before := repoState(t, s.dir)
			err := AdoptResignedVerified(ctx, gitexec.OSRunner{}, s.repo, "main", s.oldTip(), s.res, s.newTip, v)
			if !errors.Is(err, ErrSignatureInvalid) {
				t.Fatalf("err = %v", err)
			}
			if repoState(t, s.dir) != before {
				t.Fatal("repository changed")
			}
		})
	}
}

func TestAdoptResignedVerifiesTheFirstEntryToo(t *testing.T) {
	keys := t.TempDir()
	_, goodPub := sshKey(t, keys, "good")
	badPriv, _ := sshKey(t, keys, "bad")
	signers := filepath.Join(keys, "allowed_signers")
	write(t, signers, "* "+goodPub+"\n")
	s := newScenario(t)
	s.signKey = badPriv
	s.chain(nil)
	before := repoState(t, s.dir)
	err := AdoptResignedVerified(context.Background(), gitexec.OSRunner{}, s.repo, "main", s.oldTip(), s.res, s.newTip, Verifier{SSHAllowedSigners: signers})
	if !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("err = %v", err)
	}
	if repoState(t, s.dir) != before {
		t.Fatal("repository changed")
	}
}

func historyRepo(t *testing.T) (dir string, ids []string) {
	t.Helper()
	dir = newRepo(t)
	ids = append(ids, commit(t, dir, "a.txt", "a\n", "one"))
	ids = append(ids, commit(t, dir, "b.txt", "b\n", "two"))
	ids = append(ids, commit(t, dir, "c.txt", "c\n", "three"))
	return dir, ids
}

func TestHavesReturnsIndependentCommitTipsNewestFirst(t *testing.T) {
	dir, ids := historyRepo(t)
	runGit(t, dir, "switch", "-q", "-c", "feat", ids[0])
	feat := commit(t, dir, "f.txt", "f\n", "feat")
	runGit(t, dir, "update-ref", "refs/remotes/origin/main", ids[1])
	runGit(t, dir, "update-ref", "refs/remotes/origin/feat", feat)
	runGit(t, dir, "switch", "-q", "--detach", ids[2])
	other := commit(t, dir, "d.txt", "d\n", "detached")

	got, err := Haves(context.Background(), gitexec.OSRunner{}, repoFor(t, dir), 0)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []string{feat, other}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("haves = %v, want %v", got, want)
	}
	for _, h := range got {
		if len(h) != 40 {
			t.Fatalf("short id %q", h)
		}
	}
}

func TestHavesCapsAndIgnoresNonCommits(t *testing.T) {
	dir, ids := historyRepo(t)
	for i := 0; i < 5; i++ {
		runGit(t, dir, "switch", "-q", "-c", "b"+string(rune('0'+i)), ids[0])
		commit(t, dir, "f"+string(rune('0'+i)), "x\n", "b")
	}
	blobFile := filepath.Join(t.TempDir(), "blob")
	write(t, blobFile, "blob")
	blob := runGit(t, dir, "hash-object", "-w", blobFile)
	runGit(t, dir, "update-ref", "refs/remotes/o/blob", blob)
	repo := repoFor(t, dir)
	all, err := Haves(context.Background(), gitexec.OSRunner{}, repo, 100)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(all, blob) {
		t.Fatal("a blob is not a have")
	}
	if len(all) < 5 {
		t.Fatalf("haves = %v", all)
	}
	two, err := Haves(context.Background(), gitexec.OSRunner{}, repo, 2)
	if err != nil || len(two) != 2 {
		t.Fatalf("cap: %v %v", two, err)
	}
}

func TestHavesOfAnUnbornRepositoryIsEmpty(t *testing.T) {
	dir := newRepo(t)
	got, err := Haves(context.Background(), gitexec.OSRunner{}, repoFor(t, dir), 10)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
}

func hostileSetup(t *testing.T, dir string) string {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "marker")
	script := filepath.Join(t.TempDir(), "evil.sh")
	write(t, script, "#!/bin/sh\ntouch "+marker+"\ncat\n")
	if err := os.Chmod(script, 0o755); err != nil {
		t.Fatal(err)
	}
	hooks := filepath.Join(t.TempDir(), "hooks")
	for _, h := range []string{"reference-transaction", "post-checkout", "pre-auto-gc"} {
		write(t, filepath.Join(hooks, h), "#!/bin/sh\ntouch "+marker+"\n")
		write(t, filepath.Join(dir, ".git", "hooks", h), "#!/bin/sh\ntouch "+marker+"\n")
		for _, p := range []string{filepath.Join(hooks, h), filepath.Join(dir, ".git", "hooks", h)} {
			if err := os.Chmod(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	for k, v := range map[string]string{
		"core.fsmonitor": script, "core.hooksPath": hooks, "core.pager": script, "gpg.program": script,
		"alias.for-each-ref": "!touch " + marker, "alias.merge-base": "!touch " + marker, "alias.rev-list": "!touch " + marker,
		"alias.update-ref": "!touch " + marker, "alias.bundle": "!touch " + marker, "alias.rev-parse": "!touch " + marker,
		"core.sshCommand": script,
	} {
		runGit(t, dir, "config", k, v)
	}
	return marker
}

func TestHavesAndBundleTipIgnoreHostileConfig(t *testing.T) {
	dir, ids := historyRepo(t)
	marker := hostileSetup(t, dir)
	repo := repoFor(t, dir)
	if _, err := Haves(context.Background(), gitexec.OSRunner{}, repo, 10); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(resolved(t, t.TempDir()), "tip.bundle")
	if err := BundleTip(context.Background(), gitexec.OSRunner{}, repo, ids[2], []string{ids[0]}, out); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTip(context.Background(), gitexec.OSRunner{}, repo, "main"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("hostile config ran: %v", err)
	}
}

func unreferencedCommit(t *testing.T, dir, parent string) string {
	t.Helper()
	tree := runGit(t, dir, "rev-parse", parent+"^{tree}")
	return runGit(t, dir, "commit-tree", "-m", "dangling", "-p", parent, tree)
}

func TestBundleTipBundlesAnExistingCommitWithoutTouchingTheRepository(t *testing.T) {
	dir, ids := historyRepo(t)
	tip := unreferencedCommit(t, dir, ids[2])
	repo := repoFor(t, dir)
	before := repoState(t, dir) + runGit(t, dir, "for-each-ref")
	out := filepath.Join(resolved(t, t.TempDir()), "tip.bundle")
	if err := BundleTip(context.Background(), gitexec.OSRunner{}, repo, tip, []string{ids[1]}, out); err != nil {
		t.Fatal(err)
	}
	if after := repoState(t, dir) + runGit(t, dir, "for-each-ref"); after != before {
		t.Fatalf("repository changed:\n%s\nwas\n%s", after, before)
	}
	fi, err := os.Stat(out)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("bundle: %v %v", fi, err)
	}
	heads := runGit(t, dir, "bundle", "list-heads", out)
	if heads != tip+" refs/heads/c0" {
		t.Fatalf("heads = %q", heads)
	}
	verify := runGit(t, dir, "bundle", "verify", out)
	if !strings.Contains(verify, ids[1]) {
		t.Fatalf("bundle does not require the have commit:\n%s", verify)
	}
	fresh := newRepo(t)
	runGit(t, fresh, "fetch", "-q", "--no-tags", dir, ids[1])
	runGit(t, fresh, "-c", "protocol.file.allow=always", "fetch", "-q", out, "refs/heads/c0:refs/heads/got")
	if runGit(t, fresh, "rev-parse", "got") != tip {
		t.Fatal("round trip failed")
	}
	if ents, err := os.ReadDir(repo.ShadowBase); err != nil || len(ents) != 0 {
		t.Fatalf("leftovers: %v %v", ents, err)
	}
}

func TestBundleTipWithoutHavesIsSelfContained(t *testing.T) {
	dir, ids := historyRepo(t)
	out := filepath.Join(resolved(t, t.TempDir()), "tip.bundle")
	if err := BundleTip(context.Background(), gitexec.OSRunner{}, repoFor(t, dir), ids[2], nil, out); err != nil {
		t.Fatal(err)
	}
	fresh := newRepo(t)
	runGit(t, fresh, "-c", "protocol.file.allow=always", "fetch", "-q", out, "refs/heads/c0:refs/heads/got")
	if runGit(t, fresh, "rev-parse", "got") != ids[2] {
		t.Fatal("round trip failed")
	}
}

func TestBundleTipRefusesBadInput(t *testing.T) {
	dir, ids := historyRepo(t)
	repo := repoFor(t, dir)
	blobFile := filepath.Join(t.TempDir(), "blob")
	write(t, blobFile, "blob")
	blob := runGit(t, dir, "hash-object", "-w", blobFile)
	tree := runGit(t, dir, "rev-parse", ids[2]+"^{tree}")
	out := filepath.Join(resolved(t, t.TempDir()), "tip.bundle")
	before := repoState(t, dir)
	cases := map[string]struct {
		tip  string
		have []string
		out  string
		want error
	}{
		"short tip":   {ids[2][:10], nil, out, ErrInvalidArgument},
		"upper tip":   {strings.ToUpper(ids[2]), nil, out, ErrInvalidArgument},
		"missing tip": {strings.Repeat("b", 40), nil, out, ErrInvalidArgument},
		"blob tip":    {blob, nil, out, ErrInvalidArgument},
		"tree tip":    {tree, nil, out, ErrInvalidArgument},
		"bad have":    {ids[2], []string{"nothex"}, out, ErrInvalidArgument},
		"short have":  {ids[2], []string{ids[0][:8]}, out, ErrInvalidArgument},
		"no output":   {ids[2], nil, "", ErrInvalidArgument},
		"tip in have": {ids[1], []string{ids[2]}, out, ErrNothingToBundle},
		"tip is have": {ids[2], []string{ids[2]}, out, ErrNothingToBundle},
	}
	for name, c := range cases {
		err := BundleTip(context.Background(), gitexec.OSRunner{}, repo, c.tip, c.have, c.out)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
	if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("bundle written: %v", err)
	}
	if repoState(t, dir) != before {
		t.Fatal("repository changed")
	}
}

func TestBundleTipIgnoresUnknownHaves(t *testing.T) {
	dir, ids := historyRepo(t)
	out := filepath.Join(resolved(t, t.TempDir()), "tip.bundle")
	if err := BundleTip(context.Background(), gitexec.OSRunner{}, repoFor(t, dir), ids[2], []string{strings.Repeat("c", 40), ids[0]}, out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(runGit(t, dir, "bundle", "verify", out), ids[0]) {
		t.Fatal("known have not used")
	}
}

func TestReadTip(t *testing.T) {
	dir, ids := historyRepo(t)
	repo := repoFor(t, dir)
	got, err := ReadTip(context.Background(), gitexec.OSRunner{}, repo, "main")
	if err != nil || got != ids[2] {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := ReadTip(context.Background(), gitexec.OSRunner{}, repo, "nope"); !errors.Is(err, gitexec.ErrUnknownBranch) {
		t.Fatalf("unknown branch: %v", err)
	}
	if _, err := ReadTip(context.Background(), gitexec.OSRunner{}, repo, "../x"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("invalid branch: %v", err)
	}
}
