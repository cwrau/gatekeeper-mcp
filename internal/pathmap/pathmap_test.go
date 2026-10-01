package pathmap

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func setup(t *testing.T) (root string, pm []session.PathPair) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "proj", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root, []session.PathPair{{Container: "/workspace", Host: filepath.Join(root, "proj")}}
}

func TestResolveOK(t *testing.T) {
	root, pm := setup(t)
	got, err := Resolve(pm, "/workspace/sub")
	if err != nil || got != filepath.Join(root, "proj", "sub") {
		t.Fatalf("got %q %v", got, err)
	}
	got, err = Resolve(pm, "/workspace")
	if err != nil || got != filepath.Join(root, "proj") {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestResolveRejects(t *testing.T) {
	root, pm := setup(t)
	for _, p := range []string{"/workspace/../etc", "/workspace2", "/other", "relative"} {
		if _, err := Resolve(pm, p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
	if err := os.Symlink("/etc", filepath.Join(root, "proj", "escape")); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(pm, "/workspace/escape"); err == nil {
		t.Error("symlink escape accepted")
	}
}

func TestResolveUncleanPaths(t *testing.T) {
	root, _ := setup(t)
	// Test unclean Container/Host entries with symlinks
	// Create a symlink that when dereferenced leads to the actual location
	symRoot := filepath.Dir(root)
	linkName := filepath.Join(symRoot, "link")
	if err := os.Symlink(root, linkName); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(linkName)

	// Mapping with unclean paths that should resolve correctly
	pm := []session.PathPair{
		{Container: "/workspace/", Host: filepath.Join(linkName, "proj", "..", "proj")},
	}
	cleanHost := filepath.Join(root, "proj")
	got, err := Resolve(pm, "/workspace/sub")
	if err != nil || got != filepath.Join(cleanHost, "sub") {
		t.Fatalf("got %q %v (expected %q)", got, err, filepath.Join(cleanHost, "sub"))
	}
}

func TestResolveBestMatch(t *testing.T) {
	root, pm := setup(t)
	// Multiple overlapping mappings; longest should win
	pm = append(pm, session.PathPair{Container: "/workspace/sub", Host: filepath.Join(root, "proj", "sub")})
	got, err := Resolve(pm, "/workspace/sub")
	if err != nil || got != filepath.Join(root, "proj", "sub") {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestResolveSymlinkHostRoot(t *testing.T) {
	root, pm := setup(t)
	// Create a symlink to proj and map that
	symProj := filepath.Join(filepath.Dir(root), "sym")
	if err := os.Symlink(filepath.Join(root, "proj"), symProj); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(symProj)

	pm = []session.PathPair{{Container: "/workspace", Host: symProj}}
	got, err := Resolve(pm, "/workspace/sub")
	if err != nil || got != filepath.Join(root, "proj", "sub") {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestResolveContainmentSingleRoot(t *testing.T) {
	// Verify Resolve only allows paths in the selected root, not other mapped roots
	root, pm := setup(t)
	root2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root2, "other"), 0o755); err != nil {
		t.Fatal(err)
	}
	pm = append(pm, session.PathPair{Container: "/other", Host: root2})

	// Create a symlink from proj into root2
	linkName := filepath.Join(root, "proj", "escape")
	if err := os.Symlink(root2, linkName); err != nil {
		t.Fatal(err)
	}

	// Resolve should reject the escape even though root2 is a mapped root
	if _, err := Resolve(pm, "/workspace/escape"); err == nil {
		t.Error("cross-root symlink escape accepted")
	}
}

func TestGitDirsPlain(t *testing.T) {
	root, pm := setup(t)
	gd := filepath.Join(root, "proj", ".git")
	if err := os.Mkdir(gd, 0o755); err != nil {
		t.Fatal(err)
	}
	g, c, err := GitDirs(pm, filepath.Join(root, "proj"))
	if err != nil || g != gd || c != gd {
		t.Fatalf("got %q %q %v", g, c, err)
	}
}

func TestGitDirsPlainWithCommondir(t *testing.T) {
	root, pm := setup(t)
	// Plain .git dir with a commondir file pointing inside
	gd := filepath.Join(root, "proj", ".git")
	if err := os.Mkdir(gd, 0o755); err != nil {
		t.Fatal(err)
	}
	commonGd := filepath.Join(root, "proj", "common")
	if err := os.Mkdir(commonGd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gd, "commondir"), []byte("../common\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	g, c, err := GitDirs(pm, filepath.Join(root, "proj"))
	if err != nil || g != gd || c != commonGd {
		t.Fatalf("got %q %q %v", g, c, err)
	}
}

func TestGitDirsPlainCommondirOutside(t *testing.T) {
	root, pm := setup(t)
	gd := filepath.Join(root, "proj", ".git")
	if err := os.Mkdir(gd, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(gd, "commondir"), []byte(outside+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := GitDirs(pm, filepath.Join(root, "proj"))
	if err == nil || !errors.Is(err, ErrOutside) {
		t.Fatalf("plaindir commondir outside not rejected: %v", err)
	}
}

func TestGitDirsSymlinkValid(t *testing.T) {
	root, pm := setup(t)
	realGd := filepath.Join(root, "proj", "real.git")
	if err := os.Mkdir(realGd, 0o755); err != nil {
		t.Fatal(err)
	}
	symGd := filepath.Join(root, "proj", ".git")
	if err := os.Symlink(realGd, symGd); err != nil {
		t.Fatal(err)
	}
	g, c, err := GitDirs(pm, filepath.Join(root, "proj"))
	if err != nil || g != realGd || c != realGd {
		t.Fatalf("got %q %q %v", g, c, err)
	}
}

func TestGitDirsSymlinkValidWithCommondir(t *testing.T) {
	root, pm := setup(t)
	// Symlinked .git dir with commondir file
	realGd := filepath.Join(root, "proj", "real.git")
	if err := os.Mkdir(realGd, 0o755); err != nil {
		t.Fatal(err)
	}
	commonGd := filepath.Join(root, "proj", "common")
	if err := os.Mkdir(commonGd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realGd, "commondir"), []byte("../common\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	symGd := filepath.Join(root, "proj", ".git")
	if err := os.Symlink(realGd, symGd); err != nil {
		t.Fatal(err)
	}
	g, c, err := GitDirs(pm, filepath.Join(root, "proj"))
	if err != nil || g != realGd || c != commonGd {
		t.Fatalf("got %q %q %v", g, c, err)
	}
}

func TestGitDirsSymlinkToGitFile(t *testing.T) {
	root, pm := setup(t)
	// Create a gitfile outside (containing gitdir: /etc)
	outside := t.TempDir()
	gitFile := filepath.Join(outside, "git.txt")
	if err := os.WriteFile(gitFile, []byte("gitdir: /etc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	symGd := filepath.Join(root, "proj", ".git")
	if err := os.Symlink(gitFile, symGd); err != nil {
		t.Fatal(err)
	}
	_, _, err := GitDirs(pm, filepath.Join(root, "proj"))
	if err == nil {
		t.Fatal("symlink to gitfile accepted")
	}
}

func TestGitDirsWorktree(t *testing.T) {
	root, pm := setup(t)
	common := filepath.Join(root, "proj", ".git")
	wtGit := filepath.Join(common, "worktrees", "w")
	if err := os.MkdirAll(wtGit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtGit, "commondir"), []byte("../..\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wt := filepath.Join(root, "proj", "sub")
	if err := os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+wtGit+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	g, c, err := GitDirs(pm, wt)
	if err != nil || g != wtGit || c != common {
		t.Fatalf("got %q %q %v", g, c, err)
	}
}

func TestGitDirsRelativeGitdirOutside(t *testing.T) {
	root, pm := setup(t)
	// Create the outside directory that will be referenced
	// gitdir: ../../outside relative to hostRepo (/tmp/.../001/proj/sub) resolves to /tmp/.../001/outside
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(outside)

	wt := filepath.Join(root, "proj", "sub")
	if err := os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: ../../outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := GitDirs(pm, wt)
	if err == nil || !errors.Is(err, ErrOutside) {
		t.Fatalf("relative gitdir outside not rejected: %v", err)
	}
}

func TestGitDirsRelativeCommondirOutside(t *testing.T) {
	root, pm := setup(t)
	// Create the outside directory that will be referenced
	// commondir: ../../outside relative to gitDir (/tmp/.../001/proj/.git) resolves to /tmp/.../001/outside
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(outside)

	gd := filepath.Join(root, "proj", ".git")
	if err := os.Mkdir(gd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gd, "commondir"), []byte("../../outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := GitDirs(pm, filepath.Join(root, "proj"))
	if err == nil || !errors.Is(err, ErrOutside) {
		t.Fatalf("relative commondir outside not rejected: %v", err)
	}
}

func TestGitDirsOutside(t *testing.T) {
	root, pm := setup(t)
	outside := t.TempDir()
	wt := filepath.Join(root, "proj", "sub")
	if err := os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+outside+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := GitDirs(pm, wt)
	if err == nil || !errors.Is(err, ErrOutside) {
		t.Fatalf("gitdir outside roots not rejected: %v", err)
	}
}

func TestGitDirsOutsideCommondir(t *testing.T) {
	root, pm := setup(t)
	outside := t.TempDir()
	gd := filepath.Join(root, "proj", "gd")
	if err := os.MkdirAll(gd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gd, "commondir"), []byte(outside+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wt := filepath.Join(root, "proj", "sub")
	if err := os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+gd+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := GitDirs(pm, wt)
	if err == nil || !errors.Is(err, ErrOutside) {
		t.Fatalf("commondir outside roots not rejected: %v", err)
	}
}

func TestGitDirsMissing(t *testing.T) {
	root, pm := setup(t)
	_, _, err := GitDirs(pm, filepath.Join(root, "proj"))
	if err == nil {
		t.Fatal("missing .git accepted")
	}
}

func TestGitDirsFifo(t *testing.T) {
	// Guard against hanging on FIFO read
	root, pm := setup(t)
	fifoPath := filepath.Join(root, "proj", ".git")
	if err := syscall.Mkfifo(fifoPath, 0o644); err != nil {
		t.Skipf("mkfifo not supported: %v", err)
	}
	defer os.Remove(fifoPath)

	done := make(chan error, 1)
	go func() {
		_, _, err := GitDirs(pm, filepath.Join(root, "proj"))
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO .git accepted")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("GitDirs hung on FIFO .git")
	}
}

func TestGitDirsCommondirSymlinkToDevZero(t *testing.T) {
	root, pm := setup(t)
	gd := filepath.Join(root, "proj", ".git")
	if err := os.Mkdir(gd, 0o755); err != nil {
		t.Fatal(err)
	}
	cdPath := filepath.Join(gd, "commondir")
	if err := os.Symlink("/dev/zero", cdPath); err != nil {
		t.Fatal(err)
	}
	_, _, err := GitDirs(pm, filepath.Join(root, "proj"))
	if err == nil {
		t.Fatal("commondir symlink to /dev/zero accepted")
	}
}

func TestGitDirsCommondirUnreadable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("test requires non-root")
	}
	root, pm := setup(t)
	gd := filepath.Join(root, "proj", ".git")
	if err := os.Mkdir(gd, 0o755); err != nil {
		t.Fatal(err)
	}
	cdPath := filepath.Join(gd, "commondir")
	if err := os.WriteFile(cdPath, []byte("../common\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(cdPath, 0o644)
	_, _, err := GitDirs(pm, filepath.Join(root, "proj"))
	if err == nil {
		t.Fatal("unreadable commondir accepted")
	}
}

func TestGitDirsMultipleMappedRoots(t *testing.T) {
	root, pm := setup(t)
	root2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root2, "other"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Add a second mapped root
	pm = append(pm, session.PathPair{Container: "/other", Host: root2})

	// Create a worktree with commondir in the other mapped root
	gd1 := filepath.Join(root, "proj", "worktrees", "w")
	if err := os.MkdirAll(gd1, 0o755); err != nil {
		t.Fatal(err)
	}
	cd := filepath.Join(root2, "other", "common")
	if err := os.Mkdir(cd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gd1, "commondir"), []byte(cd+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wt := filepath.Join(root, "proj", "sub")
	if err := os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+gd1+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	g, c, err := GitDirs(pm, wt)
	if err != nil || g != gd1 || c != cd {
		t.Fatalf("got %q %q %v", g, c, err)
	}
}
