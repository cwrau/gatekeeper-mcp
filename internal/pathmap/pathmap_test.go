package pathmap

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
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
	// These paths should all be rejected with ErrOutside
	for _, p := range []string{"/workspace/../etc", "/workspace2", "/other"} {
		_, err := Resolve(pm, p)
		if err == nil || !errors.Is(err, ErrOutside) {
			t.Errorf("%q: got err %v, want ErrOutside", p, err)
		}
	}
	// Relative path gets different error (not absolute)
	_, err := Resolve(pm, "relative")
	if err == nil {
		t.Errorf("relative: path accepted")
	}
	if err := os.Symlink("/etc", filepath.Join(root, "proj", "escape")); err != nil {
		t.Fatal(err)
	}
	_, escapeErr := Resolve(pm, "/workspace/escape")
	if escapeErr == nil || !errors.Is(escapeErr, ErrOutside) {
		t.Errorf("symlink escape: got err %v, want ErrOutside", escapeErr)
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
	root, _ := setup(t)
	// Create a symlink to proj and map that
	symProj := filepath.Join(filepath.Dir(root), "sym")
	if err := os.Symlink(filepath.Join(root, "proj"), symProj); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(symProj)

	pm := []session.PathPair{{Container: "/workspace", Host: symProj}}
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
	_, err := Resolve(pm, "/workspace/escape")
	if err == nil || !errors.Is(err, ErrOutside) {
		t.Errorf("cross-root symlink escape: got err %v, want ErrOutside", err)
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
	t.Cleanup(func() {
		if err := os.Chmod(cdPath, 0o600); err != nil {
			t.Error(err)
		}
	})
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

func TestResolveSamePrefixSibling(t *testing.T) {
	root, pm := setup(t)
	// Create a sibling directory inside root with a name that is a string prefix match
	// e.g., mapped Host = root/proj, sibling = root/proj-evil (sibling of proj)
	// A symlink in proj pointing to ../proj-evil should be rejected by within()
	projEvil := filepath.Join(root, "proj-evil")
	if err := os.Mkdir(projEvil, 0o755); err != nil {
		t.Fatal(err)
	}

	// Create symlink inside proj pointing to the sibling
	linkName := filepath.Join(root, "proj", "escape")
	if err := os.Symlink(projEvil, linkName); err != nil {
		t.Fatal(err)
	}

	// Resolve should reject this with ErrOutside (within() must enforce / boundary)
	// If within() used plain strings.HasPrefix(p, root), this would wrongly accept:
	// root=/tmp/xyz, projEvil=/tmp/xyz-evil matches HasPrefix
	_, err := Resolve(pm, "/workspace/escape")
	if err == nil || !errors.Is(err, ErrOutside) {
		t.Errorf("same-prefix sibling escape: got err %v, want ErrOutside", err)
	}
}

func TestResolveUncleanContainerWithDotDot(t *testing.T) {
	root, _ := setup(t)
	// Unclean Container entry with .. and trailing-slash Host
	pm := []session.PathPair{
		{Container: "/a/../workspace", Host: filepath.Join(root, "proj") + "/"},
	}
	got, err := Resolve(pm, "/workspace/sub")
	if err != nil || got != filepath.Join(root, "proj", "sub") {
		t.Fatalf("got %q %v (expected %q)", got, err, filepath.Join(root, "proj", "sub"))
	}
}

func TestGitDirsGitdirInSecondRoot(t *testing.T) {
	// GitDirs allows gitdir in any mapped root (worktree scenarios)
	root, pm := setup(t)
	root2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root2, "other"), 0o755); err != nil {
		t.Fatal(err)
	}
	pm = append(pm, session.PathPair{Container: "/other", Host: root2})

	// Create gitdir in the second mapped root
	gd := filepath.Join(root2, "other", ".git")
	if err := os.Mkdir(gd, 0o755); err != nil {
		t.Fatal(err)
	}

	// Create a worktree in first root pointing to gitdir in second root
	wt := filepath.Join(root, "proj", "sub")
	if err := os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+gd+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	g, c, err := GitDirs(pm, wt)
	if err != nil || g != gd || c != gd {
		t.Fatalf("got %q %q %v", g, c, err)
	}
}

func TestGitDirsSymlinkToGitFileInside(t *testing.T) {
	// Symlinked .git to a regular gitfile inside the same root should be rejected
	root, pm := setup(t)
	// Create a gitfile (containing gitdir pointer)
	gitFile := filepath.Join(root, "proj", "mygit")
	if err := os.WriteFile(gitFile, []byte("gitdir: /tmp/fake\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Create symlink .git pointing to the gitfile
	symGit := filepath.Join(root, "proj", ".git")
	if err := os.Symlink(gitFile, symGit); err != nil {
		t.Fatal(err)
	}

	_, _, err := GitDirs(pm, filepath.Join(root, "proj"))
	if err == nil {
		t.Fatal("symlink to gitfile inside root accepted")
	}
	// Should not be ErrOutside (file is inside the root, just not a directory)
	if errors.Is(err, ErrOutside) {
		t.Errorf("symlink to gitfile inside: got ErrOutside, want different error")
	}
}

func TestGitDirsOversizeCommondir(t *testing.T) {
	// commondir file with 5000 bytes should error (exceeds limit)
	root, pm := setup(t)
	gd := filepath.Join(root, "proj", ".git")
	if err := os.Mkdir(gd, 0o755); err != nil {
		t.Fatal(err)
	}

	// Create a oversize commondir file
	cdPath := filepath.Join(gd, "commondir")
	oversizeData := make([]byte, 5000)
	for i := range oversizeData {
		oversizeData[i] = 'a'
	}
	oversizeData[4999] = '\n'
	if err := os.WriteFile(cdPath, oversizeData, 0o644); err != nil {
		t.Fatal(err)
	}

	_, _, err := GitDirs(pm, filepath.Join(root, "proj"))
	if err == nil {
		t.Fatal("oversize commondir accepted")
	}
}

func TestGitDirsGitfileWithRegularFileTarget(t *testing.T) {
	// Gitfile (gitdir pointer) whose gitdir target is a regular file, not a directory
	root, pm := setup(t)
	wt := filepath.Join(root, "proj", "sub")

	// Create a regular file to serve as gitdir target
	fakeGitDir := filepath.Join(root, "proj", "fake.git")
	if err := os.WriteFile(fakeGitDir, []byte("not a directory\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Create .git file pointing to this regular file
	if err := os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+fakeGitDir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, _, err := GitDirs(pm, wt)
	if err == nil {
		t.Fatal("gitfile with regular file target accepted")
	}
	// Should not be ErrOutside
	if errors.Is(err, ErrOutside) {
		t.Errorf("gitfile with regular target: got ErrOutside, want different error")
	}
	// Should identify the not-a-directory condition
	if !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("gitfile with regular target: got %q, want message containing 'not a directory'", err)
	}
}

func TestGitDirsCommondirRegularFile(t *testing.T) {
	// Commondir pointing at a regular file, not a directory
	root, pm := setup(t)
	gd := filepath.Join(root, "proj", ".git")
	if err := os.Mkdir(gd, 0o755); err != nil {
		t.Fatal(err)
	}

	// Create a regular file to serve as commondir target
	fakeCommon := filepath.Join(root, "proj", "fake.common")
	if err := os.WriteFile(fakeCommon, []byte("not a directory\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Create commondir file pointing to this regular file
	if err := os.WriteFile(filepath.Join(gd, "commondir"), []byte(fakeCommon+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, _, err := GitDirs(pm, filepath.Join(root, "proj"))
	if err == nil {
		t.Fatal("commondir pointing to regular file accepted")
	}
	// Should not be ErrOutside
	if errors.Is(err, ErrOutside) {
		t.Errorf("commondir regular file: got ErrOutside, want different error")
	}
	// Should identify the not-a-directory condition
	if !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("commondir regular file: got %q, want message containing 'not a directory'", err)
	}
}

func TestGitDirsCommondirDanglingSymlink(t *testing.T) {
	// Commondir file is a dangling symlink (not a regular file)
	root, pm := setup(t)
	gd := filepath.Join(root, "proj", ".git")
	if err := os.Mkdir(gd, 0o755); err != nil {
		t.Fatal(err)
	}

	// Create a dangling symlink as commondir
	cdPath := filepath.Join(gd, "commondir")
	if err := os.Symlink("/nonexistent/path", cdPath); err != nil {
		t.Fatal(err)
	}

	_, _, err := GitDirs(pm, filepath.Join(root, "proj"))
	if err == nil {
		t.Fatal("dangling symlink commondir accepted")
	}
	// Should be an error, not "no commondir"
	// Dangling symlinks are not regular files, so readFileLimit should reject them
}

func TestRootOf(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"outer/inner/repo", "outer/other", "real/repo", "outer2"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	pm := []session.PathPair{
		{Container: "/o", Host: filepath.Join(root, "outer")},
		{Container: "/i", Host: filepath.Join(root, "outer", "inner")},
		{Container: "/l", Host: filepath.Join(root, "link")},
		{Container: "/gone", Host: filepath.Join(root, "missing")},
	}
	for _, tc := range []struct{ in, want string }{
		{filepath.Join(root, "outer", "inner", "repo"), filepath.Join(root, "outer", "inner")},
		{filepath.Join(root, "outer", "inner"), filepath.Join(root, "outer", "inner")},
		{filepath.Join(root, "outer", "other"), filepath.Join(root, "outer")},
		{filepath.Join(root, "real", "repo"), filepath.Join(root, "real")},
		{filepath.Join(root, "link", "repo"), filepath.Join(root, "real")},
	} {
		got, err := RootOf(pm, tc.in)
		if err != nil || got != tc.want {
			t.Errorf("RootOf(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{filepath.Join(root, "outer2"), root, "/"} {
		if got, err := RootOf(pm, in); !errors.Is(err, ErrOutside) {
			t.Errorf("RootOf(%q) = %q, %v; want ErrOutside", in, got, err)
		}
	}
	if _, err := RootOf(pm, "outer/inner"); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Errorf("relative path: %v", err)
	}
	if _, err := RootOf(pm, filepath.Join(root, "outer", "nope")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing path: %v", err)
	}
	if _, err := RootOf(nil, filepath.Join(root, "outer")); !errors.Is(err, ErrOutside) {
		t.Errorf("empty map: %v", err)
	}
}
