package pathmap

import (
	"os"
	"path/filepath"
	"testing"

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

func TestGitDirsWorktree(t *testing.T) {
	root, pm := setup(t)
	common := filepath.Join(root, "proj", ".git")
	wtGit := filepath.Join(common, "worktrees", "w")
	if err := os.MkdirAll(wtGit, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(wtGit, "commondir"), []byte("../..\n"), 0o644)
	wt := filepath.Join(root, "proj", "sub")
	os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+wtGit+"\n"), 0o644)
	g, c, err := GitDirs(pm, wt)
	if err != nil || g != wtGit || c != common {
		t.Fatalf("got %q %q %v", g, c, err)
	}
}

func TestGitDirsOutside(t *testing.T) {
	root, pm := setup(t)
	outside := t.TempDir()
	wt := filepath.Join(root, "proj", "sub")
	os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+outside+"\n"), 0o644)
	if _, _, err := GitDirs(pm, wt); err == nil {
		t.Fatal("gitdir outside roots accepted")
	}
	// commondir pointing outside
	gd := filepath.Join(root, "proj", "gd")
	os.MkdirAll(gd, 0o755)
	os.WriteFile(filepath.Join(gd, "commondir"), []byte(outside+"\n"), 0o644)
	os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+gd+"\n"), 0o644)
	if _, _, err := GitDirs(pm, wt); err == nil {
		t.Fatal("commondir outside roots accepted")
	}
}

func TestGitDirsMissing(t *testing.T) {
	root, pm := setup(t)
	if _, _, err := GitDirs(pm, filepath.Join(root, "proj")); err == nil {
		t.Fatal("missing .git accepted")
	}
}
