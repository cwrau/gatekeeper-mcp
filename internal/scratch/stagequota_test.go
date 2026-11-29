package scratch

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func dirBomb(t *testing.T, e *env, dirs int) string {
	t.Helper()
	s := newSrc(t)
	empty := s.blob("")
	var top []entry
	for i := 0; i < dirs; i++ {
		sub := s.tree(entry{"100644", "f", empty})
		top = append(top, entry{"40000", fmt.Sprintf("d%05d", i), sub})
	}
	tree := s.tree(top...)
	s.commit(tree)
	if err := e.repo.Import(ctx(), s.bundle("bomb")); err != nil {
		t.Fatal(err)
	}
	return tree
}

func TestStageRefusesEntriesBombBeforeCheckout(t *testing.T) {
	e := newEnv(t, Config{MaxTreeEntries: 200})
	tree := dirBomb(t, e, 300)
	err := e.repo.Stage(ctx(), "", tree)
	if !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("stage err = %v, want ErrQuotaExceeded", err)
	}
	if files := worktreeFiles(t, e.repo.Dir); len(files) != 0 {
		t.Fatalf("worktree was written: %d files", len(files))
	}
}

func TestStageRefusesCheckoutThatCannotFitBeforeCheckout(t *testing.T) {
	e := newEnv(t, Config{MaxScratchBytes: 300 << 10})
	tree := dirBomb(t, e, 100)
	err := e.repo.Stage(ctx(), "", tree)
	if !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("stage err = %v, want ErrQuotaExceeded", err)
	}
	if files := worktreeFiles(t, e.repo.Dir); len(files) != 0 {
		t.Fatalf("worktree was written: %d files", len(files))
	}
}

func TestUnstageRemovesWorktreeButKeepsRepo(t *testing.T) {
	e := newEnv(t, Config{})
	tree := dirBomb(t, e, 5)
	if err := e.repo.Stage(ctx(), "", tree); err != nil {
		t.Fatal(err)
	}
	if len(worktreeFiles(t, e.repo.Dir)) != 5 {
		t.Fatal("stage did not check files out")
	}
	if err := e.repo.Unstage(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(e.repo.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != ".git" {
		t.Fatalf("leftovers after unstage: %v", entries)
	}
	if _, err := os.Stat(filepath.Join(e.repo.Dir, ".git", "HEAD")); err != nil {
		t.Fatal(err)
	}
}

func TestDirSizeCountsDirectoriesAndEmptyFiles(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 50; i++ {
		d := filepath.Join(root, fmt.Sprintf("d%d", i))
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "f"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := dirSize(root), int64(100*4096); got < want {
		t.Fatalf("dirSize = %d, want at least %d", got, want)
	}
}

func TestDirSizeCountsBlocksOfSmallFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := dirSize(root); got < 2*4096 {
		t.Fatalf("dirSize = %d, want a block for the file and the directory", got)
	}
}

func TestCheckRoomRefusesAnEntriesBombWithoutStaging(t *testing.T) {
	e := newEnv(t, Config{MaxTreeEntries: 200})
	tree := dirBomb(t, e, 300)
	if err := e.repo.CheckRoom(ctx(), tree); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("err = %v, want ErrQuotaExceeded", err)
	}
}
