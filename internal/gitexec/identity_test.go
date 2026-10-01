package gitexec

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// ---------------------------------------------------------------- branch tip read through os.Root

const sha256Tip = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// tipTree makes <root>/proj/.git with an empty refs/heads and returns root and the common dir.
func tipTree(t *testing.T) (root, common string) {
	t.Helper()
	root = resolved(t, t.TempDir())
	common = filepath.Join(root, "proj", ".git")
	if err := os.MkdirAll(filepath.Join(common, "refs", "heads"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root, common
}

func looseRef(t *testing.T, common, branch, content string) {
	t.Helper()
	mustWrite(t, filepath.Join(common, "refs", "heads", branch), content, 0o644)
}

func packedRefs(t *testing.T, common, content string) {
	t.Helper()
	mustWrite(t, filepath.Join(common, "packed-refs"), content, 0o644)
}

func TestReadBranchTipLooseAndPacked(t *testing.T) {
	for _, tc := range []struct {
		name, branch, loose, packed, want string
		hexLen                            int
	}{
		{name: "loose", branch: "main", loose: fakeSHA + "\n", want: fakeSHA},
		{name: "loose without newline", branch: "main", loose: fakeSHA, want: fakeSHA},
		{name: "loose with dots and slashes", branch: "feat/v1.2/x.y", loose: fakeSHA + "\n", want: fakeSHA},
		{name: "packed", branch: "feat/x.y", want: otherSHA,
			packed: "# pack-refs with: peeled fully-peeled sorted \n" + fakeSHA + " refs/heads/feat/x\n" +
				otherSHA + " refs/heads/feat/x.y\n^" + fakeSHA + "\n" + fakeSHA + " refs/tags/feat/x.y\n"},
		{name: "packed last line without newline", branch: "main", packed: otherSHA + " refs/heads/main", want: otherSHA},
		{name: "loose beats packed", branch: "main", loose: fakeSHA + "\n", packed: otherSHA + " refs/heads/main\n", want: fakeSHA},
		{name: "packed only matches the exact name", branch: "x", want: fakeSHA,
			packed: otherSHA + " refs/heads/x/y\n" + otherSHA + " refs/remotes/o/refs/heads/x\n" + fakeSHA + " refs/heads/x\n"},
		{name: "sha256", branch: "main", loose: sha256Tip + "\n", want: sha256Tip, hexLen: 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, common := tipTree(t)
			if tc.loose != "" {
				looseRef(t, common, tc.branch, tc.loose)
			}
			if tc.packed != "" {
				packedRefs(t, common, tc.packed)
			}
			hexLen := cmpOr(tc.hexLen, 40)
			got, err := readBranchTip(root, common, tc.branch, hexLen)
			if err != nil || got != tc.want {
				t.Fatalf("readBranchTip = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func cmpOr(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}

func TestReadBranchTipMissingBranch(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, common string)
	}{
		{"no ref, no packed-refs", func(*testing.T, string) {}},
		{"packed-refs without it", func(t *testing.T, common string) { packedRefs(t, common, fakeSHA+" refs/heads/other\n") }},
		{"parent is a file", func(t *testing.T, common string) { looseRef(t, common, "feat", fakeSHA+"\n") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, common := tipTree(t)
			tc.setup(t, common)
			if got, err := readBranchTip(root, common, "feat/x", 40); !errors.Is(err, ErrUnknownBranch) || got != "" {
				t.Fatalf("got %q, %v; want ErrUnknownBranch", got, err)
			}
		})
	}
}

func TestReadBranchTipRejectsBadContent(t *testing.T) {
	for _, tc := range []struct {
		name, loose, packed string
	}{
		{name: "symbolic ref", loose: "ref: refs/heads/other\n"},
		{name: "short", loose: fakeSHA[:39] + "\n"},
		{name: "sha256 length in a sha1 repo", loose: sha256Tip + "\n"},
		{name: "uppercase", loose: strings.ToUpper(fakeSHA) + "\n"},
		{name: "non-hex", loose: "g" + fakeSHA[1:] + "\n"},
		{name: "two lines", loose: fakeSHA + "\n" + otherSHA + "\n"},
		{name: "CRLF", loose: fakeSHA + "\r\n"},
		{name: "empty", loose: "\n"},
		{name: "oversized loose ref", loose: fakeSHA + strings.Repeat("\n", maxLooseRef)},
		{name: "garbled packed entry", packed: "zz refs/heads/main\n"},
		{name: "duplicate packed entry", packed: fakeSHA + " refs/heads/main\n" + otherSHA + " refs/heads/main\n"},
		{name: "oversized packed-refs", packed: fakeSHA + " refs/heads/main\n" + strings.Repeat("#", maxPackedRef)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, common := tipTree(t)
			if tc.loose != "" {
				looseRef(t, common, "main", tc.loose)
			}
			if tc.packed != "" {
				packedRefs(t, common, tc.packed)
			}
			got, err := readBranchTip(root, common, "main", 40)
			if !errors.Is(err, ErrInvalidRepo) || got != "" {
				t.Fatalf("got %q, %v; want ErrInvalidRepo", got, err)
			}
			assertPathFree(t, err.Error())
		})
	}
}

func TestReadBranchTipSymlinks(t *testing.T) {
	t.Run("ref file symlinked outside the root", func(t *testing.T) {
		root, common := tipTree(t)
		outside := filepath.Join(resolved(t, t.TempDir()), "ref")
		mustWrite(t, outside, otherSHA+"\n", 0o644)
		mustSymlink(t, outside, filepath.Join(common, "refs", "heads", "main"))
		if got, err := readBranchTip(root, common, "main", 40); !errors.Is(err, ErrInvalidRepo) || got != "" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
	t.Run("ref file symlinked inside the root", func(t *testing.T) {
		root, common := tipTree(t)
		mustWrite(t, filepath.Join(common, "refs", "heads", "real"), otherSHA+"\n", 0o644)
		mustSymlink(t, "real", filepath.Join(common, "refs", "heads", "main"))
		if got, err := readBranchTip(root, common, "main", 40); !errors.Is(err, ErrInvalidRepo) || got != "" {
			t.Fatalf("symlinked ref file must not be read: got %q, %v", got, err)
		}
	})
	t.Run("refs/heads directory symlinked outside the root", func(t *testing.T) {
		root, common := tipTree(t)
		outside := resolved(t, t.TempDir())
		mustWrite(t, filepath.Join(outside, "main"), otherSHA+"\n", 0o644)
		if err := os.Remove(filepath.Join(common, "refs", "heads")); err != nil {
			t.Fatal(err)
		}
		mustSymlink(t, outside, filepath.Join(common, "refs", "heads"))
		if got, err := readBranchTip(root, common, "main", 40); !errors.Is(err, ErrInvalidRepo) || got != "" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
	t.Run(".git symlinked outside the mapped root", func(t *testing.T) {
		root := resolved(t, t.TempDir())
		other := resolved(t, t.TempDir())
		mustWrite(t, filepath.Join(other, ".git", "refs", "heads", "main"), otherSHA+"\n", 0o644)
		mustSymlink(t, filepath.Join(other, ".git"), filepath.Join(root, "proj", ".git"))
		got, err := readBranchTip(root, filepath.Join(root, "proj", ".git"), "main", 40)
		if !errors.Is(err, ErrInvalidRepo) || got != "" {
			t.Fatalf("got %q, %v", got, err)
		}
		assertPathFree(t, err.Error())
	})
	t.Run(".git symlinked inside the same mapped root", func(t *testing.T) {
		root := resolved(t, t.TempDir())
		mustWrite(t, filepath.Join(root, "store", "proj.git", "refs", "heads", "main"), fakeSHA+"\n", 0o644)
		mustSymlink(t, "../store/proj.git", filepath.Join(root, "proj", ".git"))
		if got, err := readBranchTip(root, filepath.Join(root, "proj", ".git"), "main", 40); err != nil || got != fakeSHA {
			t.Fatalf("got %q, %v; want %s", got, err, fakeSHA)
		}
	})
	t.Run("packed-refs symlinked outside the root", func(t *testing.T) {
		root, common := tipTree(t)
		outside := filepath.Join(resolved(t, t.TempDir()), "packed")
		mustWrite(t, outside, otherSHA+" refs/heads/main\n", 0o644)
		mustSymlink(t, outside, filepath.Join(common, "packed-refs"))
		if got, err := readBranchTip(root, common, "main", 40); !errors.Is(err, ErrInvalidRepo) || got != "" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
	t.Run("common dir not inside the root", func(t *testing.T) {
		root, _ := tipTree(t)
		_, common := tipTree(t)
		looseRef(t, common, "main", fakeSHA+"\n")
		if got, err := readBranchTip(root, common, "main", 40); !errors.Is(err, ErrInvalidRepo) || got != "" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
}

func TestReadBranchTipFIFODoesNotBlock(t *testing.T) {
	for _, name := range []string{"refs/heads/main", "packed-refs"} {
		t.Run(name, func(t *testing.T) {
			root, common := tipTree(t)
			if err := syscall.Mkfifo(filepath.Join(common, name), 0o644); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := readBranchTip(root, common, "main", 40)
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, ErrInvalidRepo) || !strings.Contains(err.Error(), "not a regular file") {
					t.Fatalf("want ErrInvalidRepo (not a regular file), got %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("reading a FIFO ref blocked")
			}
		})
	}
}

// The ref is read through os.Root, not by git: a tip that names no commit fails git's sanity
// check, and a repo without a mapped root is refused before anything runs.
func TestResolveBranchTipSanityCheck(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	tip := commitFile(t, repo.WorkTree, "a", "1", "one")
	looseRef(t, repo.CommonDir, "ghost", fakeSHA+"\n")
	tree := runGit(t, repo.WorkTree, "rev-parse", "HEAD^{tree}")
	looseRef(t, repo.CommonDir, "tree", tree+"\n")
	for _, b := range []string{"ghost", "tree"} {
		if got, err := ResolveBranchTip(ctx(t), OSRunner{}, repo, b); !errors.Is(err, ErrUnknownBranch) || got != "" {
			t.Errorf("%s: got %q, %v", b, got, err)
		}
	}
	r := &countRunner{}
	noRoot := repo
	noRoot.Root = ""
	if _, err := ResolveBranchTip(ctx(t), r, noRoot, "main"); !errors.Is(err, ErrInvalidRepo) {
		t.Fatalf("no root: %v", err)
	}
	elsewhere := repo
	elsewhere.Root = resolved(t, t.TempDir())
	if _, err := ResolveBranchTip(ctx(t), r, elsewhere, "main"); !errors.Is(err, ErrInvalidRepo) {
		t.Fatalf("root not containing the common dir: %v", err)
	}
	if r.n.Load() != 0 {
		t.Fatal("git ran")
	}
	if got, err := ResolveBranchTip(ctx(t), OSRunner{}, repo, "main"); err != nil || got != tip {
		t.Fatalf("main: %q, %v", got, err)
	}
	assertNoShadows(t, repo.ShadowBase)
}

// ---------------------------------------------------------------- identity re-checks

// setCheckHook installs hook for one test.
func setCheckHook(t *testing.T, hook func(point string)) {
	t.Helper()
	t.Cleanup(SetCheckHookForTesting(hook))
}

type identityMutation struct {
	name string
	// apply changes the repo at the hook point; tests only, errors fail the test via errc.
	apply func(repo Repo, other Repo) error
	// commitOnly mutations touch something only commit records (the index).
	commitOnly bool
}

func renameAndRecreateDir(p string) error {
	if err := os.Rename(p, p+".orig"); err != nil {
		return err
	}
	return os.Mkdir(p, 0o755)
}

var identityMutations = []identityMutation{
	{name: "git dir swapped for a symlink to another repo", apply: func(repo, other Repo) error {
		if err := os.Rename(repo.GitDir, repo.GitDir+".orig"); err != nil {
			return err
		}
		return os.Symlink(other.GitDir, repo.GitDir)
	}},
	{name: "work tree swapped for a symlink", apply: func(repo, other Repo) error {
		if err := os.Rename(repo.WorkTree, repo.WorkTree+".orig"); err != nil {
			return err
		}
		return os.Symlink(other.WorkTree, repo.WorkTree)
	}},
	{name: "refs replaced by another directory", apply: func(repo, _ Repo) error {
		return renameAndRecreateDir(filepath.Join(repo.CommonDir, "refs"))
	}},
	{name: "objects replaced by another directory", apply: func(repo, _ Repo) error {
		return renameAndRecreateDir(filepath.Join(repo.CommonDir, "objects"))
	}},
	{name: "refs replaced by a symlink", apply: func(repo, other Repo) error {
		p := filepath.Join(repo.CommonDir, "refs")
		if err := os.Rename(p, p+".orig"); err != nil {
			return err
		}
		return os.Symlink(filepath.Join(other.CommonDir, "refs"), p)
	}},
	{name: "work tree replaced by another directory", apply: func(repo, _ Repo) error {
		return renameAndRecreateDir(repo.WorkTree)
	}},
	{name: "git dir replaced by another directory", apply: func(repo, _ Repo) error {
		return renameAndRecreateDir(repo.GitDir)
	}},
	{name: "objects replaced by a symlink", apply: func(repo, other Repo) error {
		p := filepath.Join(repo.CommonDir, "objects")
		if err := os.Rename(p, p+".orig"); err != nil {
			return err
		}
		return os.Symlink(filepath.Join(other.CommonDir, "objects"), p)
	}},
	{name: "packed-refs replaced by a symlink", apply: func(repo, other Repo) error {
		target := filepath.Join(other.CommonDir, "packed-refs")
		if err := os.WriteFile(target, []byte("# pack-refs with: peeled\n"), 0o644); err != nil {
			return err
		}
		return os.Symlink(target, filepath.Join(repo.CommonDir, "packed-refs"))
	}},
	{name: "index replaced by a symlink", commitOnly: true, apply: func(repo, other Repo) error {
		p := filepath.Join(repo.GitDir, "index")
		if err := os.Rename(p, p+".orig"); err != nil {
			return err
		}
		return os.Symlink(filepath.Join(other.GitDir, "index"), p)
	}},
}

func TestIdentityChangeIsTampering(t *testing.T) {
	for _, op := range []string{"commit", "fetch"} {
		for _, point := range []string{checkBeforeExec, checkAfterExit} {
			for _, m := range identityMutations {
				if m.commitOnly && op != "commit" {
					continue
				}
				t.Run(op+"/"+point+"/"+m.name, func(t *testing.T) {
					isolateHome(t, "")
					repo := plainRepo(t)
					commitFile(t, repo.WorkTree, "a", "1", "one")
					stage(t, repo.WorkTree, "b", "2")
					other := plainRepo(t)
					commitFile(t, other.WorkTree, "s", "s", "other")
					stage(t, other.WorkTree, "c", "3")
					bare := initBare(t)
					runGit(t, repo.WorkTree, "push", "-q", bare, "main")
					var errc = make(chan error, 1)
					setCheckHook(t, func(p string) {
						if p == point {
							errc <- m.apply(repo, other)
						}
					})
					r := &countRunner{}
					var err error
					switch op {
					case "commit":
						_, err = Commit(ctx(t), r, repo, "feat: x", false)
					case "fetch":
						_, err = Fetch(ctx(t), r, repo, bare, "fork")
					}
					select {
					case aerr := <-errc:
						if aerr != nil {
							t.Fatal(aerr)
						}
					default:
						t.Fatal("hook point not reached")
					}
					if !errors.Is(err, ErrTampered) {
						t.Fatalf("want ErrTampered, got %v", err)
					}
					assertPathFree(t, err.Error())
					after := strings.Contains(err.Error(), "may already have taken effect")
					wantRuns := int32(0)
					if point == checkAfterExit {
						wantRuns = 1
					}
					if after != (point == checkAfterExit) || r.n.Load() != wantRuns {
						t.Fatalf("point %s: git runs = %d, err = %v", point, r.n.Load(), err)
					}
					assertNoShadows(t, repo.ShadowBase)
				})
			}
		}
	}
}

// Ordinary runs never trip the identity checks although git rewrites the index (commit) and
// writes new loose refs (fetch, commit).
func TestNoTamperingOnOrdinaryRuns(t *testing.T) {
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			isolateHome(t, "")
			repo := k.make(t)
			commitFile(t, repo.WorkTree, "a", "1", "one")
			bare := initBare(t)
			runGit(t, repo.WorkTree, "push", "-q", bare, k.branch+":main", k.branch+":feat/y")
			runGit(t, repo.CommonDir, "pack-refs", "--all")
			points := 0
			setCheckHook(t, func(p string) {
				if p == checkBeforeExec || p == checkAfterExit {
					points++
				}
			})
			stage(t, repo.WorkTree, "b", "2")
			if res, err := Commit(ctx(t), OSRunner{}, repo, "feat: b", false); err != nil || res.ExitCode != 0 {
				t.Fatalf("commit: %v %+v", err, res)
			}
			if res, err := Fetch(ctx(t), OSRunner{}, repo, bare, "fork"); err != nil || res.ExitCode != 0 {
				t.Fatalf("fetch: %v %+v", err, res)
			}
			tip, err := ResolveBranchTip(ctx(t), OSRunner{}, repo, k.branch)
			if err != nil {
				t.Fatal(err)
			}
			if res, err := Push(ctx(t), OSRunner{}, repo, bare, "feat/z", tip, nil); err != nil || res.ExitCode != 0 {
				t.Fatalf("push: %v %+v", err, res)
			}
			if points != 8 {
				t.Fatalf("hook points = %d, want 8 (two per git run)", points)
			}
		})
	}
}

// A ref read that fails because the repo moved under it (after the paths were re-checked)
// reports tampering; a failure without a swap stays a plain error.
func TestReadTipFailureAfterSwapIsTampering(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	commitFile(t, repo.WorkTree, "a", "1", "one")
	other := plainRepo(t)
	commitFile(t, other.WorkTree, "s", "s", "other")
	swapped := false
	setCheckHook(t, func(p string) {
		if p == checkReadTip && !swapped {
			swapped = true
			swapForSymlink(t, repo.GitDir, other.GitDir)
		}
	})
	r := &countRunner{}
	got, err := ResolveBranchTip(ctx(t), r, repo, "main")
	if !swapped || !errors.Is(err, ErrTampered) || !errors.Is(err, ErrInvalidRepo) || got != "" {
		t.Fatalf("got %q, %v (swapped %v); want ErrTampered", got, err, swapped)
	}
	assertPathFree(t, err.Error())
	if r.n.Load() != 0 {
		t.Fatal("git ran")
	}

	plain := plainRepo(t)
	commitFile(t, plain.WorkTree, "a", "1", "one")
	looseRef(t, plain.CommonDir, "bad", "garbage\n")
	if _, err := ResolveBranchTip(ctx(t), r, plain, "bad"); !errors.Is(err, ErrInvalidRepo) || errors.Is(err, ErrTampered) {
		t.Fatalf("garbled ref without a swap: %v", err)
	}
}
