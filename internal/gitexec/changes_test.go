package gitexec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

var changesModes = map[string]ChangesOpts{"plain": {}, "verified": {Verify: true}}

func TestChangedFilesAgainstParent(t *testing.T) {
	for name, o := range changesModes {
		t.Run(name, func(t *testing.T) {
			f := newCTFixture(t, "")
			stage(t, f.dir, "f", "one\ntwo\nthree\n")
			stage(t, f.dir, "dir/new file\nwith newline", "x\n")
			stage(t, f.dir, "bin", "\x00\x01\x02\x03")
			tree := runGit(t, f.dir, "write-tree")

			got, err := ChangedFiles(context.Background(), OSRunner{}, f.repo, f.parent, tree, 10, o)
			if err != nil {
				t.Fatal(err)
			}
			want := Changes{
				Files: []FileChange{
					{Path: "bin", Binary: true},
					{Path: "dir/new file\nwith newline", Added: 1},
					{Path: "f", Added: 3, Removed: 1},
				},
				FileCount: 3, Added: 4, Removed: 1,
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestChangedFilesWithRenamesCopiesAndMovedDirectories(t *testing.T) {
	for name, o := range changesModes {
		t.Run(name, func(t *testing.T) {
			f := newCTFixture(t, "")
			stage(t, f.dir, "dir/x.txt", "x\n")
			stage(t, f.dir, "dir/y.txt", "y\ny\n")
			runGit(t, f.dir, "-c", "user.name=S", "-c", "user.email=s@example.com", "commit", "-q", "-m", "dir")
			f.parent = runGit(t, f.dir, "rev-parse", "HEAD")
			runGit(t, f.dir, "mv", "f", "renamed")
			runGit(t, f.dir, "mv", "dir", "moved")
			stage(t, f.dir, "copy.txt", "x\n")
			tree := runGit(t, f.dir, "write-tree")

			got, err := ChangedFiles(context.Background(), OSRunner{}, f.repo, f.parent, tree, 10, o)
			if err != nil {
				t.Fatal(err)
			}
			want := Changes{
				Files: []FileChange{
					{Path: "copy.txt", Added: 1},
					{Path: "dir/x.txt", Removed: 1},
					{Path: "dir/y.txt", Removed: 2},
					{Path: "f", Removed: 1},
					{Path: "moved/x.txt", Added: 1},
					{Path: "moved/y.txt", Added: 2},
					{Path: "renamed", Added: 1},
				},
				FileCount: 7, Added: 5, Removed: 4,
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestChangedFilesOfARootCommit(t *testing.T) {
	for name, o := range changesModes {
		t.Run(name, func(t *testing.T) {
			f := newCTFixture(t, "")
			got, err := ChangedFiles(context.Background(), OSRunner{}, f.repo, "", f.tree, 10, o)
			if err != nil {
				t.Fatal(err)
			}
			if got.FileCount != 1 || got.Files[0].Path != "f" || got.Added != 1 {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestChangedFilesCapsTheList(t *testing.T) {
	f := newCTFixture(t, "")
	for i := range 5 {
		stage(t, f.dir, "g"+strconv.Itoa(i), "a\nb\n")
	}
	tree := runGit(t, f.dir, "write-tree")
	got, err := ChangedFiles(context.Background(), OSRunner{}, f.repo, f.parent, tree, 2, ChangesOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 2 || got.FileCount != 5 || got.Added != 10 || got.Truncated {
		t.Fatalf("got %+v", got)
	}
}

func TestChangedFilesMarksCutOutput(t *testing.T) {
	f := newCTFixture(t, "")
	long := strings.Repeat("d/", 100)
	for i := range 400 {
		stage(t, f.dir, long+strconv.Itoa(i), "a\n")
	}
	tree := runGit(t, f.dir, "write-tree")
	got, err := ChangedFiles(context.Background(), OSRunner{}, f.repo, f.parent, tree, 10, ChangesOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Truncated || got.FileCount >= 400 || got.FileCount == 0 || len(got.Files) != 10 {
		t.Fatalf("got truncated=%v count=%d files=%d", got.Truncated, got.FileCount, len(got.Files))
	}
}

func TestChangedFilesDuringSigningRunsUnderTheCommitsLock(t *testing.T) {
	f := newCTFixture(t, "")
	unlock, err := lockRepo(context.Background(), f.repo.CommonDir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	for name, o := range changesModes {
		o.DuringSigning = true
		if _, err := ChangedFiles(context.Background(), OSRunner{}, f.repo, f.parent, f.tree, 10, o); err != nil {
			t.Fatalf("%s during signing: %v", name, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := ChangedFiles(ctx, OSRunner{}, f.repo, "", f.tree, 10, ChangesOpts{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("outside a signing run the lock must be taken: %v", err)
	}
}

func swapObject(t *testing.T, dir, id, with string) {
	t.Helper()
	obj := filepath.Join(dir, ".git", "objects", id[:2], id[2:])
	src := filepath.Join(dir, ".git", "objects", with[:2], with[2:])
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(obj, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(obj, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestVerifiedChangedFilesRefuseSwappedObjects(t *testing.T) {
	cases := map[string]func(f ctFixture, tree string) string{
		"new subtree": func(f ctFixture, tree string) string {
			sub := runGit(t, f.dir, "rev-parse", tree+":sub")
			old := runGit(t, f.dir, "rev-parse", f.parent+":sub")
			swapObject(t, f.dir, sub, old)
			return "sub"
		},
		"parent commit": func(f ctFixture, tree string) string {
			fake := runGit(t, f.dir, "commit-tree", "-m", "fake", tree)
			swapObject(t, f.dir, f.parent, fake)
			return "parent"
		},
	}
	for name, swap := range cases {
		t.Run(name, func(t *testing.T) {
			f := newCTFixture(t, "")
			stage(t, f.dir, "sub/a.txt", "a\n")
			runGit(t, f.dir, "-c", "user.name=S", "-c", "user.email=s@example.com", "commit", "-q", "-m", "sub")
			f.parent = runGit(t, f.dir, "rev-parse", "HEAD")
			stage(t, f.dir, "sub/evil.sh", "evil\n")
			tree := runGit(t, f.dir, "write-tree")
			swap(f, tree)

			plain, err := ChangedFiles(context.Background(), OSRunner{}, f.repo, f.parent, tree, 10, ChangesOpts{})
			if err == nil && plain.FileCount == 1 && plain.Files[0].Path == "sub/evil.sh" {
				t.Fatal("the swap did not change what plain git shows; the test proves nothing")
			}
			got, err := ChangedFiles(context.Background(), OSRunner{}, f.repo, f.parent, tree, 10, ChangesOpts{Verify: true})
			if err == nil {
				t.Fatalf("swapped object accepted, shown as %+v", got)
			}
		})
	}
}

func TestChangedFilesRefusesBadIDs(t *testing.T) {
	f := newCTFixture(t, "")
	for _, c := range [][2]string{{"HEAD", f.tree}, {f.parent, "--output=/tmp/x"}, {f.parent, ""}} {
		if _, err := ChangedFiles(context.Background(), OSRunner{}, f.repo, c[0], c[1], 10, ChangesOpts{}); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("%q: err %v", c, err)
		}
	}
}
