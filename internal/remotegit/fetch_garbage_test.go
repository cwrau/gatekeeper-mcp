package remotegit

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func packState(t *testing.T, dir string) string {
	t.Helper()
	out := runGit(t, dir, "count-objects", "-v")
	var keep []string
	for _, l := range strings.Split(out, "\n") {
		if !strings.HasPrefix(l, "size") {
			keep = append(keep, l)
		}
	}
	ents, err := os.ReadDir(filepath.Join(dir, ".git", "objects", "pack"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		keep = append(keep, "pack/"+e.Name())
	}
	return strings.Join(keep, "\n") + "\n" + runGit(t, dir, "for-each-ref")
}

func TestImportFetchedLeavesNoGarbageOnFailure(t *testing.T) {
	bundles := map[string]func(t *testing.T) string{
		".git tree entry": func(t *testing.T) string {
			l := newLaptop(t)
			tree := rawTree(t, l.dir, "100644", ".git", writeBlob(t, l.dir, "x"))
			runGit(t, l.dir, "update-ref", "refs/heads/evil", runGit(t, l.dir, "commit-tree", "-m", "e", tree))
			return l.bundle("refs/heads/evil")
		},
		"symlinked gitmodules": func(t *testing.T) string {
			l := newLaptop(t)
			tree := rawTree(t, l.dir, "120000", ".gitmodules", writeBlob(t, l.dir, "target"))
			runGit(t, l.dir, "update-ref", "refs/heads/evil", runGit(t, l.dir, "commit-tree", "-m", "e", tree))
			return l.bundle("refs/heads/evil")
		},
		"garbage bytes": func(t *testing.T) string {
			l := newLaptop(t)
			c := commit(t, l.dir, "a.txt", "a\n", "base")
			out := filepath.Join(resolved(t, t.TempDir()), "g.bundle")
			write(t, out, "# v2 git bundle\n"+c+" refs/heads/main\n\nPACK\x00\x00\x00\x02\x00\x00\x00\x05garbagegarbagegarbage")
			return out
		},
		"missing prerequisite": func(t *testing.T) string {
			l := newLaptop(t)
			c1 := commit(t, l.dir, "a.txt", "a\n", "one")
			commit(t, l.dir, "b.txt", "b\n", "two")
			return l.bundle("main", "^"+c1)
		},
		"sha256 bundle": func(t *testing.T) string {
			dir := resolved(t, t.TempDir())
			runGit(t, dir, "init", "-q", "-b", "main", "--object-format=sha256")
			runGit(t, dir, "config", "user.email", "l@example.com")
			runGit(t, dir, "config", "user.name", "L")
			runGit(t, dir, "config", "commit.gpgsign", "false")
			commit(t, dir, "a.txt", "a\n", "base")
			out := filepath.Join(resolved(t, t.TempDir()), "s.bundle")
			runGit(t, dir, "bundle", "create", "--quiet", out, "main")
			return out
		},
		"1001 refs": func(t *testing.T) string {
			l := newLaptop(t)
			c := commit(t, l.dir, "a.txt", "a\n", "base")
			var tx strings.Builder
			for i := 0; i < MaxFetchedRefs+1; i++ {
				fmt.Fprintf(&tx, "create refs/heads/b%d %s\n", i, c)
			}
			cmd := exec.Command("git", "-C", l.dir, "update-ref", "--stdin")
			cmd.Stdin = strings.NewReader(tx.String())
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			return l.bundle("--branches")
		},
	}
	for name, mk := range bundles {
		t.Run(name, func(t *testing.T) {
			bundle := mk(t)
			dir := newRepo(t)
			commit(t, dir, "x.txt", "x\n", "local")
			before := packState(t, dir)
			if err := importInto(t, dir, bundle, "origin"); err == nil {
				t.Fatal("hostile bundle imported")
			}
			after := packState(t, dir)
			if after != before {
				t.Fatalf("repository changed:\n%s\nwas\n%s", after, before)
			}
			if !strings.Contains(after, "garbage: 0") {
				t.Fatalf("garbage left:\n%s", after)
			}
		})
	}
}
