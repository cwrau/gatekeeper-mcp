package remoteproxy

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

const emptyTree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

type forge struct {
	r        *rig
	base     string
	olds     []string
	objs     [][]byte
	news     []string
	resigned []hostproto.ResignedCommit
}

func (r *rig) hashObject(obj []byte) string {
	r.t.Helper()
	p := filepath.Join(r.t.TempDir(), "obj")
	if err := os.WriteFile(p, obj, 0o600); err != nil {
		r.t.Fatal(err)
	}
	return runGit(r.t, r.repo, "hash-object", "-t", "commit", p)
}

func setLine(obj []byte, prefix, value string) []byte {
	lines := strings.Split(string(obj), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, prefix+" ") {
			lines[i] = prefix + " " + value
			break
		}
		if l == "" {
			break
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

func withParents(obj []byte, parents ...string) []byte {
	var out []string
	done := false
	for _, l := range strings.Split(string(obj), "\n") {
		if strings.HasPrefix(l, "parent ") {
			continue
		}
		out = append(out, l)
		if strings.HasPrefix(l, "tree ") && !done {
			for _, p := range parents {
				out = append(out, "parent "+p)
			}
			done = true
		}
	}
	return []byte(strings.Join(out, "\n"))
}

func (r *rig) newForge(n int) *forge {
	r.t.Helper()
	r.prRepo()
	base := runGit(r.t, r.repo, "rev-parse", "HEAD")
	f := &forge{r: r, base: base}
	parent := base
	for i := 0; i < n; i++ {
		name := "f" + string(rune('a'+i)) + ".txt"
		writeFile(r.t, filepath.Join(r.repo, name), name+"\n")
		runGit(r.t, r.repo, "add", name)
		tree := runGit(r.t, r.repo, "write-tree")
		runGit(r.t, r.repo, "reset", "-q", "--hard", "HEAD")
		cmd := []string{"commit-tree", tree, "-p", parent, "-m", "unsigned " + name}
		parent = runGitEnv(r.t, r.repo, []string{
			"GIT_AUTHOR_NAME=Author " + name, "GIT_AUTHOR_EMAIL=author@example.com", "GIT_AUTHOR_DATE=1700000000 +0100",
			"GIT_COMMITTER_NAME=Laptop", "GIT_COMMITTER_EMAIL=laptop@example.com", "GIT_COMMITTER_DATE=1700000001 +0000",
		}, cmd...)
		f.olds = append(f.olds, parent)
	}
	runGit(r.t, r.repo, "branch", "feat/x", parent)
	prev := base
	for _, old := range f.olds {
		raw := []byte(runGit(r.t, r.repo, "cat-file", "commit", old) + "\n")
		obj := withParents(raw, prev)
		obj = setLine(obj, "committer", "Gatekeeper <gatekeeper@example.com> 1700000099 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n AAAA\n -----END SSH SIGNATURE-----")
		id := r.hashObject(obj)
		f.objs = append(f.objs, obj)
		f.news = append(f.news, id)
		f.resigned = append(f.resigned, hostproto.ResignedCommit{Old: old, New: id, Object: obj})
		prev = id
	}
	return f
}

func runGitEnv(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(cleanEnv(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+filepath.Join(dir, "..", "gitconfig"))
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (f *forge) tip() string { return f.olds[len(f.olds)-1] }

func (f *forge) answer(res []hostproto.ResignedCommit, newTip string) {
	f.r.answer(hostproto.CallOutput{Stdout: "pushed", NewTip: newTip, Resigned: res})
}

func (r *rig) snapshot() string {
	r.t.Helper()
	var counts []string
	for _, l := range strings.Split(runGit(r.t, r.repo, "count-objects", "-v"), "\n") {
		if strings.HasPrefix(l, "count:") || strings.HasPrefix(l, "in-pack:") || strings.HasPrefix(l, "packs:") {
			counts = append(counts, l)
		}
	}
	return runGit(r.t, r.repo, "for-each-ref") + "\n" + strings.Join(counts, "\n")
}

func TestPushRealAdoptsTheResignedChain(t *testing.T) {
	r := newRig(t)
	f := r.newForge(3)
	f.answer(f.resigned, f.news[2])
	out, err := r.c.Push(context.Background(), r.sess, pushIn())
	if err != nil {
		t.Fatal(err)
	}
	if out != "pushed\nre-signed 3 commit(s)" {
		t.Fatalf("out = %q", out)
	}
	if got := runGit(t, r.repo, "rev-parse", "refs/heads/feat/x"); got != f.news[2] {
		t.Fatalf("branch = %s, want %s", got, f.news[2])
	}
	for i, old := range f.olds {
		nw := f.news[i]
		for _, spec := range []string{"%T", "%an|%ae|%ad", "%B"} {
			a := runGit(t, r.repo, "show", "-s", "--format="+spec, old)
			b := runGit(t, r.repo, "show", "-s", "--format="+spec, nw)
			if a != b {
				t.Fatalf("commit %d %s: %q != %q", i, spec, a, b)
			}
		}
		if got := runGit(t, r.repo, "show", "-s", "--format=%cn", nw); got != "Gatekeeper" {
			t.Fatalf("committer = %q", got)
		}
	}
	if got := runGit(t, r.repo, "rev-parse", f.news[2]+"~3"); got != f.base {
		t.Fatalf("chain root = %s", got)
	}
	if got := runGit(t, r.repo, "rev-parse", "refs/heads/main"); got != f.base {
		t.Fatal("main moved")
	}
	r.noTempLeft()
}

func TestPushRealHostileServerLeavesTheRepositoryUntouched(t *testing.T) {
	type mutate func(f *forge) ([]hostproto.ResignedCommit, string)
	clone := func(f *forge) []hostproto.ResignedCommit {
		out := make([]hostproto.ResignedCommit, len(f.resigned))
		for i, e := range f.resigned {
			out[i] = hostproto.ResignedCommit{Old: e.Old, New: e.New, Object: bytes.Clone(e.Object)}
		}
		return out
	}
	rehash := func(f *forge, res []hostproto.ResignedCommit, i int) {
		res[i].New = f.r.hashObject(res[i].Object)
	}
	cases := map[string]mutate{
		"wrong tree": func(f *forge) ([]hostproto.ResignedCommit, string) {
			res := clone(f)
			res[1].Object = setLine(res[1].Object, "tree", emptyTree)
			rehash(f, res, 1)
			return res, res[1].New
		},
		"wrong author": func(f *forge) ([]hostproto.ResignedCommit, string) {
			res := clone(f)
			res[1].Object = setLine(res[1].Object, "author", "Mallory <m@example.com> 1700000000 +0100")
			rehash(f, res, 1)
			return res, res[1].New
		},
		"wrong message": func(f *forge) ([]hostproto.ResignedCommit, string) {
			res := clone(f)
			res[1].Object = append(res[1].Object, []byte("extra\n")...)
			rehash(f, res, 1)
			return res, res[1].New
		},
		"extra parent": func(f *forge) ([]hostproto.ResignedCommit, string) {
			res := clone(f)
			res[0].Object = withParents(res[0].Object, f.base, f.base)
			rehash(f, res, 0)
			return res, res[1].New
		},
		"parent not remapped": func(f *forge) ([]hostproto.ResignedCommit, string) {
			res := clone(f)
			res[1].Object = withParents(res[1].Object, f.olds[0])
			rehash(f, res, 1)
			return res, res[1].New
		},
		"forged new id": func(f *forge) ([]hostproto.ResignedCommit, string) {
			res := clone(f)
			res[1].New = strings.Repeat("9", 40)
			return res, res[1].New
		},
		"new tip not the mapped tip": func(f *forge) ([]hostproto.ResignedCommit, string) {
			return clone(f), f.news[0]
		},
		"new tip unrelated": func(f *forge) ([]hostproto.ResignedCommit, string) {
			return clone(f), f.base
		},
		"wrong order": func(f *forge) ([]hostproto.ResignedCommit, string) {
			res := clone(f)
			slices.Reverse(res)
			return res, f.news[1]
		},
		"old does not exist": func(f *forge) ([]hostproto.ResignedCommit, string) {
			res := clone(f)
			res[0].Old = strings.Repeat("8", 40)
			return res, res[1].New
		},
		"garbage object": func(f *forge) ([]hostproto.ResignedCommit, string) {
			res := clone(f)
			res[1].Object = []byte("not a commit")
			return res, res[1].New
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			f := r.newForge(2)
			res, newTip := mut(f)
			f.answer(res, newTip)
			before := r.snapshot()
			out, err := r.c.Push(context.Background(), r.sess, pushIn())
			if err == nil {
				t.Fatalf("hostile result accepted: %q", out)
			}
			if after := r.snapshot(); after != before {
				t.Fatalf("repository changed:\n%s\n---\n%s", before, after)
			}
			if strings.Contains(err.Error(), r.repo) {
				t.Fatalf("error leaks the path: %v", err)
			}
			repo, perr := r.c.prepare(context.Background(), r.sess, "/workspace")
			if perr != nil {
				t.Fatal(perr)
			}
			direct := r.c.ops().AdoptResigned(context.Background(), repo, "feat/x", f.tip(), res, newTip)
			if direct == nil {
				t.Fatal("the adopt step accepted the hostile result")
			}
			t.Logf("rejected with: %v", direct)
			if after := r.snapshot(); after != before {
				t.Fatal("repository changed by the direct adopt")
			}
			r.noTempLeft()
		})
	}
}

func TestPushRealBranchMovedDuringThePushKeepsTheLocalBranch(t *testing.T) {
	r := newRig(t)
	f := r.newForge(2)
	r.host.handle = func(hostproto.CallRequest) hostproto.CallStatus {
		runGit(t, r.repo, "update-ref", "refs/heads/feat/x", f.base)
		return hostproto.CallStatus{State: hostproto.StateDone, Output: &hostproto.CallOutput{Stdout: "pushed", NewTip: f.news[1], Resigned: f.resigned}}
	}
	_, err := r.c.Push(context.Background(), r.sess, pushIn())
	if err == nil || !strings.Contains(err.Error(), f.news[1]) || !strings.Contains(err.Error(), "rebase") {
		t.Fatalf("err = %v", err)
	}
	if got := runGit(t, r.repo, "rev-parse", "refs/heads/feat/x"); got != f.base {
		t.Fatalf("branch = %s", got)
	}
}
