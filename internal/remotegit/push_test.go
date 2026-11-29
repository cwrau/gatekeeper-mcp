package remotegit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

func rawGit(t *testing.T, dir string, env []string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(append(cleanEnv(), "GIT_CONFIG_GLOBAL="+filepath.Join(dir, "..", "no-global"), "GIT_CONFIG_NOSYSTEM=1"), env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, stderr.String())
	}
	return out
}

func commitDated(t *testing.T, dir, name, content, msg, author, date string) string {
	t.Helper()
	write(t, filepath.Join(dir, name), content)
	runGit(t, dir, "add", name)
	env := []string{
		"GIT_AUTHOR_NAME=" + author, "GIT_AUTHOR_EMAIL=" + strings.ToLower(strings.ReplaceAll(author, " ", ".")) + "@example.com",
		"GIT_AUTHOR_DATE=" + date, "GIT_COMMITTER_DATE=" + date,
	}
	rawGit(t, dir, env, "commit", "-q", "-m", msg)
	return runGit(t, dir, "rev-parse", "HEAD")
}

func hashObject(t *testing.T, dir string, obj []byte) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "obj")
	if err := os.WriteFile(f, obj, 0o600); err != nil {
		t.Fatal(err)
	}
	return runGit(t, dir, "hash-object", "-t", "commit", "--literally", "--", f)
}

const fakeSignature = "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----"

func writeObject(t *testing.T, dir string, obj []byte) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "obj")
	if err := os.WriteFile(f, obj, 0o600); err != nil {
		t.Fatal(err)
	}
	return runGit(t, dir, "hash-object", "-t", "commit", "--literally", "-w", "--", f)
}

func objectCount(t *testing.T, dir string) string {
	t.Helper()
	out := runGit(t, dir, "count-objects", "-v")
	var keep []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "count:") || strings.HasPrefix(l, "in-pack:") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, " ")
}

func repoState(t *testing.T, dir string) string {
	t.Helper()
	head, err := os.ReadFile(filepath.Join(dir, ".git", "HEAD"))
	if err != nil {
		t.Fatal(err)
	}
	return runGit(t, dir, "for-each-ref", "--format=%(refname) %(objectname)") + "\n" + string(head) + "\n" + objectCount(t, dir)
}

type resignFault struct {
	Tree    string
	Author  string
	Message string
	Parents []string
}

type scenario struct {
	t      *testing.T
	dir    string
	forge  string
	repo   gitexec.Repo
	base   string
	olds   []string
	res    []hostproto.ResignedCommit
	newTip string

	signKey string
}

func newScenario(t *testing.T) *scenario {
	t.Helper()
	dir := newRepo(t)
	s := &scenario{t: t, dir: dir}
	s.base = commit(t, dir, "a.txt", "a\n", "base")
	s.olds = []string{
		commitDated(t, dir, "b.txt", "b\n", "first\n\nbody line\n", "Alice A", "1600000000 +0200"),
		commitDated(t, dir, "c.txt", "c\n", "second", "Bob B", "1600000100 -0530"),
		commitDated(t, dir, "d.txt", "d\n", "third\n\nwith tail\n\n", "Carol C", "1600000200 +0000"),
	}
	s.forge = resolved(t, t.TempDir())
	runGit(t, s.forge, "clone", "-q", "--no-hardlinks", dir, ".")
	s.repo = repoFor(t, dir)
	s.chain(nil)
	return s
}

func (s *scenario) chain(faults map[int]resignFault) {
	s.t.Helper()
	var news []string
	s.res = nil
	for i, old := range s.olds {
		f := faults[i]
		var natural []string
		for _, p := range strings.Fields(runGit(s.t, s.forge, "rev-list", "--parents", "-n1", old))[1:] {
			for j := range news {
				if s.olds[j] == p {
					p = news[j]
				}
			}
			natural = append(natural, p)
		}
		parents := natural
		if f.Parents != nil {
			parents = nil
			for k, p := range f.Parents {
				if p == "" {
					p = natural[k]
				}
				parents = append(parents, p)
			}
		}
		tree := f.Tree
		if tree == "" {
			tree = runGit(s.t, s.forge, "rev-parse", old+"^{tree}")
		}
		raw := rawGit(s.t, s.forge, nil, "cat-file", "commit", old)
		_, msg, _ := bytes.Cut(raw, []byte("\n\n"))
		if f.Message != "" {
			msg = []byte(f.Message)
		}
		mf := filepath.Join(s.t.TempDir(), "msg")
		if err := os.WriteFile(mf, msg, 0o600); err != nil {
			s.t.Fatal(err)
		}
		an := runGit(s.t, s.forge, "log", "-1", "--format=%an", old)
		if f.Author != "" {
			an = f.Author
		}
		env := []string{
			"GIT_AUTHOR_NAME=" + an, "GIT_AUTHOR_EMAIL=" + runGit(s.t, s.forge, "log", "-1", "--format=%ae", old),
			"GIT_AUTHOR_DATE=" + runGit(s.t, s.forge, "log", "-1", "--format=%ad", "--date=raw", old),
			"GIT_COMMITTER_NAME=Gatekeeper", "GIT_COMMITTER_EMAIL=gatekeeper@example.com", "GIT_COMMITTER_DATE=1700000000 +0000",
		}
		args := []string{"commit-tree", "-F", mf}
		for _, p := range parents {
			args = append(args, "-p", p)
		}
		var obj []byte
		var id string
		if s.signKey != "" {
			sargs := append([]string{"-c", "gpg.format=ssh", "-c", "user.signingkey=" + s.signKey, "commit-tree", "-S", "-F", mf}, args[3:]...)
			id = strings.TrimSpace(string(rawGit(s.t, s.forge, env, append(sargs, tree)...)))
			obj = rawGit(s.t, s.forge, nil, "cat-file", "commit", id)
		} else {
			plain := strings.TrimSpace(string(rawGit(s.t, s.forge, env, append(args, tree)...)))
			obj = gpgsigObject(rawGit(s.t, s.forge, nil, "cat-file", "commit", plain), fakeSignature)
			id = writeObject(s.t, s.forge, obj)
		}
		news = append(news, id)
		s.res = append(s.res, hostproto.ResignedCommit{Old: old, New: id, Object: obj})
	}
	s.newTip = news[len(news)-1]
}

func (s *scenario) oldTip() string { return s.olds[len(s.olds)-1] }

func (s *scenario) adopt() error {
	return AdoptResigned(context.Background(), gitexec.OSRunner{}, s.repo, "main", s.oldTip(), s.res, s.newTip)
}

func (s *scenario) setLast(obj []byte) {
	last := len(s.res) - 1
	s.res[last].Object = obj
	s.res[last].New = hashObject(s.t, s.forge, obj)
	s.newTip = s.res[last].New
}

func TestAdoptResignedMovesTheBranchAndWritesTheObjects(t *testing.T) {
	s := newScenario(t)
	before := runGit(t, s.dir, "for-each-ref", "--format=%(refname) %(objectname)", "--exclude=refs/heads/main")
	if err := s.adopt(); err != nil {
		t.Fatal(err)
	}
	if got := runGit(t, s.dir, "rev-parse", "refs/heads/main"); got != s.newTip {
		t.Fatalf("main = %s, want %s", got, s.newTip)
	}
	for _, r := range s.res {
		if runGit(t, s.dir, "cat-file", "-t", r.New) != "commit" {
			t.Fatalf("%s missing", r.New)
		}
	}
	if got := runGit(t, s.dir, "for-each-ref", "--format=%(refname) %(objectname)", "--exclude=refs/heads/main"); got != before {
		t.Fatalf("other refs changed:\n%s\nwas\n%s", got, before)
	}
	if got := runGit(t, s.dir, "log", "--format=%an|%ae|%ad|%cn|%s", "--date=raw", s.base+".."+s.newTip); !strings.Contains(got, "Carol C|") || !strings.Contains(got, "|Gatekeeper|") {
		t.Fatalf("log = %s", got)
	}
	for i, r := range s.res {
		a := runGit(t, s.dir, "log", "-1", "--format=%an%ae%ad%B", "--date=raw", r.New)
		b := runGit(t, s.dir, "log", "-1", "--format=%an%ae%ad%B", "--date=raw", s.olds[i])
		if a != b {
			t.Fatalf("entry %d changed author or message", i)
		}
		if runGit(t, s.dir, "rev-parse", r.New+"^{tree}") != runGit(t, s.dir, "rev-parse", s.olds[i]+"^{tree}") {
			t.Fatalf("entry %d tree differs", i)
		}
	}
}

func TestAdoptResignedKeepsAlreadySignedParentsAndNoEntries(t *testing.T) {
	s := newScenario(t)
	if err := AdoptResigned(context.Background(), gitexec.OSRunner{}, s.repo, "main", s.oldTip(), nil, s.oldTip()); err != nil {
		t.Fatalf("empty list with an unchanged tip: %v", err)
	}
	err := AdoptResigned(context.Background(), gitexec.OSRunner{}, s.repo, "main", s.oldTip(), nil, s.base)
	if !errors.Is(err, ErrBadResign) {
		t.Fatalf("empty list with a changed tip: %v", err)
	}
	if runGit(t, s.dir, "rev-parse", "main") != s.oldTip() {
		t.Fatal("branch moved")
	}
}

func gpgsigObject(obj []byte, sig string) []byte {
	head, msg, _ := bytes.Cut(obj, []byte("\n\n"))
	lines := strings.Split(sig, "\n")
	var b strings.Builder
	b.WriteString("gpgsig " + lines[0])
	for _, l := range lines[1:] {
		b.WriteString("\n " + l)
	}
	return []byte(string(head) + "\n" + b.String() + "\n\n" + string(msg))
}

func stripSignature(obj []byte) []byte {
	head, msg, _ := bytes.Cut(obj, []byte("\n\n"))
	var keep []string
	skip := false
	for _, l := range strings.Split(string(head), "\n") {
		switch {
		case strings.HasPrefix(l, "gpgsig"):
			skip = true
		case strings.HasPrefix(l, " ") && skip:
		default:
			skip = false
			keep = append(keep, l)
		}
	}
	return []byte(strings.Join(keep, "\n") + "\n\n" + string(msg))
}

func TestAdoptResignedAcceptsASignatureHeaderAfterTheCommitter(t *testing.T) {
	s := newScenario(t)
	if !bytes.Contains(s.res[2].Object, []byte("\ngpgsig -----BEGIN SSH SIGNATURE-----\n AAAA\n")) {
		t.Fatalf("fixture lacks the signature header:\n%s", s.res[2].Object)
	}
	if err := s.adopt(); err != nil {
		t.Fatal(err)
	}
	if runGit(t, s.dir, "rev-parse", "main") != s.newTip {
		t.Fatal("branch not moved")
	}
}

func TestAdoptResignedAcceptsTheSha256SignatureHeader(t *testing.T) {
	s := newScenario(t)
	obj := bytes.Replace(s.res[2].Object, []byte("\ngpgsig "), []byte("\ngpgsig-sha256 "), 1)
	s.setLast(obj)
	if err := s.adopt(); err != nil {
		t.Fatal(err)
	}
}

func TestAdoptResignedRefusesAnObjectWithoutASignature(t *testing.T) {
	s := newScenario(t)
	s.setLast(stripSignature(s.res[2].Object))
	before := repoState(t, s.dir)
	err := s.adopt()
	if !errors.Is(err, ErrUnsignedCommit) || !errors.Is(err, ErrInvalidCommit) {
		t.Fatalf("err = %v", err)
	}
	if repoState(t, s.dir) != before {
		t.Fatal("repository changed")
	}
}

func TestAdoptResignedRefusesAnEmptySignatureHeader(t *testing.T) {
	s := newScenario(t)
	head, msg, _ := bytes.Cut(stripSignature(s.res[2].Object), []byte("\n\n"))
	s.setLast([]byte(string(head) + "\ngpgsig \n\n" + string(msg)))
	err := s.adopt()
	if !errors.Is(err, ErrUnsignedCommit) {
		t.Fatalf("err = %v", err)
	}
}

func TestAdoptResignedRejectsAndLeavesTheRepositoryUntouched(t *testing.T) {
	emptyTree := "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	cases := []struct {
		name string
		do   func(s *scenario)
		want error
	}{
		{"wrong tree", func(s *scenario) { s.chain(map[int]resignFault{2: {Tree: emptyTree}}) }, ErrInvalidCommit},
		{"wrong tree in the first entry", func(s *scenario) { s.chain(map[int]resignFault{0: {Tree: emptyTree}}) }, ErrInvalidCommit},
		{"wrong author", func(s *scenario) { s.chain(map[int]resignFault{1: {Author: "Mallory"}}) }, ErrInvalidCommit},
		{"wrong message", func(s *scenario) { s.chain(map[int]resignFault{2: {Message: "other\n"}}) }, ErrInvalidCommit},
		{"message with an appended line", func(s *scenario) {
			s.chain(map[int]resignFault{0: {Message: "first\n\nbody line\nSigned-off-by: x\n"}})
		}, ErrInvalidCommit},
		{"extra parent", func(s *scenario) { s.chain(map[int]resignFault{2: {Parents: []string{"", s.base}}}) }, ErrInvalidCommit},
		{"dropped parent", func(s *scenario) { s.chain(map[int]resignFault{0: {Parents: []string{}}}) }, ErrInvalidCommit},
		{"forged New id", func(s *scenario) { s.res[2].New = strings.Repeat("a", 40); s.newTip = s.res[2].New }, ErrInvalidCommit},
		{"New id of the wrong entry", func(s *scenario) { s.res[2].New = s.res[1].New }, ErrBadResign},
		{"wrong order", func(s *scenario) { s.res[1], s.res[2] = s.res[2], s.res[1] }, ErrBadResign},
		{"parent is the replaced old commit", func(s *scenario) {
			s.chain(map[int]resignFault{1: {Parents: []string{s.olds[0]}}})
		}, ErrInvalidCommit},
		{"parent is the wrong replacement", func(s *scenario) {
			s.chain(map[int]resignFault{2: {Parents: []string{s.res[0].New}}})
		}, ErrInvalidCommit},
		{"parent is the base instead of the replacement", func(s *scenario) {
			s.chain(map[int]resignFault{2: {Parents: []string{s.base}}})
		}, ErrInvalidCommit},
		{"more than 50 entries", func(s *scenario) {
			s.res = nil
			for i := 0; i < 51; i++ {
				s.res = append(s.res, hostproto.ResignedCommit{Old: strings.Repeat(strconv.FormatInt(int64(i%10), 16), 40), New: fmt.Sprintf("%040x", i+1), Object: []byte("x")})
			}
		}, ErrBadResign},
		{"duplicate entry", func(s *scenario) { s.res = append(s.res, s.res[2]) }, ErrBadResign},
		{"duplicate Old", func(s *scenario) { s.res[1].Old = s.res[0].Old }, ErrBadResign},
		{"New equals another Old", func(s *scenario) { s.res[0].New = s.res[1].Old }, ErrBadResign},
		{"New equals its own Old", func(s *scenario) { s.res[0].New = s.res[0].Old }, ErrBadResign},
		{"object over 1 MiB", func(s *scenario) { s.res[2].Object = bytes.Repeat([]byte("x"), 1<<20+1) }, ErrInvalidCommit},
		{"unknown Old", func(s *scenario) { s.res[0].Old = strings.Repeat("b", 40) }, ErrBadResign},
		{"short id", func(s *scenario) { s.res[0].Old = s.res[0].Old[:12] }, ErrBadResign},
		{"uppercase id", func(s *scenario) { s.res[0].New = strings.ToUpper(s.res[0].New) }, ErrBadResign},
		{"Old not on the branch history", func(s *scenario) {
			runGit(t, s.dir, "switch", "-q", "-c", "side", s.base)
			side := commit(t, s.dir, "s.txt", "s\n", "side")
			runGit(t, s.dir, "switch", "-q", "main")
			runGit(t, s.forge, "fetch", "-q", s.dir, "side")
			saved, savedOlds, tip := s.res, s.olds, s.newTip
			s.olds = []string{side}
			s.chain(nil)
			entry := s.res[0]
			s.olds, s.res, s.newTip = savedOlds, append(saved, entry), tip
		}, ErrBadResign},
		{"tip mapping mismatch", func(s *scenario) { s.newTip = s.res[1].New }, ErrBadResign},
		{"old tip not replaced", func(s *scenario) { s.res = s.res[:2]; s.newTip = s.res[1].New }, ErrBadResign},
		{"not a commit object", func(s *scenario) { s.setLast([]byte("hello\n")) }, ErrInvalidCommit},
		{"object without header terminator", func(s *scenario) {
			head, _, _ := bytes.Cut(s.res[2].Object, []byte("\n\n"))
			s.setLast(head)
		}, ErrInvalidCommit},
		{"unknown header", func(s *scenario) {
			head, msg, _ := bytes.Cut(s.res[2].Object, []byte("\n\n"))
			s.setLast([]byte(string(head) + "\nevil value\n\n" + string(msg)))
		}, ErrInvalidCommit},
		{"encoding header", func(s *scenario) {
			head, msg, _ := bytes.Cut(s.res[2].Object, []byte("\n\n"))
			s.setLast([]byte(string(head) + "\nencoding latin1\n\n" + string(msg)))
		}, ErrInvalidCommit},
		{"two signature headers", func(s *scenario) {
			s.setLast(gpgsigObject(s.res[2].Object, "-----BEGIN SSH SIGNATURE-----\nBBBB\n-----END SSH SIGNATURE-----"))
		}, ErrInvalidCommit},
		{"second author line", func(s *scenario) {
			head, msg, _ := bytes.Cut(s.res[2].Object, []byte("\n\n"))
			var author string
			for _, l := range strings.Split(string(head), "\n") {
				if strings.HasPrefix(l, "author ") {
					author = l
				}
			}
			s.setLast([]byte(string(head) + "\n" + author + "\n\n" + string(msg)))
		}, ErrInvalidCommit},
		{"missing committer", func(s *scenario) {
			var keep []string
			head, msg, _ := bytes.Cut(s.res[2].Object, []byte("\n\n"))
			for _, l := range strings.Split(string(head), "\n") {
				if !strings.HasPrefix(l, "committer ") {
					keep = append(keep, l)
				}
			}
			s.setLast([]byte(strings.Join(keep, "\n") + "\n\n" + string(msg)))
		}, ErrInvalidCommit},
		{"NUL in the object", func(s *scenario) {
			s.setLast(append(append([]byte{}, s.res[2].Object...), 0))
		}, ErrInvalidCommit},
		{"header order", func(s *scenario) {
			head, msg, _ := bytes.Cut(s.res[2].Object, []byte("\n\n"))
			lines := strings.Split(string(head), "\n")
			a, c := -1, -1
			for i, l := range lines {
				if strings.HasPrefix(l, "author ") {
					a = i
				}
				if strings.HasPrefix(l, "committer ") {
					c = i
				}
			}
			lines[a], lines[c] = lines[c], lines[a]
			s.setLast([]byte(strings.Join(lines, "\n") + "\n\n" + string(msg)))
		}, ErrInvalidCommit},
		{"invalid branch name", nil, ErrInvalidArgument},
		{"branch moved before the call", func(s *scenario) {
			commit(t, s.dir, "m.txt", "m\n", "moved")
		}, ErrBranchMoved},
		{"branch deleted before the call", func(s *scenario) {
			runGit(t, s.dir, "switch", "-q", "--detach")
			runGit(t, s.dir, "branch", "-q", "-D", "main")
		}, ErrBranchMoved},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newScenario(t)
			branch := "main"
			if c.name == "invalid branch name" {
				branch = "../x"
			} else {
				c.do(s)
			}
			before := repoState(t, s.dir)
			err := AdoptResigned(context.Background(), gitexec.OSRunner{}, s.repo, branch, s.oldTip(), s.res, s.newTip)
			if err == nil || !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if after := repoState(t, s.dir); after != before {
				t.Fatalf("repository changed:\n%s\nwas\n%s", after, before)
			}
		})
	}
}

type beforeRunner struct {
	before func(args []string)
}

func (b beforeRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) (gitexec.Result, error) {
	b.before(args)
	return gitexec.OSRunner{}.Run(ctx, dir, env, name, args...)
}

func TestAdoptResignedLosingTheCompareAndSwapKeepsObjectsButNotTheBranch(t *testing.T) {
	s := newScenario(t)
	var moved string
	r := beforeRunner{before: func(args []string) {
		if moved == "" && slices.Contains(args, "update-ref") {
			moved = commit(t, s.dir, "m.txt", "m\n", "moved")
		}
	}}
	err := AdoptResigned(context.Background(), r, s.repo, "main", s.oldTip(), s.res, s.newTip)
	if !errors.Is(err, ErrBranchMoved) {
		t.Fatalf("err = %v", err)
	}
	if runGit(t, s.dir, "rev-parse", "main") != moved {
		t.Fatal("branch was overwritten")
	}
	for _, r := range s.res {
		if runGit(t, s.dir, "cat-file", "-t", r.New) != "commit" {
			t.Fatalf("%s should have stayed", r.New)
		}
	}
}

func TestAdoptResignedHostileConfigDoesNotRun(t *testing.T) {
	s := newScenario(t)
	marker := filepath.Join(t.TempDir(), "marker")
	script := filepath.Join(t.TempDir(), "evil.sh")
	write(t, script, "#!/bin/sh\ntouch "+marker+"\ncat\n")
	hooks := filepath.Join(t.TempDir(), "hooks")
	for _, h := range []string{"reference-transaction", "pre-push", "post-commit", "update"} {
		write(t, filepath.Join(hooks, h), "#!/bin/sh\ntouch "+marker+"\n")
		write(t, filepath.Join(s.dir, ".git", "hooks", h), "#!/bin/sh\ntouch "+marker+"\n")
		for _, p := range []string{filepath.Join(hooks, h), filepath.Join(s.dir, ".git", "hooks", h)} {
			if err := os.Chmod(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.Chmod(script, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, s.dir, "config", "core.fsmonitor", script)
	runGit(t, s.dir, "config", "core.hooksPath", hooks)
	runGit(t, s.dir, "config", "alias.hash-object", "!touch "+marker)
	runGit(t, s.dir, "config", "alias.update-ref", "!touch "+marker)
	runGit(t, s.dir, "config", "core.pager", script)
	runGit(t, s.dir, "config", "gpg.program", script)
	runGit(t, s.dir, "config", "core.sshCommand", script)
	s.repo = repoFor(t, s.dir)
	if err := s.adopt(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("hostile config ran: %v", err)
	}
	if runGit(t, s.dir, "rev-parse", "main") != s.newTip {
		t.Fatal("branch not moved")
	}
}

func TestAdoptResignedErrorsAreScrubbedAndLeaveNoShadows(t *testing.T) {
	s := newScenario(t)
	s.res[0].Object = []byte("x")
	err := s.adopt()
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), s.dir) || strings.Contains(err.Error(), s.repo.ShadowBase) {
		t.Fatalf("error leaks host paths: %v", err)
	}
	if ents, err := os.ReadDir(s.repo.ShadowBase); err != nil || len(ents) != 0 {
		t.Fatalf("leftovers: %v %v", ents, err)
	}
	if err := s.adopt(); err == nil {
		t.Fatal("want error again")
	}
	s.chain(nil)
	if err := s.adopt(); err != nil {
		t.Fatal(err)
	}
	if ents, err := os.ReadDir(s.repo.ShadowBase); err != nil || len(ents) != 0 {
		t.Fatalf("leftovers after success: %v %v", ents, err)
	}
}
