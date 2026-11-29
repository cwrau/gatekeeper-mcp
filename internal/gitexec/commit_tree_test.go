package gitexec

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type ctFixture struct {
	repo   Repo
	dir    string
	tree   string
	parent string
}

func newCTFixture(t *testing.T, globalExtra string) ctFixture {
	t.Helper()
	isolateHome(t, globalExtra)
	dir := initRepo(t, true)
	parent := commitFile(t, dir, "f", "one", "base")
	tree := runGit(t, dir, "rev-parse", "HEAD^{tree}")
	return ctFixture{repo: repoFor(t, dir), dir: dir, tree: tree, parent: parent}
}

func catCommit(t *testing.T, dir, sha string) []byte {
	t.Helper()
	cmd := exec.Command("git", "-C", dir, "cat-file", "commit", sha)
	cmd.Env = append(cleanEnv(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("cat-file %s: %v", sha, err)
	}
	return out
}

func splitCommit(t *testing.T, raw []byte) (headers []string, msg []byte) {
	t.Helper()
	head, msg, found := bytes.Cut(raw, []byte("\n\n"))
	if !found {
		t.Fatalf("commit object without blank line: %q", raw)
	}
	return strings.Split(string(head), "\n"), msg
}

func headerLine(headers []string, prefix string) string {
	for _, h := range headers {
		if strings.HasPrefix(h, prefix+" ") {
			return h
		}
	}
	return ""
}

func baseInput(f ctFixture) CommitTreeInput {
	return CommitTreeInput{
		Tree: f.tree, Parents: []string{f.parent}, Message: []byte("msg\n"),
		AuthorName: "Ada Author", AuthorEmail: "ada@example.com", AuthorDate: "1700000000 +0100",
	}
}

func TestCommitTreeKeepsMessageBytesExact(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  string
	}{
		{"single line with newline", "subject\n"},
		{"no trailing newline", "subject"},
		{"trailing blank lines", "subject\n\n\n"},
		{"empty", ""},
		{"only newline", "\n"},
		{"leading hash", "#not a comment\nbody\n"},
		{"leading blank lines", "\n\nsubject\n"},
		{"crlf", "subject\r\n\r\nbody\r\n"},
		{"trailing spaces", "subject  \nbody \t\n"},
		{"embedded blank line", "subject\n\nbody\n\nmore"},
		{"utf8", "grüße \U0001F600\n"},
		{"leading dash", "-m foo\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCTFixture(t, "")
			in := baseInput(f)
			in.Message = []byte(tc.msg)
			sha, err := CommitTree(context.Background(), OSRunner{}, f.repo, in, false)
			if err != nil {
				t.Fatal(err)
			}
			raw := catCommit(t, f.dir, sha)
			_, got := splitCommit(t, raw)
			if string(got) != tc.msg {
				t.Fatalf("message = %q, want %q", got, tc.msg)
			}
		})
	}
}

func TestCommitTreeRefusesNonUTF8Message(t *testing.T) {
	f := newCTFixture(t, "")
	in := baseInput(f)
	in.Message = []byte("caf\xe9\n")
	_, err := CommitTree(context.Background(), OSRunner{}, f.repo, in, false)
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("err = %v, want ErrInvalidArgument", err)
	}
}

func TestCommitTreeRefusesBadMessages(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  []byte
	}{
		{"nul", []byte("a\x00b\n")},
		{"too large", bytes.Repeat([]byte("a"), maxTreeMessage+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCTFixture(t, "")
			in := baseInput(f)
			in.Message = tc.msg
			_, err := CommitTree(context.Background(), OSRunner{}, f.repo, in, false)
			if !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("err = %v, want ErrInvalidArgument", err)
			}
		})
	}
}

func TestCommitTreeKeepsAuthorExactAndUsesConfiguredCommitter(t *testing.T) {
	for _, tc := range []struct {
		name, authorName, email, date string
	}{
		{"plain", "Ada Author", "ada@example.com", "1700000000 +0100"},
		{"utc", "Ada Author", "ada@example.com", "1700000000 +0000"},
		{"odd zone hours", "Ada Author", "ada@example.com", "1700000000 -9959"},
		{"eighteen digit time", "Ada Author", "ada@example.com", "999999999999999999 +0000"},
		{"far east", "Ada Author", "ada@example.com", "1700000000 +1400"},
		{"far west", "Ada Author", "ada@example.com", "1700000000 -1200"},
		{"epoch", "Ada Author", "ada@example.com", "0 +0000"},
		{"one second", "Ada Author", "ada@example.com", "1 +0000"},
		{"unicode name", "Ada Äuthor é", "ada@example.com", "1700000000 +0200"},
		{"empty email", "Ada Author", "", "1700000000 +0000"},
		{"inner dots and commas", "Ada B. Author, Jr", "ada.b+tag@example.com", "1700000000 +0000"},
		{"far future", "Ada Author", "ada@example.com", "4102444800 +0000"},
		{"name with at sign", "ada@host", "ada@example.com", "1700000000 +0000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCTFixture(t, "")
			in := baseInput(f)
			in.AuthorName, in.AuthorEmail, in.AuthorDate = tc.authorName, tc.email, tc.date
			before := time.Now().Add(-2 * time.Second).Unix()
			sha, err := CommitTree(context.Background(), OSRunner{}, f.repo, in, false)
			if err != nil {
				t.Fatal(err)
			}
			headers, _ := splitCommit(t, catCommit(t, f.dir, sha))
			wantAuthor := "author " + tc.authorName + " <" + tc.email + "> " + tc.date
			if got := headerLine(headers, "author"); got != wantAuthor {
				t.Fatalf("author = %q, want %q", got, wantAuthor)
			}
			committer := headerLine(headers, "committer")
			prefix := "committer Global <global@example.com> "
			if !strings.HasPrefix(committer, prefix) {
				t.Fatalf("committer = %q, want prefix %q", committer, prefix)
			}
			ts, _, _ := strings.Cut(strings.TrimPrefix(committer, prefix), " ")
			n, err := strconv.ParseInt(ts, 10, 64)
			if err != nil || n < before || n > time.Now().Add(2*time.Second).Unix() {
				t.Fatalf("committer time %q is not now", ts)
			}
			if got := headerLine(headers, "tree"); got != "tree "+f.tree {
				t.Fatalf("tree = %q", got)
			}
			if got := headerLine(headers, "parent"); got != "parent "+f.parent {
				t.Fatalf("parent = %q", got)
			}
		})
	}
}

func TestCommitTreeRefusesUnreproducibleAuthor(t *testing.T) {
	for _, tc := range []struct {
		name, authorName, email, date string
	}{
		{"newline in name", "Ada\nAuthor", "a@example.com", "1700000000 +0000"},
		{"tab in name", "Ada\tAuthor", "a@example.com", "1700000000 +0000"},
		{"escape in name", "Ada\x1bAuthor", "a@example.com", "1700000000 +0000"},
		{"del in name", "Ada\x7fAuthor", "a@example.com", "1700000000 +0000"},
		{"c1 control in name", "Ada\u0085Author", "a@example.com", "1700000000 +0000"},
		{"cr in email", "Ada", "a@example\r.com", "1700000000 +0000"},
		{"newline in email", "Ada", "a@example.com\ncommitter x <y> 1 +0000", "1700000000 +0000"},
		{"angle in name", "Ada <Author", "a@example.com", "1700000000 +0000"},
		{"angle close in name", "Ada> Author", "a@example.com", "1700000000 +0000"},
		{"angle in email", "Ada", "a<b@example.com", "1700000000 +0000"},
		{"empty name", "", "a@example.com", "1700000000 +0000"},
		{"leading space", " Ada", "a@example.com", "1700000000 +0000"},
		{"trailing space", "Ada ", "a@example.com", "1700000000 +0000"},
		{"leading dot", ".Ada", "a@example.com", "1700000000 +0000"},
		{"trailing dot", "Ada Jr.", "a@example.com", "1700000000 +0000"},
		{"trailing quote", "Ada'", "a@example.com", "1700000000 +0000"},
		{"email with edge crud", "Ada", ".a@example.com", "1700000000 +0000"},
		{"nul in name", "Ada\x00", "a@example.com", "1700000000 +0000"},
		{"date negative zero zone git would rewrite", "Ada", "a@example.com", "1700000000 -0000"},
		{"date zone minutes above 59 git would rewrite", "Ada", "a@example.com", "1700000000 +0099"},
		{"date empty", "Ada", "a@example.com", ""},
		{"date no zone", "Ada", "a@example.com", "1700000000"},
		{"date short zone", "Ada", "a@example.com", "1700000000 +000"},
		{"date zone without sign", "Ada", "a@example.com", "1700000000 0000"},
		{"date negative", "Ada", "a@example.com", "-1 +0000"},
		{"date hex", "Ada", "a@example.com", "0x10 +0000"},
		{"date double space", "Ada", "a@example.com", "1700000000  +0000"},
		{"date trailing newline", "Ada", "a@example.com", "1700000000 +0000\n"},
		{"date iso", "Ada", "a@example.com", "2023-11-14T22:13:20+0000"},
		{"date injection", "Ada", "a@example.com", "1700000000 +0000\ncommitter x <y> 1 +0000"},
		{"date digits only", "Ada", "a@example.com", "17000000000000000000 +0000"},
		{"date letters", "Ada", "a@example.com", "now +0000"},
		{"date zone letters", "Ada", "a@example.com", "1700000000 +00ab"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCTFixture(t, "")
			in := baseInput(f)
			in.AuthorName, in.AuthorEmail, in.AuthorDate = tc.authorName, tc.email, tc.date
			sha, err := CommitTree(context.Background(), OSRunner{}, f.repo, in, false)
			if !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("sha %q err = %v, want ErrInvalidArgument", sha, err)
			}
			if sha != "" {
				t.Fatalf("returned sha %q on error", sha)
			}
		})
	}
}

func TestCommitTreeRefusesBadTreeAndParents(t *testing.T) {
	f := newCTFixture(t, "")
	missing := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name string
		edit func(in *CommitTreeInput)
		arg  bool
	}{
		{"short tree", func(in *CommitTreeInput) { in.Tree = in.Tree[:39] }, true},
		{"upper tree", func(in *CommitTreeInput) { in.Tree = strings.ToUpper(in.Tree) }, true},
		{"option tree", func(in *CommitTreeInput) { in.Tree = "--help" }, true},
		{"empty tree", func(in *CommitTreeInput) { in.Tree = "" }, true},
		{"short parent", func(in *CommitTreeInput) { in.Parents = []string{in.Parents[0][:39]} }, true},
		{"option parent", func(in *CommitTreeInput) { in.Parents = []string{"--gpg-sign"} }, true},
		{"repeated parent", func(in *CommitTreeInput) { in.Parents = []string{in.Parents[0], in.Parents[0]} }, true},
		{"too many parents", func(in *CommitTreeInput) {
			in.Parents = nil
			for i := range maxTreeParents + 1 {
				in.Parents = append(in.Parents, strings.Repeat("1", 30)+strconv.Itoa(1000000000+i))
			}
		}, true},
		{"missing tree", func(in *CommitTreeInput) { in.Tree = missing }, false},
		{"missing parent", func(in *CommitTreeInput) { in.Parents = []string{missing} }, false},
		{"tree is a commit", func(in *CommitTreeInput) { in.Tree = in.Parents[0] }, false},
		{"parent is a tree", func(in *CommitTreeInput) { in.Parents = []string{in.Tree} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := baseInput(f)
			tc.edit(&in)
			sha, err := CommitTree(context.Background(), OSRunner{}, f.repo, in, false)
			if err == nil {
				t.Fatalf("created %s, want error", sha)
			}
			if tc.arg && !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("err = %v, want ErrInvalidArgument", err)
			}
			if sha != "" {
				t.Fatalf("returned sha %q on error", sha)
			}
		})
	}
}

func TestCommitTreeShapes(t *testing.T) {
	f := newCTFixture(t, "")
	second := commitFile(t, f.dir, "g", "two", "second")
	t.Run("root commit", func(t *testing.T) {
		in := baseInput(f)
		in.Parents = nil
		sha, err := CommitTree(context.Background(), OSRunner{}, f.repo, in, false)
		if err != nil {
			t.Fatal(err)
		}
		headers, _ := splitCommit(t, catCommit(t, f.dir, sha))
		if headerLine(headers, "parent") != "" {
			t.Fatalf("root commit has a parent: %v", headers)
		}
	})
	t.Run("merge keeps parent order", func(t *testing.T) {
		in := baseInput(f)
		in.Parents = []string{second, f.parent}
		sha, err := CommitTree(context.Background(), OSRunner{}, f.repo, in, false)
		if err != nil {
			t.Fatal(err)
		}
		headers, _ := splitCommit(t, catCommit(t, f.dir, sha))
		var got []string
		for _, h := range headers {
			if strings.HasPrefix(h, "parent ") {
				got = append(got, strings.TrimPrefix(h, "parent "))
			}
		}
		if len(got) != 2 || got[0] != second || got[1] != f.parent {
			t.Fatalf("parents = %v", got)
		}
	})
	t.Run("octopus of eight", func(t *testing.T) {
		in := baseInput(f)
		in.Parents = nil
		for i := range 8 {
			in.Parents = append(in.Parents, commitFile(t, f.dir, "o"+strconv.Itoa(i), "x", "o"))
		}
		sha, err := CommitTree(context.Background(), OSRunner{}, f.repo, in, false)
		if err != nil {
			t.Fatal(err)
		}
		headers, _ := splitCommit(t, catCommit(t, f.dir, sha))
		n := 0
		for _, h := range headers {
			if strings.HasPrefix(h, "parent ") {
				n++
			}
		}
		if n != 8 {
			t.Fatalf("parents = %d", n)
		}
	})
}

func TestCommitTreeNeverPassesAmbientIdentityOrDates(t *testing.T) {
	f := newCTFixture(t, "")
	hostile := []string{
		"GIT_COMMITTER_NAME=Evil", "GIT_COMMITTER_EMAIL=evil@example.com", "GIT_COMMITTER_DATE=1 +0000",
		"GIT_AUTHOR_NAME=Evil", "GIT_AUTHOR_EMAIL=evil@example.com", "GIT_AUTHOR_DATE=2 +0000",
		"EMAIL=evil@example.com",
	}
	orig := osEnviron
	osEnviron = func() []string { return append(os.Environ(), hostile...) }
	t.Cleanup(func() { osEnviron = orig })
	sha, err := CommitTree(context.Background(), OSRunner{}, f.repo, baseInput(f), false)
	if err != nil {
		t.Fatal(err)
	}
	headers, _ := splitCommit(t, catCommit(t, f.dir, sha))
	if got := headerLine(headers, "author"); got != "author Ada Author <ada@example.com> 1700000000 +0100" {
		t.Fatalf("author = %q", got)
	}
	if got := headerLine(headers, "committer"); !strings.HasPrefix(got, "committer Global <global@example.com> ") {
		t.Fatalf("committer = %q", got)
	}
}

func TestCommitTreeIgnoresRepoLocalIdentity(t *testing.T) {
	f := newCTFixture(t, "")
	runGit(t, f.dir, "config", "user.name", "Local Evil")
	runGit(t, f.dir, "config", "user.email", "local@example.com")
	repo := repoFor(t, f.dir)
	sha, err := CommitTree(context.Background(), OSRunner{}, repo, baseInput(f), false)
	if err != nil {
		t.Fatal(err)
	}
	headers, _ := splitCommit(t, catCommit(t, f.dir, sha))
	if got := headerLine(headers, "committer"); !strings.HasPrefix(got, "committer Global <global@example.com> ") {
		t.Fatalf("committer = %q", got)
	}
}

func TestCommitTreeAddsNoEncodingHeader(t *testing.T) {
	f := newCTFixture(t, "[i18n]\n\tcommitEncoding = ISO-8859-1\n")
	sha, err := CommitTree(context.Background(), OSRunner{}, f.repo, baseInput(f), false)
	if err != nil {
		t.Fatal(err)
	}
	headers, _ := splitCommit(t, catCommit(t, f.dir, sha))
	if got := headerLine(headers, "encoding"); got != "" {
		t.Fatalf("encoding header %q", got)
	}
}

func TestCommitTreeIgnoresGlobalGPGSignSettingWhenSignFalse(t *testing.T) {
	f := newCTFixture(t, "[commit]\n\tgpgsign = true\n[user]\n\tsigningkey = DEADBEEF\n[gpg]\n\tprogram = /nonexistent/gpg\n")
	sha, err := CommitTree(context.Background(), OSRunner{}, f.repo, baseInput(f), false)
	if err != nil {
		t.Fatal(err)
	}
	headers, _ := splitCommit(t, catCommit(t, f.dir, sha))
	if headerLine(headers, "gpgsig") != "" {
		t.Fatal("unexpected signature")
	}
}

func TestCommitTreeRunsNoHook(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "marker")
	hooks := filepath.Join(t.TempDir(), "hooks")
	script := "#!/bin/sh\necho ran >> " + marker + "\nexit 1\n"
	for _, h := range []string{"pre-commit", "commit-msg", "prepare-commit-msg", "post-commit", "reference-transaction"} {
		mustWrite(t, filepath.Join(hooks, h), script, 0o755)
	}
	f := newCTFixture(t, "[core]\n\thooksPath = "+hooks+"\n")
	for _, hostHooks := range []bool{false, true} {
		repo := f.repo
		repo.HostHooks = hostHooks
		if _, err := CommitTree(context.Background(), OSRunner{}, repo, baseInput(f), false); err != nil {
			t.Fatalf("hostHooks=%v: %v", hostHooks, err)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a hook ran")
	}
}

func TestCommitTreeLeavesNoTempFilesAndNoRefs(t *testing.T) {
	f := newCTFixture(t, "")
	refsBefore := runGit(t, f.dir, "for-each-ref")
	if _, err := CommitTree(context.Background(), OSRunner{}, f.repo, baseInput(f), false); err != nil {
		t.Fatal(err)
	}
	assertNoShadows(t, f.repo.ShadowBase)
	if got := runGit(t, f.dir, "for-each-ref"); got != refsBefore {
		t.Fatalf("refs changed: %q -> %q", refsBefore, got)
	}
	if got := runGit(t, f.dir, "status", "--porcelain"); got != "" {
		t.Fatalf("work tree changed: %q", got)
	}
}

func TestCommitTreeScrubsHostPathsFromErrors(t *testing.T) {
	f := newCTFixture(t, "")
	in := baseInput(f)
	in.Tree = strings.Repeat("b", 40)
	_, err := CommitTree(context.Background(), OSRunner{}, f.repo, in, false)
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), f.dir) || strings.Contains(err.Error(), f.repo.ShadowBase) {
		t.Fatalf("error leaks a host path: %v", err)
	}
}

func TestCommitTreeSignsWithSSHKey(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	keyDir := t.TempDir()
	key := filepath.Join(keyDir, "id")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	signers := filepath.Join(keyDir, "allowed")
	mustWrite(t, signers, "global@example.com namespaces=\"git\" "+string(pub), 0o600)
	f := newCTFixture(t, "[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = "+key+"\n")

	in := baseInput(f)
	in.Message = []byte("signed message")
	sha, err := CommitTree(context.Background(), OSRunner{}, f.repo, in, true)
	if err != nil {
		t.Fatal(err)
	}
	raw := catCommit(t, f.dir, sha)
	headers, msg := splitCommit(t, raw)
	if headerLine(headers, "gpgsig") == "" {
		t.Fatalf("no gpgsig header in %q", raw)
	}
	if !bytes.HasSuffix(raw, []byte("signed message")) || strings.HasPrefix(string(msg), "-----") {
		t.Fatalf("message not preserved next to the signature: %q", msg)
	}
	if got := headerLine(headers, "author"); got != "author Ada Author <ada@example.com> 1700000000 +0100" {
		t.Fatalf("author = %q", got)
	}
	cmd := exec.Command("git", "-C", f.dir, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+signers, "verify-commit", sha)
	cmd.Env = append(cleanEnv(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("verify-commit: %v\n%s", err, out)
	}
	if !strings.Contains(string(raw), "BEGIN SSH SIGNATURE") {
		t.Fatalf("not an ssh signature: %q", raw)
	}
}

func TestCommitTreeSignFailureCreatesNothing(t *testing.T) {
	f := newCTFixture(t, "[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = /nonexistent/key\n")
	sha, err := CommitTree(context.Background(), OSRunner{}, f.repo, baseInput(f), true)
	if err == nil {
		t.Fatalf("signed with a missing key: %s", sha)
	}
	if sha != "" {
		t.Fatalf("returned sha %q on error", sha)
	}
}

func TestCommitTreeSerializesWithOtherRepoCalls(t *testing.T) {
	f := newCTFixture(t, "")
	unlock, err := lockRepo(context.Background(), f.repo.CommonDir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := CommitTree(ctx, OSRunner{}, f.repo, baseInput(f), false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded while the repo lock is held", err)
	}
}

func TestCheckAuthorAgreesWithCommitTree(t *testing.T) {
	for _, tc := range []struct {
		name, email, date string
		ok                bool
	}{
		{"Ada", "a@example.com", "1 +0000", true},
		{"Ada\n", "a@example.com", "1 +0000", false},
		{"Ada", "a@example.com", "1 +00", false},
		{"Ada", "a@example.com", "0 +0000", true},
		{"Ada", "a@example.com", "10 +0000", true},
		{"Ada", "a@example.com", "0123 +0000", false},
		{"Ada", "a@example.com", "00 +0000", false},
	} {
		err := CheckAuthor(tc.name, tc.email, tc.date)
		if (err == nil) != tc.ok {
			t.Fatalf("CheckAuthor(%q,%q,%q) = %v", tc.name, tc.email, tc.date, err)
		}
		if err != nil && !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("err = %v, want ErrInvalidArgument", err)
		}
	}
}
