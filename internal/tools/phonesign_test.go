package tools

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/pgpsig"
	"github.com/cwrau/gatekeeper-mcp/internal/phonesign"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
	"github.com/cwrau/gatekeeper-mcp/internal/signer"
)

const helperModeEnv = "GK_TOOLS_SIGN_HELPER"

type socketRunner struct {
	*promptRunner
	socket string
}

func (s *socketRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) (gitexec.Result, error) {
	return s.promptRunner.Run(ctx, dir, append(env, pinunlock.SocketEnv+"="+s.socket, helperModeEnv+"=1"), name, args...)
}

type simPhone struct {
	t      *testing.T
	svc    *phonesign.Service
	key    pgpsig.Key
	priv   ed25519.PrivateKey
	mu     sync.Mutex
	armors []string
	views  []phonesign.View
}

func (p *simPhone) run(ctx context.Context, n int) {
	for i := 0; i < n; {
		ch := p.svc.Changed()
		for _, it := range p.svc.Pending() {
			v, err := p.svc.Get(it.ID)
			if err != nil || v.Current == nil {
				continue
			}
			h, _ := pgpsig.Hashed(p.key.Fingerprint, time.Unix(v.SignedAt, 0))
			sig := ed25519.Sign(p.priv, pgpsig.Digest(v.Current.Payload, h))
			fpr := strings.ToUpper(hex.EncodeToString(p.key.Fingerprint))
			if err := p.svc.Submit(ctx, phonesign.Answer{ID: v.ID, Device: "phone", Confirmed: !v.Accepted, Index: v.Current.Index, Key: fpr, Signature: sig, Counter: 1}); err != nil {
				p.t.Errorf("submit: %v", err)
				return
			}
			armor, _ := pgpsig.Assemble(p.key, h, v.Current.Payload, sig)
			p.mu.Lock()
			p.armors = append(p.armors, armor)
			p.views = append(p.views, v)
			p.mu.Unlock()
			i++
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return
		}
	}
}

func phoneSigningFixture(t *testing.T) (*fixture, *simPhone, *actions.Registry) {
	t.Helper()
	f := newFixture(t)
	f.commitOnBranch(t, "main")
	f.stageFile(t, "b")
	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(dir, signer.HelperName)
	mustWrite(t, helper, "#!/bin/sh\nexec "+exe+" \"$@\"\n", 0o755)
	gpg := filepath.Join(dir, "cardlessgpg")
	mustWrite(t, gpg, "#!/bin/sh\ncat >/dev/null\necho '[GNUPG:] FAILURE sign 100663406' >&2\nexit 2\n", 0o755)
	f.writeGlobalConfig(t, "[gpg]\n\tprogram = "+gpg+"\n")

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := pgpsig.Key{Fingerprint: bytes.Repeat([]byte{0x36}, 20), Public: pub}
	reg := actions.New(f.mgr, f.notif, nil)
	t.Cleanup(func() { _ = reg.Stop() })
	svc := phonesign.New(phonesign.Options{
		Keys:      func(context.Context, string) ([]pgpsig.Key, error) { return []pgpsig.Key{key}, nil },
		Reachable: func() bool { return true },
		Actions:   reg,
		Timeout:   func() time.Duration { return 20 * time.Second },
	})
	t.Cleanup(svc.Stop)
	handles := pinunlock.NewHandles()
	guard := &signer.Guard{Handles: handles, Actions: reg, Helper: func() string { return helper }, Phone: svc}

	sock := filepath.Join(dir, "pinentry.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	server := pinunlock.NewServer(handles)
	server.SetSigner(guard, time.Minute)
	done := make(chan error, 1)
	go func() { done <- server.Serve(ln) }()
	t.Cleanup(func() {
		_ = ln.Close()
		server.Close()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})

	f.deps.Git = &socketRunner{promptRunner: &promptRunner{Runner: gitexec.OSRunner{}, handles: handles, event: pinunlock.EventConfirm}, socket: sock}
	f.deps.Sign = true
	f.deps.Signing = guard
	f.deps.Phone = svc
	return f, &simPhone{t: t, svc: svc, key: key, priv: priv}, reg
}

func TestGitCommitSignedOnThePhoneWhenTheCardIsMissing(t *testing.T) {
	f, phone, reg := phoneSigningFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go phone.run(ctx, 1)
	res, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: b"})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("commit: %+v %v", res, err)
	}
	raw := sh(t, f.hostDir, "cat-file", "commit", "HEAD") + "\n"
	head, msg, _ := strings.Cut(raw, "\n\n")
	var payload, armor strings.Builder
	inSig := false
	for l := range strings.SplitSeq(head, "\n") {
		switch {
		case strings.HasPrefix(l, "gpgsig "):
			inSig = true
			armor.WriteString(strings.TrimPrefix(l, "gpgsig ") + "\n")
		case inSig && strings.HasPrefix(l, " "):
			armor.WriteString(l[1:] + "\n")
		default:
			inSig = false
			payload.WriteString(l + "\n")
		}
	}
	phone.mu.Lock()
	defer phone.mu.Unlock()
	if len(phone.armors) != 1 || armor.String() != phone.armors[0] {
		t.Fatalf("commit signature\n%s\nphone signed\n%v", armor.String(), phone.armors)
	}
	if got := payload.String() + "\n" + msg; !bytes.Equal([]byte(got), phone.views[0].Current.Payload) {
		t.Fatalf("signed payload differs from the commit:\n%q\n%q", got, phone.views[0].Current.Payload)
	}
	if v := phone.views[0]; v.Repo == "" || v.Session != f.sess.Label || len(v.Entries) != 1 || v.Entries[0].Message != "feat: b\n" {
		t.Fatalf("request %+v", v)
	}
	if ch := phone.views[0].Entries[0].Changes; ch == nil || ch.FileCount != 1 || len(ch.Files) != 1 || ch.Files[0].Path != "b" || ch.Files[0].Added != 1 {
		t.Fatalf("changes %+v", ch)
	}
	if open := reg.Open(); len(open) != 0 {
		t.Fatalf("open actions after the signature %+v", open)
	}
}

func TestGitCommitPhoneRefusalFailsTheCommit(t *testing.T) {
	f, phone, _ := phoneSigningFixture(t)
	go func() {
		for {
			ch := phone.svc.Changed()
			for _, it := range phone.svc.Pending() {
				_ = phone.svc.Refuse(it.ID, "phone", "not mine")
				return
			}
			<-ch
		}
	}()
	_, err := f.deps.GitCommit(bg(), f.sess, CommitInput{RepoPath: "/workspace", Message: "feat: b"})
	if err == nil || !strings.Contains(err.Error(), phonesign.ErrRefused.Error()) {
		t.Fatalf("err %v", err)
	}
}

func TestRemotePushListsTheChangedFilesOfThePhoneBatch(t *testing.T) {
	p := newPushFx(t, 0)
	p.commit(t, "feat: one", map[string]string{"a.txt": "1\n"})
	tip := p.commit(t, "feat: two", map[string]string{"b.txt": "2\n"})
	p.upload(t)
	svc := phonesign.New(phonesign.Options{})
	t.Cleanup(svc.Stop)
	p.deps.Phone = svc
	before := len(p.subs())
	res := p.mustPush(t, tip)
	if len(res.Resigned) != 2 {
		t.Fatalf("%+v", res)
	}
	diffs := 0
	for _, s := range p.subs()[before:] {
		if s == "diff-tree" {
			diffs++
		}
	}
	if diffs < 2 {
		t.Fatalf("changed files listed %d times for 2 re-signed commits: %v", diffs, p.subs()[before:])
	}
}

func TestPhoneBatchFromPlan(t *testing.T) {
	svc := phonesign.New(phonesign.Options{})
	j := &pushJob{d: &Deps{Phone: svc}}
	c1 := scratch.PlanCommit{SHA: headA, Tree: "4b825dc642cb6eb9a060e54bf8d69288fbee4904", Parents: []string{headB}, Message: []byte("one\n"), AuthorName: "A", AuthorEmail: "a@example.com", AuthorDate: "1 +0000", Recreate: true}
	c2 := scratch.PlanCommit{SHA: "3333333333333333333333333333333333333333", Tree: c1.Tree, Parents: []string{headB}, Message: []byte("kept\n")}
	c3 := scratch.PlanCommit{SHA: "4444444444444444444444444444444444444444", Tree: c1.Tree, Parents: []string{headA, c2.SHA}, Message: []byte("merge\n"), AuthorName: "A", AuthorEmail: "a@example.com", AuthorDate: "2 +0000", Recreate: true}
	var diffs [][2]string
	pc := phonesign.Context{ChangesOf: func(_ context.Context, from, to string) (phonesign.Changes, error) {
		diffs = append(diffs, [2]string{from, to})
		return phonesign.Changes{Files: []phonesign.FileChange{{Path: "f", Added: 1}}, FileCount: 1, Added: 1}, nil
	}}
	b, index, err := j.phoneBatch(bg(), pc, scratch.Plan{Commits: []scratch.PlanCommit{c1, c2, c3}, Recreated: 2})
	if err != nil || b == nil {
		t.Fatalf("batch %v %v", b, err)
	}
	defer b.Close()
	if index[headA] != 0 || index[c3.SHA] != 1 || len(index) != 2 {
		t.Fatalf("index %v", index)
	}
	if want := [][2]string{{headB, c1.Tree}, {c1.Tree, c3.Tree}}; !slices.Equal(diffs, want) {
		t.Fatalf("diffs %v, want %v", diffs, want)
	}
	if b, _, err := (&pushJob{d: &Deps{}}).phoneBatch(bg(), pc, scratch.Plan{Commits: []scratch.PlanCommit{c1}, Recreated: 1}); b != nil || err != nil {
		t.Fatalf("without phone signing: %v %v", b, err)
	}
}
