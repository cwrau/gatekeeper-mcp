package gitexec

import (
	"errors"
	"testing"
)

func TestRemoteDefaultBranchReadsTheHeadSymref(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	bare, _ := fbSource(t)
	got, err := RemoteDefaultBranch(ctx(t), OSRunner{}, repo, bare)
	if err != nil || got != "main" {
		t.Fatalf("%q %v", got, err)
	}
	runGit(t, bare, "symbolic-ref", "HEAD", "refs/heads/feature/x")
	got, err = RemoteDefaultBranch(ctx(t), OSRunner{}, repo, bare)
	if err != nil || got != "feature/x" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestRemoteDefaultBranchOfAnEmptyRemoteIsEmpty(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	got, err := RemoteDefaultBranch(ctx(t), OSRunner{}, repo, initBare(t))
	if err != nil || got != "" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestRemoteDefaultBranchRefusesBadURLsWithoutRunning(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	for _, u := range []string{"", "-oProxyCommand=x", "--upload-pack=touch x", "a\nb"} {
		f := &fakeRunner{}
		if _, err := RemoteDefaultBranch(ctx(t), f, repo, u); !errors.Is(err, ErrInvalidArgument) || f.count() != 0 {
			t.Errorf("%q: err = %v, runs = %d", u, err, f.count())
		}
	}
}

func TestRemoteDefaultBranchRefusesHostileOutput(t *testing.T) {
	isolateHome(t, "")
	repo := plainRepo(t)
	sha := fakeSHA
	outs := map[string]string{
		"dash branch":     "ref: refs/heads/-x\tHEAD\n" + sha + "\tHEAD\n",
		"dotdot branch":   "ref: refs/heads/a..b\tHEAD\n",
		"lock branch":     "ref: refs/heads/x.lock\tHEAD\n",
		"not a heads ref": "ref: refs/tags/v1\tHEAD\n",
		"two symrefs":     "ref: refs/heads/a\tHEAD\nref: refs/heads/b\tHEAD\n",
		"control":         "ref: refs/heads/a\x1bb\tHEAD\n",
		"head itself":     "ref: refs/heads/HEAD\tHEAD\n",
	}
	for name, out := range outs {
		f := &fakeRunner{res: Result{Stdout: out}}
		if got, err := RemoteDefaultBranch(ctx(t), f, repo, "https://h/o/r"); !errors.Is(err, ErrRemote) {
			t.Errorf("%s: got %q err %v", name, got, err)
		}
	}
	f := &fakeRunner{res: Result{ExitCode: 128, Stderr: "fatal: boom"}}
	if _, err := RemoteDefaultBranch(ctx(t), f, repo, "https://h/o/r"); !errors.Is(err, ErrRemote) {
		t.Errorf("exit 128: %v", err)
	}
}
