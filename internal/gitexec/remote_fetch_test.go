package gitexec

import (
	"context"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type argRecorder struct {
	name string
	args []string
}

func (a *argRecorder) Run(ctx context.Context, dir string, env []string, name string, args ...string) (Result, error) {
	a.name, a.args = name, slices.Clone(args)
	return Result{}, nil
}

func TestLimitMemoryWrapsGitInPrlimit(t *testing.T) {
	rec := &argRecorder{}
	r := LimitMemory(rec, "/usr/bin/prlimit", 1<<30)
	if _, err := r.Run(context.Background(), "/tmp", nil, "git", "fetch", "x"); err != nil {
		t.Fatal(err)
	}
	if rec.name != "/usr/bin/prlimit" || strings.Join(rec.args, " ") != "--as=1073741824 -- git fetch x" {
		t.Fatalf("got %s %v", rec.name, rec.args)
	}
}

func TestLimitMemoryWithoutLimiterOrBytesIsTheRunnerItself(t *testing.T) {
	rec := &argRecorder{}
	for _, r := range []Runner{LimitMemory(rec, "", 1<<30), LimitMemory(rec, "/usr/bin/prlimit", 0)} {
		if _, err := r.Run(context.Background(), "/tmp", nil, "git", "status"); err != nil {
			t.Fatal(err)
		}
		if rec.name != "git" || strings.Join(rec.args, " ") != "status" {
			t.Fatalf("got %s %v", rec.name, rec.args)
		}
	}
}

func TestLimitMemoryLeavesOtherCommandsAlone(t *testing.T) {
	rec := &argRecorder{}
	if _, err := LimitMemory(rec, "/usr/bin/prlimit", 1<<30).Run(context.Background(), "/tmp", nil, "ssh", "x"); err != nil {
		t.Fatal(err)
	}
	if rec.name != "ssh" {
		t.Fatalf("got %s", rec.name)
	}
}

func TestLimitMemoryActuallyLimitsWithRealPrlimit(t *testing.T) {
	path, err := LookLimiter()
	if err != nil {
		t.Skip("prlimit missing")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git missing")
	}
	res, err := LimitMemory(OSRunner{}, path, 1<<20).Run(context.Background(), t.TempDir(), nil, "git", "--version")
	if err == nil && res.ExitCode == 0 {
		t.Fatal("git ran under a 1 MiB address space limit")
	}
	res, err = LimitMemory(OSRunner{}, path, 4<<30).Run(context.Background(), t.TempDir(), nil, "git", "--version")
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("git under a 4 GiB limit: %v %+v", err, res)
	}
}

func TestLimitFileSizeWrapsGitInPrlimit(t *testing.T) {
	rec := &argRecorder{}
	r := LimitFileSize(rec, "/usr/bin/prlimit", 1<<20)
	if _, err := r.Run(context.Background(), "/tmp", nil, "git", "fetch", "x"); err != nil {
		t.Fatal(err)
	}
	if rec.name != "/usr/bin/prlimit" || strings.Join(rec.args, " ") != "--fsize=1048576 -- git fetch x" {
		t.Fatalf("got %s %v", rec.name, rec.args)
	}
	if _, err := LimitFileSize(rec, "/usr/bin/prlimit", 1<<20).Run(context.Background(), "/tmp", nil, "ssh", "x"); err != nil || rec.name != "ssh" {
		t.Fatalf("ssh was wrapped: %s %v", rec.name, err)
	}
	for _, r := range []Runner{LimitFileSize(rec, "", 1<<20), LimitFileSize(rec, "/usr/bin/prlimit", 0)} {
		if _, err := r.Run(context.Background(), "/tmp", nil, "git", "status"); err != nil || rec.name != "git" {
			t.Fatalf("got %s %v", rec.name, err)
		}
	}
}

func TestLimitFileSizeActuallyStopsAGitWriteWithRealPrlimit(t *testing.T) {
	path, err := LookLimiter()
	if err != nil {
		t.Skip("prlimit missing")
	}
	dir := t.TempDir()
	big := filepath.Join(dir, "big")
	noise := make([]byte, 200<<10)
	if _, err := rand.Read(noise); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(big, noise, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"hash-object", "-w", "--no-filters", "--", big}
	init := exec.Command("git", "init", "-q", dir)
	if out, err := init.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	res, err := LimitFileSize(OSRunner{}, path, 4<<10).Run(context.Background(), dir, []string{"GIT_DIR=" + filepath.Join(dir, ".git")}, "git", args...)
	if err == nil && res.ExitCode == 0 {
		t.Fatal("a 200 KiB object was written under a 4 KiB file size limit")
	}
	res, err = LimitFileSize(OSRunner{}, path, 4<<20).Run(context.Background(), dir, []string{"GIT_DIR=" + filepath.Join(dir, ".git")}, "git", args...)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("under a 4 MiB limit: %v %+v", err, res)
	}
}
