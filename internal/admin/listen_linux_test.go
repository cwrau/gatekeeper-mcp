package admin

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func rawSocket(t *testing.T, path string, backlog int) {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := syscall.Close(fd); err != nil {
			t.Error(err)
		}
	})
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		t.Fatal(err)
	}
	if backlog >= 0 {
		if err := syscall.Listen(fd, backlog); err != nil {
			t.Fatal(err)
		}
	}
}

func lockFile(t *testing.T, path string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
}

// A socket that is bound but not yet listening refuses connections just like a stale one; only the
// lock tells a starting instance apart.
func TestListenBoundNotListeningSocketWithLockHolderIsInUse(t *testing.T) {
	sock := filepath.Join(privateDir(t), "admin.sock")
	lockFile(t, sock+".lock")
	rawSocket(t, sock, -1)
	fi, err := os.Lstat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(sock); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("err = %v", err)
	}
	if !sameFile(t, sock, fi) {
		t.Fatal("the starting instance's socket was unlinked")
	}
}

func TestListenBoundNotListeningSocketWithoutLockHolderIsStale(t *testing.T) {
	sock := filepath.Join(privateDir(t), "admin.sock")
	rawSocket(t, sock, -1)
	ln := listenOK(t, sock)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestListenFailsClosedOnFullBacklogEAGAIN(t *testing.T) {
	sock := filepath.Join(privateDir(t), "admin.sock")
	rawSocket(t, sock, 0)
	var full bool
	for i := 0; i < 32 && !full; i++ {
		fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := syscall.Close(fd); err != nil {
				t.Error(err)
			}
		})
		switch err := syscall.Connect(fd, &syscall.SockaddrUnix{Name: sock}); {
		case err == nil:
		case errors.Is(err, syscall.EAGAIN):
			full = true
		default:
			t.Fatal(err)
		}
	}
	if !full {
		t.Fatal("test premise: could not fill the listen backlog")
	}
	fi, err := os.Lstat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(sock); err == nil || !strings.Contains(err.Error(), "probe existing admin socket") {
		t.Fatalf("err = %v, want fail closed on a busy socket", err)
	}
	if !sameFile(t, sock, fi) {
		t.Fatal("busy live socket was removed")
	}
}
