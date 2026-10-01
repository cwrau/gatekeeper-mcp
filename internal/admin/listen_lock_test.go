package admin

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
)

func listenOK(t *testing.T, sock string) net.Listener {
	t.Helper()
	ln, err := Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

func setProbe(t *testing.T, fn func(string) (net.Conn, error)) {
	t.Helper()
	old := dialProbe
	dialProbe = fn
	t.Cleanup(func() { dialProbe = old })
}

func setUID(t *testing.T, uid uint32) {
	t.Helper()
	old := currentUID
	currentUID = func() uint32 { return uid }
	t.Cleanup(func() { currentUID = old })
}

func tryFlock(t *testing.T, path string) error {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func sameFile(t *testing.T, path string, want os.FileInfo) bool {
	t.Helper()
	fi, err := os.Lstat(path)
	return err == nil && os.SameFile(fi, want)
}

func TestListenHoldsLockUntilClose(t *testing.T) {
	sock := filepath.Join(privateDir(t), "admin.sock")
	ln := listenOK(t, sock)
	lockPath := sock + ".lock"
	if m := mustMode(t, lockPath); m.Perm() != 0o600 || !m.IsRegular() {
		t.Fatalf("lock mode = %v", m)
	}
	if err := tryFlock(t, lockPath); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("lock not held while listening: flock err = %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("second Close = %v", err)
	}
	if err := tryFlock(t, lockPath); err != nil {
		t.Fatalf("lock not released by Close: %v", err)
	}
	if _, err := os.Lstat(lockPath); err != nil {
		t.Fatalf("lock file removed by Close: %v", err)
	}
	if _, err := os.Lstat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket not removed by Close: %v", err)
	}
	ln2 := listenOK(t, sock)
	if err := ln2.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCloseRemovesOnlyItsOwnSocket(t *testing.T) {
	sock := filepath.Join(privateDir(t), "admin.sock")
	ln := listenOK(t, sock)
	if err := os.Remove(sock); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sock, []byte("not ours"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(sock); err != nil || string(got) != "not ours" {
		t.Fatalf("foreign file at the socket path was removed or changed: %q %v", got, err)
	}
}

func TestConcurrentListenExactlyOneWins(t *testing.T) {
	const goroutines = 8
	for iter := 0; iter < 60; iter++ {
		sock := filepath.Join(privateDir(t), "admin.sock")
		type result struct {
			ln  net.Listener
			err error
		}
		start := make(chan struct{})
		results := make(chan result, goroutines)
		for i := 0; i < goroutines; i++ {
			go func() {
				<-start
				ln, err := Listen(sock)
				results <- result{ln, err}
			}()
		}
		close(start)
		var winner net.Listener
		for i := 0; i < goroutines; i++ {
			r := <-results
			switch {
			case r.err == nil && winner == nil:
				winner = r.ln
			case r.err == nil:
				t.Errorf("iteration %d: two Listen calls succeeded", iter)
				if err := r.ln.Close(); err != nil {
					t.Error(err)
				}
			case !strings.Contains(r.err.Error(), "locked by another instance"):
				t.Errorf("iteration %d: loser failed with %v, want the lock-held error", iter, r.err)
			}
		}
		if winner == nil {
			t.Fatalf("iteration %d: nobody won", iter)
		}
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatalf("iteration %d: winner's socket unusable: %v", iter, err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if err := winner.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestListenRefusesLiveForeignSocketWithoutLock(t *testing.T) {
	sock := filepath.Join(privateDir(t), "admin.sock")
	raw, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	before := mustMode(t, sock)
	fi, err := os.Lstat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(sock); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("err = %v", err)
	}
	if !sameFile(t, sock, fi) || before&os.ModeSocket == 0 {
		t.Fatal("live socket was replaced")
	}
}

func TestListenFailsClosedOnProbeErrors(t *testing.T) {
	timeout := &net.OpError{Op: "dial", Net: "unix", Err: os.ErrDeadlineExceeded}
	for name, probeErr := range map[string]error{
		"timeout":      timeout,
		"EAGAIN":       &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EAGAIN)},
		"EACCES":       &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EACCES)},
		"EPERM":        syscall.EPERM,
		"unknown":      errors.New("something else"),
		"ECONNRESET":   syscall.ECONNRESET,
		"ENOENT":       syscall.ENOENT,
		"ETIMEDOUT":    syscall.ETIMEDOUT,
		"EINTR":        syscall.EINTR,
		"wrapped miss": errors.New("connection refused"), // text alone must not count as ECONNREFUSED
	} {
		t.Run(name, func(t *testing.T) {
			sock := filepath.Join(privateDir(t), "admin.sock")
			makeStaleSocket(t, sock)
			fi, err := os.Lstat(sock)
			if err != nil {
				t.Fatal(err)
			}
			setProbe(t, func(string) (net.Conn, error) { return nil, probeErr })
			if _, err := Listen(sock); err == nil || !strings.Contains(err.Error(), "probe existing admin socket") {
				t.Fatalf("err = %v, want fail closed", err)
			}
			if !sameFile(t, sock, fi) {
				t.Fatal("socket was removed although the probe was inconclusive")
			}
			if err := tryFlock(t, sock+".lock"); err != nil {
				t.Fatalf("lock still held after failed Listen: %v", err)
			}
		})
	}

	t.Run("ECONNREFUSED is stale", func(t *testing.T) {
		sock := filepath.Join(privateDir(t), "admin.sock")
		makeStaleSocket(t, sock)
		setProbe(t, func(string) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
		})
		ln := listenOK(t, sock)
		if err := ln.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestListenFailsClosedOnUnreadableStaleSocket(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("permission bits do not bind root")
	}
	sock := filepath.Join(privateDir(t), "admin.sock")
	makeStaleSocket(t, sock)
	if err := os.Chmod(sock, 0); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(sock); err == nil || !strings.Contains(err.Error(), "probe existing admin socket") {
		t.Fatalf("err = %v, want fail closed on EACCES", err)
	}
	if !sameFile(t, sock, fi) {
		t.Fatal("inaccessible socket was removed")
	}
}

func TestOwnedByUs(t *testing.T) {
	dir := t.TempDir()
	real, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	fake := func(uid uint32) os.FileInfo { return fakeInfo{real, &syscall.Stat_t{Uid: uid}} }
	setUID(t, 1234)
	if err := ownedByUs(fake(1234)); err != nil {
		t.Fatalf("own file rejected: %v", err)
	}
	if err := ownedByUs(fake(1235)); err == nil || !strings.Contains(err.Error(), "not owned") {
		t.Fatalf("foreign file err = %v", err)
	}
	if err := ownedByUs(fake(0)); err == nil {
		t.Fatal("root-owned file accepted")
	}
	if err := ownedByUs(fakeInfo{real, "not a stat_t"}); err == nil {
		t.Fatal("unknown Sys() accepted (must fail closed)")
	}
}

type fakeInfo struct {
	os.FileInfo
	sys any
}

func (f fakeInfo) Sys() any { return f.sys }

func TestListenChecksOwnership(t *testing.T) {
	self := uint32(os.Getuid())

	t.Run("directory", func(t *testing.T) {
		dir := privateDir(t)
		setUID(t, self+1)
		if _, err := Listen(filepath.Join(dir, "admin.sock")); err == nil || !strings.Contains(err.Error(), "not owned") {
			t.Fatalf("err = %v", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "admin.sock.lock")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("lock created in a foreign directory: %v", err)
		}
	})

	t.Run("socket", func(t *testing.T) {
		dir := privateDir(t)
		sock := filepath.Join(dir, "admin.sock")
		makeStaleSocket(t, sock)
		fi, err := os.Lstat(sock)
		if err != nil {
			t.Fatal(err)
		}
		// Only the socket looks foreign: the directory check passes for the real uid first.
		calls := 0
		old := currentUID
		currentUID = func() uint32 {
			calls++
			if calls <= 2 { // directory and lock file
				return self
			}
			return self + 1
		}
		t.Cleanup(func() { currentUID = old })
		if _, err := Listen(sock); err == nil || !strings.Contains(err.Error(), "existing admin socket") || !strings.Contains(err.Error(), "not owned") {
			t.Fatalf("err = %v", err)
		}
		if !sameFile(t, sock, fi) {
			t.Fatal("foreign socket was removed")
		}
	})

	t.Run("lock file", func(t *testing.T) {
		dir := privateDir(t)
		sock := filepath.Join(dir, "admin.sock")
		calls := 0
		old := currentUID
		currentUID = func() uint32 {
			calls++
			if calls == 1 { // directory
				return self
			}
			return self + 1
		}
		t.Cleanup(func() { currentUID = old })
		if _, err := Listen(sock); err == nil || !strings.Contains(err.Error(), "admin socket lock") {
			t.Fatalf("err = %v", err)
		}
		if _, err := os.Lstat(sock); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("socket created despite foreign lock file: %v", err)
		}
	})
}

func TestListenRefusesSymlinkedLockFile(t *testing.T) {
	dir := privateDir(t)
	target := filepath.Join(dir, "victim")
	if err := os.WriteFile(target, []byte("victim"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "admin.sock.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(filepath.Join(dir, "admin.sock")); err == nil {
		t.Fatal("symlinked lock file accepted")
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "victim" {
		t.Fatalf("symlink target damaged: %q %v", got, err)
	}
	if m := mustMode(t, target); m.Perm() != 0o644 {
		t.Fatalf("symlink target chmodded to %v", m.Perm())
	}
}

func TestRejectReporterRateLimits(t *testing.T) {
	var buf bytes.Buffer
	now := time.Unix(1000, 0)
	r := newRejectReporter(&buf, func() time.Time { return now })
	e := errors.New("peer uid 7 is not allowed")

	r.report(e)
	now = now.Add(time.Second)
	r.report(e)
	r.report(e)
	if got := strings.Count(buf.String(), "\n"); got != 1 {
		t.Fatalf("lines after burst = %d: %q", got, buf.String())
	}
	now = now.Add(rejectLogInterval)
	r.report(e)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[1], "2 similar rejections suppressed") {
		t.Fatalf("lines = %q", lines)
	}
	now = now.Add(time.Second)
	r.report(e)
	if got := strings.Count(buf.String(), "\n"); got != 2 {
		t.Fatalf("reported again inside the interval: %q", buf.String())
	}
	now = now.Add(rejectLogInterval)
	r.report(e)
	lines = strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[2], "1 similar rejections suppressed") {
		t.Fatalf("lines = %q", lines)
	}
}

func TestServerHardeningFields(t *testing.T) {
	srv := (&API{}).Server()
	if srv.ReadHeaderTimeout <= 0 || srv.ReadHeaderTimeout > 10*time.Second ||
		srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 ||
		srv.MaxHeaderBytes <= 0 || srv.MaxHeaderBytes > 64<<10 {
		t.Fatalf("server limits not set sensibly: %+v", srv)
	}
}

func TestOversizedHeadersGet431OverRealSocket(t *testing.T) {
	store, _ := openStore(t)
	sock := filepath.Join(privateDir(t), "admin.sock")
	ln := listenOK(t, sock)
	srv := (&API{Sessions: store, Approvals: approval.NewManager(time.Second, "https://g", nil)}).Server()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		if err := srv.Close(); err != nil {
			t.Error(err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve returned %v", err)
		}
	})

	status := func(padding int) int {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		req := "GET /sessions HTTP/1.1\r\nHost: x\r\nConnection: close\r\nX-Pad: " + strings.Repeat("a", padding) + "\r\n\r\n"
		if _, err := c.Write([]byte(req)); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if got := status(100); got != 200 {
		t.Fatalf("small header status = %d", got)
	}
	if got := status(20 << 10); got != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("20 KiB header status = %d, want 431", got)
	}
}
