package admin

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func mustMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

func TestListenPermsAndLiveSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "run", "admin.sock")
	ln, err := Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if m := mustMode(t, sock); m.Perm() != 0o600 || m&os.ModeSocket == 0 {
		t.Fatalf("socket mode = %v", m)
	}
	if m := mustMode(t, filepath.Dir(sock)); m.Perm() != 0o700 || !m.IsDir() {
		t.Fatalf("dir mode = %v", m)
	}
	if _, err := Listen(sock); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("second listen err = %v", err)
	}
	// The refused second Listen must not have removed the live socket.
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("live socket damaged by refused Listen: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestListenPermsIndependentOfUmask(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	sock := filepath.Join(t.TempDir(), "a", "b", "admin.sock")
	ln, err := Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if m := mustMode(t, sock); m.Perm() != 0o600 {
		t.Fatalf("socket mode = %v under umask 0", m)
	}
	for _, d := range []string{filepath.Dir(sock), filepath.Dir(filepath.Dir(sock))} {
		if m := mustMode(t, d); m.Perm() != 0o700 {
			t.Fatalf("%s mode = %v under umask 0", d, m)
		}
	}
}

func TestListenExistingParentMustBePrivate(t *testing.T) {
	root := t.TempDir()
	open := filepath.Join(root, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(open, "admin.sock")
	if _, err := Listen(sock); err == nil || !strings.Contains(err.Error(), "accessible by group or others") || !strings.Contains(err.Error(), open) {
		t.Fatalf("0755 parent err = %v", err)
	}
	if m := mustMode(t, open); m.Perm() != 0o755 {
		t.Fatalf("existing parent was chmodded to %v", m.Perm())
	}
	if _, err := os.Lstat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket created in rejected dir: %v", err)
	}

	for _, perm := range []os.FileMode{0o710, 0o701, 0o770, 0o707} {
		if err := os.Chmod(open, perm); err != nil {
			t.Fatal(err)
		}
		if _, err := Listen(sock); err == nil {
			t.Fatalf("parent mode %v accepted", perm)
		}
	}

	private := filepath.Join(root, "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := Listen(filepath.Join(private, "admin.sock"))
	if err != nil {
		t.Fatalf("0700 parent rejected: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestListenRefusesSymlinkedParent(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(filepath.Join(link, "admin.sock")); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlinked parent err = %v", err)
	}
	if _, err := os.Lstat(filepath.Join(realDir, "admin.sock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket created through symlink: %v", err)
	}
}

func TestListenRefusesToReplaceNonSocket(t *testing.T) {
	dir := privateDir(t)

	file := filepath.Join(dir, "regular")
	if err := os.WriteFile(file, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(file); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("regular file err = %v", err)
	}
	if got, err := os.ReadFile(file); err != nil || string(got) != "precious" {
		t.Fatalf("regular file damaged: %q %v", got, err)
	}

	sub := filepath.Join(dir, "adir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "keep"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(sub); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("directory err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(sub, "keep")); err != nil {
		t.Fatalf("directory contents damaged: %v", err)
	}

	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "linksock")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(linkPath); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("symlink err = %v", err)
	}
	if _, err := os.Lstat(linkPath); err != nil {
		t.Fatalf("symlink removed: %v", err)
	}
}

func makeStaleSocket(t *testing.T, path string) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if m := mustMode(t, path); m&os.ModeSocket == 0 {
		t.Fatalf("setup: %v is not a socket", m)
	}
}

func TestListenReplacesStaleSocket(t *testing.T) {
	sock := filepath.Join(privateDir(t), "admin.sock")
	makeStaleSocket(t, sock)
	ln, err := Listen(sock)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	if m := mustMode(t, sock); m.Perm() != 0o600 {
		t.Fatalf("mode = %v", m)
	}
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("replacement socket not connectable: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestListenRejectsEmptyPath(t *testing.T) {
	if _, err := Listen(""); err == nil {
		t.Fatal("empty path accepted")
	}
}

func TestCheckPeer(t *testing.T) {
	c1, c2 := net.Pipe()
	t.Cleanup(func() { c1.Close() })
	t.Cleanup(func() { c2.Close() })
	other := func(net.Conn) (uint32, error) { return 4242, nil }
	same := func(net.Conn) (uint32, error) { return 1000, nil }
	broken := func(net.Conn) (uint32, error) { return 1000, errors.New("no creds") }

	if err := checkPeer(c1, same, 1000); err != nil {
		t.Fatalf("same uid rejected: %v", err)
	}
	if err := checkPeer(c1, other, 1000); err == nil || !strings.Contains(err.Error(), "4242") {
		t.Fatalf("foreign uid err = %v", err)
	}
	if err := checkPeer(c1, broken, 1000); err == nil || !strings.Contains(err.Error(), "no creds") {
		t.Fatalf("credential failure err = %v, want fail closed", err)
	}
	if err := checkPeer(c1, func(net.Conn) (uint32, error) { return 0, nil }, 1000); err == nil {
		t.Fatal("uid 0 accepted for uid 1000")
	}
}

func TestPeerListenerClosesForeignConnectionsBeforeAccept(t *testing.T) {
	inner, err := net.Listen("unix", filepath.Join(privateDir(t), "p.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inner.Close() })
	var calls atomic.Int32
	get := func(net.Conn) (uint32, error) {
		if calls.Add(1) == 1 {
			return 4242, nil
		}
		return 7, nil
	}
	rejected := make(chan error, 4)
	pl := newPeerListener(inner, get, 7, func(err error) { rejected <- err })

	type result struct {
		c   net.Conn
		err error
	}
	got := make(chan result, 1)
	go func() {
		c, err := pl.Accept()
		got <- result{c, err}
	}()

	foreign, err := net.Dial("unix", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { foreign.Close() })
	if err := foreign.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := foreign.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("foreign connection read err = %v, want EOF (closed by server)", err)
	}
	select {
	case err := <-rejected:
		if !strings.Contains(err.Error(), "4242") {
			t.Fatalf("reject report = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("rejection not reported")
	}
	select {
	case r := <-got:
		t.Fatalf("Accept returned for a foreign connection: %v %v", r.c, r.err)
	default:
	}

	ours, err := net.Dial("unix", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ours.Close() })
	select {
	case r := <-got:
		if r.err != nil {
			t.Fatal(r.err)
		}
		if err := r.c.Close(); err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("matching connection not accepted")
	}
}

func TestRealConnectionPassesPeerCheck(t *testing.T) {
	ln, err := Listen(filepath.Join(privateDir(t), "admin.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	type result struct {
		c   net.Conn
		err error
	}
	got := make(chan result, 1)
	go func() {
		c, err := ln.Accept()
		got <- result{c, err}
	}()
	client, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	var r result
	select {
	case r = <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("real same-uid connection was not accepted")
	}
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { r.c.Close() })
	for name, c := range map[string]net.Conn{"server side": r.c, "client side": client} {
		uid, err := peerUID(c)
		if err != nil || uid != uint32(os.Getuid()) {
			t.Fatalf("%s: peerUID = %d, %v; want %d", name, uid, err, os.Getuid())
		}
	}
}

// privateDir returns a fresh 0700 directory; t.TempDir itself is created under the umask and may be 0755.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}
