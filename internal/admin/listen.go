package admin

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Listen binds a unix socket at socketPath. The parent directory is created
// 0700 (an existing one must already be private, owned by us and not a
// symlink), the socket is 0600, and only connections from the current uid are
// ever returned by Accept.
func Listen(socketPath string) (net.Listener, error) {
	if socketPath == "" {
		return nil, errors.New("admin socket path is empty")
	}
	if err := prepareDir(filepath.Dir(socketPath)); err != nil {
		return nil, err
	}
	if err := clearStale(socketPath); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen on admin socket: %w", err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		return nil, closeWith(ln, fmt.Errorf("chmod admin socket: %w", err))
	}
	fi, err := os.Lstat(socketPath)
	if err != nil {
		return nil, closeWith(ln, err)
	}
	if fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		return nil, closeWith(ln, errors.New("admin socket has unexpected mode after bind"))
	}
	return newPeerListener(ln, peerUID, uint32(os.Getuid()), reportReject), nil
}

func closeWith(ln net.Listener, err error) error {
	if cerr := ln.Close(); cerr != nil {
		return errors.Join(err, cerr)
	}
	return err
}

func reportReject(err error) {
	fmt.Fprintf(os.Stderr, "admin: rejected connection: %v\n", err)
}

func ownedByUs(fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot determine owner")
	}
	if st.Uid != uint32(os.Getuid()) {
		return errors.New("not owned by the current user")
	}
	return nil
}

func checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("admin socket directory %q is a symbolic link", dir)
	case !fi.IsDir():
		return fmt.Errorf("admin socket directory %q is not a directory", dir)
	case fi.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("admin socket directory %q is accessible by group or others", dir)
	}
	if err := ownedByUs(fi); err != nil {
		return fmt.Errorf("admin socket directory %q: %w", dir, err)
	}
	return nil
}

// prepareDir creates missing directories 0700 and never changes an existing one.
func prepareDir(dir string) error {
	var missing []string
	for cur := dir; ; {
		_, err := os.Lstat(cur)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("lstat %q: %w", cur, err)
		}
		missing = append(missing, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if len(missing) == 0 {
		return checkDir(dir)
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if err := os.Mkdir(missing[i], 0o700); err != nil {
			return fmt.Errorf("mkdir %q: %w", missing[i], err)
		}
		// Explicit chmod makes the result independent of the umask.
		if err := os.Chmod(missing[i], 0o700); err != nil {
			return fmt.Errorf("chmod %q: %w", missing[i], err)
		}
	}
	return nil
}

// clearStale removes socketPath only if it is a socket of ours that nobody listens on.
func clearStale(socketPath string) error {
	fi, err := os.Lstat(socketPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("lstat admin socket: %w", err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%q exists and is not a socket", socketPath)
	}
	if err := ownedByUs(fi); err != nil {
		return fmt.Errorf("existing admin socket %q: %w", socketPath, err)
	}
	c, err := net.DialTimeout("unix", socketPath, time.Second)
	if err == nil {
		if cerr := c.Close(); cerr != nil {
			return fmt.Errorf("admin socket %q is already in use (close probe: %w)", socketPath, cerr)
		}
		return fmt.Errorf("admin socket %q is already in use", socketPath)
	}
	// Only a refused connection proves nobody is listening; timeouts and permission errors prove nothing.
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("probe existing admin socket: %w", err)
	}
	if err := os.Remove(socketPath); err != nil {
		return fmt.Errorf("remove stale admin socket: %w", err)
	}
	return nil
}

type peerListener struct {
	net.Listener
	getUID   func(net.Conn) (uint32, error)
	want     uint32
	onReject func(error)
}

func newPeerListener(ln net.Listener, get func(net.Conn) (uint32, error), want uint32, onReject func(error)) *peerListener {
	return &peerListener{Listener: ln, getUID: get, want: want, onReject: onReject}
}

// checkPeer fails closed: an unreadable credential is a rejection.
func checkPeer(c net.Conn, get func(net.Conn) (uint32, error), want uint32) error {
	uid, err := get(c)
	if err != nil {
		return fmt.Errorf("read peer credentials: %w", err)
	}
	if uid != want {
		return fmt.Errorf("peer uid %d is not allowed", uid)
	}
	return nil
}

// Accept only returns connections that passed checkPeer; others are closed before any HTTP parsing.
func (l *peerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		perr := checkPeer(c, l.getUID, l.want)
		if perr == nil {
			return c, nil
		}
		if cerr := c.Close(); cerr != nil {
			perr = errors.Join(perr, cerr)
		}
		if l.onReject != nil {
			l.onReject(perr)
		}
	}
}
