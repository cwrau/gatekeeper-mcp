package admin

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"
)

// Test seams.
var (
	currentUID = func() uint32 { return uint32(os.Getuid()) }
	dialProbe  = func(path string) (net.Conn, error) { return net.DialTimeout("unix", path, time.Second) }
)

const rejectLogInterval = 10 * time.Second

// Listen binds a unix socket at socketPath. The parent directory is created
// 0700 (an existing one must already be private, owned by us and not a
// symlink), the socket is 0600, and only connections from the current uid are
// ever returned by Accept.
//
// An exclusive flock on the sibling file socketPath+".lock" is taken first and
// held until the returned listener is closed, so two instances can never race
// through the bind-to-listen window. The lock is the authoritative guard: a
// stale socket is only removed while holding it. A socket that exists without
// anybody holding the lock and that refuses connections (including one that is
// bound but not listening) is therefore treated as stale. Close removes the
// socket this listener created, never anything else, and leaves the lock file
// in place (removing lock files would reintroduce the race).
func Listen(socketPath string) (net.Listener, error) {
	if socketPath == "" {
		return nil, errors.New("admin socket path is empty")
	}
	if err := prepareDir(filepath.Dir(socketPath)); err != nil {
		return nil, err
	}
	lock, err := acquireLock(socketPath + ".lock")
	if err != nil {
		return nil, err
	}
	ln, info, err := bind(socketPath)
	if err != nil {
		return nil, errors.Join(err, lock.Close())
	}
	return &guardedListener{
		Listener: newPeerListener(ln, peerUID, uint32(os.Getuid()), newRejectReporter(os.Stderr, time.Now).report), //nolint:gosec // Linux uids are uint32 and getuid never returns a negative value
		sock:     socketPath, info: info, lock: lock,
	}, nil
}

func acquireLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open admin socket lock: %w", err)
	}
	fail := func(err error) (*os.File, error) { return nil, errors.Join(err, f.Close()) }
	fi, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if !fi.Mode().IsRegular() {
		return fail(fmt.Errorf("admin socket lock %q is not a regular file", path))
	}
	if err := ownedByUs(fi); err != nil {
		return fail(fmt.Errorf("admin socket lock %q: %w", path, err))
	}
	if err := f.Chmod(0o600); err != nil {
		return fail(fmt.Errorf("chmod admin socket lock: %w", err))
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return fail(fmt.Errorf("admin socket %q is already in use (locked by another instance)", path[:len(path)-len(".lock")]))
		}
		return fail(fmt.Errorf("lock admin socket: %w", err))
	}
	return f, nil
}

// bind clears a stale socket, binds, restricts the mode and returns the socket's file info.
func bind(socketPath string) (*net.UnixListener, os.FileInfo, error) {
	if err := clearStale(socketPath); err != nil {
		return nil, nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return nil, nil, fmt.Errorf("listen on admin socket: %w", err)
	}
	// Until verification succeeded Close unlinks the socket (the default).
	if err := os.Chmod(socketPath, 0o600); err != nil {
		return nil, nil, errors.Join(fmt.Errorf("chmod admin socket: %w", err), ln.Close())
	}
	fi, err := os.Lstat(socketPath)
	if err != nil {
		return nil, nil, errors.Join(err, ln.Close())
	}
	if fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		return nil, nil, errors.Join(errors.New("admin socket has unexpected mode after bind"), ln.Close())
	}
	ln.SetUnlinkOnClose(false)
	return ln, fi, nil
}

// guardedListener owns the lock file and the socket it created.
type guardedListener struct {
	net.Listener
	sock string
	info os.FileInfo
	lock *os.File

	once sync.Once
	err  error
}

func (g *guardedListener) Close() error {
	g.once.Do(func() {
		g.err = g.Listener.Close()
		// Remove only the very socket we created, and before releasing the lock.
		fi, err := os.Lstat(g.sock)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			g.err = errors.Join(g.err, err)
		case os.SameFile(fi, g.info):
			if err := os.Remove(g.sock); err != nil {
				g.err = errors.Join(g.err, err)
			}
		}
		g.err = errors.Join(g.err, g.lock.Close())
	})
	return g.err
}

type rejectReporter struct {
	out io.Writer
	now func() time.Time

	mu         sync.Mutex
	last       time.Time
	suppressed int
}

func newRejectReporter(out io.Writer, now func() time.Time) *rejectReporter {
	return &rejectReporter{out: out, now: now}
}

// report writes at most one line per rejectLogInterval and counts what it swallowed in between.
func (r *rejectReporter) report(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if !r.last.IsZero() && now.Sub(r.last) < rejectLogInterval {
		r.suppressed++
		return
	}
	if r.suppressed > 0 {
		fmt.Fprintf(r.out, "admin: rejected connection: %v (%d similar rejections suppressed)\n", err, r.suppressed)
	} else {
		fmt.Fprintf(r.out, "admin: rejected connection: %v\n", err)
	}
	r.last, r.suppressed = now, 0
}

func ownedByUs(fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot determine owner")
	}
	if st.Uid != currentUID() {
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
	for _, m := range slices.Backward(missing) {
		if err := os.Mkdir(m, 0o700); err != nil {
			return fmt.Errorf("mkdir %q: %w", m, err)
		}
		// Explicit chmod makes the result independent of the umask.
		if err := os.Chmod(m, 0o700); err != nil { //nolint:gosec // directory: owner-only rwx, the search bit is required to reach the socket
			return fmt.Errorf("chmod %q: %w", m, err)
		}
	}
	return nil
}

// clearStale removes socketPath only if it is a socket of ours that nobody listens on.
// The caller must hold the socket lock.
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
	c, err := dialProbe(socketPath)
	if err == nil {
		if cerr := c.Close(); cerr != nil {
			return fmt.Errorf("admin socket %q is already in use (close probe: %w)", socketPath, cerr)
		}
		return fmt.Errorf("admin socket %q is already in use", socketPath)
	}
	// Only a refused connection proves nobody is listening; timeouts, EAGAIN and permission errors prove nothing.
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
