package browserrelay

import (
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxAncestry = 32
	watchTick   = 250 * time.Millisecond
)

type procStat struct {
	pid, ppid int
	comm      string
	start     uint64
}

func readStat(pid int) (procStat, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return procStat{}, err
	}
	s := string(b)
	open, closing := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if open < 0 || closing < open {
		return procStat{}, errors.New("malformed stat")
	}
	f := strings.Fields(s[closing+1:])
	if len(f) < 20 {
		return procStat{}, errors.New("malformed stat")
	}
	ppid, err := strconv.Atoi(f[1])
	if err != nil {
		return procStat{}, err
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return procStat{}, err
	}
	return procStat{pid: pid, ppid: ppid, comm: s[open+1 : closing], start: start}, nil
}

type LinuxProcs struct {
	Depth int
}

func (LinuxProcs) Owner(helperPID int) (Owner, error) {
	cur, err := readStat(helperPID)
	if err != nil {
		return Owner{}, err
	}
	self := os.Getpid()
	for range maxAncestry {
		if cur.ppid <= 1 {
			return Owner{}, ErrNoOwner
		}
		p, err := readStat(cur.ppid)
		if err != nil {
			return Owner{}, err
		}
		switch {
		case p.pid == self, p.comm == "systemd":
			return Owner{}, ErrNoOwner
		case skipComm[p.comm]:
			cur = p
			continue
		}
		if !sameNetNS(p.pid) {
			return Owner{}, ErrNoOwner
		}
		return Owner{PID: p.pid, Start: p.start, Name: toolName(p.pid, p.comm)}, nil
	}
	return Owner{}, ErrNoOwner
}

func sameNetNS(pid int) bool {
	self, err1 := os.Readlink("/proc/self/ns/net")
	other, err2 := os.Readlink("/proc/" + strconv.Itoa(pid) + "/ns/net")
	return err1 == nil && err2 == nil && self == other
}

func toolName(pid int, comm string) string {
	name := comm
	if exe, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe"); err == nil {
		name = filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
	}
	return SanitizeName(name)
}

func alive(o Owner) bool {
	st, err := readStat(o.PID)
	return err == nil && st.start == o.Start
}

func (l LinuxProcs) Listening(o Owner, port int) (netip.AddrPort, error) {
	if !alive(o) {
		return netip.AddrPort{}, ErrPortNotHeld
	}
	pids := []int{o.PID}
	cur := o.PID
	for range l.Depth {
		st, err := readStat(cur)
		if err != nil || st.ppid <= 1 {
			break
		}
		pids = append(pids, st.ppid)
		cur = st.ppid
	}
	for _, pid := range pids {
		if ap, ok := listenerOf(pid, port); ok {
			if !alive(o) {
				return netip.AddrPort{}, ErrPortNotHeld
			}
			return ap, nil
		}
	}
	return netip.AddrPort{}, ErrPortNotHeld
}

func listenerOf(pid, port int) (netip.AddrPort, bool) {
	base := "/proc/" + strconv.Itoa(pid)
	socks := map[uint64]netip.AddrPort{}
	for _, f := range []string{"tcp", "tcp6"} {
		fh, err := os.Open(base + "/net/" + f)
		if err != nil {
			continue
		}
		found, err := parseListeners(fh, port)
		_ = fh.Close()
		if err != nil {
			continue
		}
		maps.Copy(socks, found)
	}
	if len(socks) == 0 {
		return netip.AddrPort{}, false
	}
	ents, err := os.ReadDir(base + "/fd")
	if err != nil {
		return netip.AddrPort{}, false
	}
	for _, e := range ents {
		link, err := os.Readlink(base + "/fd/" + e.Name())
		if err != nil || !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
			continue
		}
		inode, err := strconv.ParseUint(link[len("socket:["):len(link)-1], 10, 64)
		if err != nil {
			continue
		}
		if ap, ok := socks[inode]; ok {
			if dial, ok := dialAddr(ap); ok {
				return dial, true
			}
		}
	}
	return netip.AddrPort{}, false
}

func (LinuxProcs) Watch(o Owner) (<-chan struct{}, func(), error) {
	fd, err := unix.PidfdOpen(o.PID, 0)
	if err != nil {
		return nil, nil, err
	}
	if !alive(o) {
		_ = unix.Close(fd)
		return nil, nil, ErrNoOwner
	}
	exited := make(chan struct{})
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		defer func() { _ = unix.Close(fd) }()
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}} //nolint:gosec // a pidfd is a small non-negative int
		for {
			select {
			case <-done:
				return
			default:
			}
			n, err := unix.Poll(fds, int(watchTick/time.Millisecond))
			if err != nil && !errors.Is(err, unix.EINTR) {
				return
			}
			if n > 0 {
				close(exited)
				return
			}
		}
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			close(done)
			<-finished
		})
	}
	return exited, stop, nil
}
