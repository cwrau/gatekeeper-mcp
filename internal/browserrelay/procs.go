package browserrelay

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

const maxProcLines = 1 << 16

var (
	ErrNoOwner     = errors.New("no tool process found among the helper's ancestors")
	ErrPortNotHeld = errors.New("the port is not a listening socket of the tool")
)

var skipComm = map[string]bool{
	"xdg-open": true, "sh": true, "bash": true, "dash": true,
	"timeout": true, "flock": true, "env": true, "nice": true, "ionice": true, "nohup": true, "setsid": true, "stdbuf": true,
}

type Owner struct {
	PID   int
	Start uint64
	Name  string
}

type Procs interface {
	Owner(helperPID int) (Owner, error)
	Listening(o Owner, port int) (netip.AddrPort, error)
	Watch(o Owner) (exited <-chan struct{}, stop func(), err error)
}

func SanitizeName(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-', c == '+', c == '@':
		default:
			b[i] = '_'
		}
	}
	out := string(b)
	if len(out) > 64 {
		out = out[:64]
	}
	if out == "" {
		return "unknown-tool"
	}
	return out
}

func dialAddr(ap netip.AddrPort) (netip.AddrPort, bool) {
	a := ap.Addr().Unmap()
	switch {
	case a.IsLoopback():
	case a == netip.IPv4Unspecified():
		a = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	case a == netip.IPv6Unspecified():
		a = netip.IPv6Loopback()
	default:
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a, ap.Port()), true
}

func parseListeners(r io.Reader, port int) (map[uint64]netip.AddrPort, error) {
	out := map[uint64]netip.AddrPort{}
	sc := bufio.NewScanner(r)
	for n := 0; n < maxProcLines && sc.Scan(); n++ {
		f := strings.Fields(sc.Text())
		if len(f) < 10 || f[3] != "0A" {
			continue
		}
		ap, err := parseHexAddr(f[1])
		if err != nil || int(ap.Port()) != port {
			continue
		}
		inode, err := strconv.ParseUint(f[9], 10, 64)
		if err != nil || inode == 0 {
			continue
		}
		out[inode] = ap
	}
	return out, sc.Err()
}

func parseHexAddr(s string) (netip.AddrPort, error) {
	host, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, errors.New("no port")
	}
	p, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	raw, err := hex.DecodeString(host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	switch len(raw) {
	case 4:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{raw[3], raw[2], raw[1], raw[0]}), uint16(p)), nil
	case 16:
		var b [16]byte
		for w := range 4 {
			for i := range 4 {
				b[w*4+i] = raw[w*4+3-i]
			}
		}
		return netip.AddrPortFrom(netip.AddrFrom16(b), uint16(p)), nil
	}
	return netip.AddrPort{}, fmt.Errorf("bad address length %d", len(raw))
}
