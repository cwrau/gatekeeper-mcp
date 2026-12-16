//go:build !linux

package browserrelay

import (
	"errors"
	"net/netip"
)

var errUnsupported = errors.New("the browser login relay needs Linux")

type LinuxProcs struct {
	Depth int
}

func (LinuxProcs) Owner(int) (Owner, error) { return Owner{}, errUnsupported }

func (LinuxProcs) Listening(Owner, int) (netip.AddrPort, error) {
	return netip.AddrPort{}, errUnsupported
}

func (LinuxProcs) Watch(Owner) (<-chan struct{}, func(), error) { return nil, nil, errUnsupported }
