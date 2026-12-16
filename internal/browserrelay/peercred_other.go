//go:build !linux

package browserrelay

import "net"

func peerCred(net.Conn) (int, int, error) { return 0, 0, errUnsupported }
