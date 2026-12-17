//go:build !linux

package pinunlock

import (
	"errors"
	"net"
)

func peerCred(net.Conn) (int, int, error) {
	return 0, 0, errors.New("peer credentials are only supported on linux")
}
