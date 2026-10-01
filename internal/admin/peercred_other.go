//go:build !linux

package admin

import (
	"net"
	"os"
)

// peerUID is a no-op outside linux: it reports the current uid, so the peer
// check passes and protection rests on the 0600 socket in a 0700 directory.
func peerUID(net.Conn) (uint32, error) {
	return uint32(os.Getuid()), nil
}
