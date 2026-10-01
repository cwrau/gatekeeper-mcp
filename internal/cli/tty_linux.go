//go:build linux

package cli

import (
	"syscall"
	"unsafe"
)

// IsTerminal reports whether fd is a terminal: the TCGETS ioctl succeeds only
// on a tty, never on /dev/null, files or pipes.
func IsTerminal(fd uintptr) bool {
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&t)))
	return errno == 0
}
