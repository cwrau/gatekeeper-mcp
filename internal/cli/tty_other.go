//go:build !linux

package cli

import "os"

// IsTerminal is a weaker fallback outside linux: it reports any character
// device, which includes /dev/null.
func IsTerminal(fd uintptr) bool {
	fi, err := os.NewFile(fd, "").Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
