package mcpname

import (
	"strings"
	"testing"
)

func TestValid(t *testing.T) {
	good := []string{"a", "home-assistant", "gmail_private", "0x", strings.Repeat("a", 64)}
	bad := []string{"", "-a", "_a", "A", "a b", "a/b", "a.b", "..", strings.Repeat("a", 65), "é"}
	for _, n := range good {
		if !Valid(n) {
			t.Errorf("%q must be valid", n)
		}
	}
	for _, n := range bad {
		if Valid(n) {
			t.Errorf("%q must be invalid", n)
		}
	}
}
