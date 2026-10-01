//go:build linux

package cli

import (
	"os"
	"testing"
)

func TestIsTerminal(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if IsTerminal(null.Fd()) {
		t.Fatal("/dev/null is a character device but not a terminal")
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	if IsTerminal(pr.Fd()) || IsTerminal(pw.Fd()) {
		t.Fatal("pipe reported as terminal")
	}
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no pty available: %v", err)
	}
	defer ptmx.Close()
	if !IsTerminal(ptmx.Fd()) {
		t.Fatal("pty master not reported as terminal")
	}
}
