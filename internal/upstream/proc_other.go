//go:build !linux

package upstream

import "os/exec"

func setProcAttr(*exec.Cmd) {}

func killGroup(int) {}
