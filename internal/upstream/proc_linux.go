package upstream

import (
	"os/exec"
	"syscall"
)

// setProcAttr puts the child in its own process group so killGroup can stop it
// together with any helpers it spawned (npx, shells).
func setProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killGroup kills the process group led by pid (best effort).
func killGroup(pid int) {
	if pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
}
