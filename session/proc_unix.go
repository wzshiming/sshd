//go:build unix

package session

import (
	"os/exec"
	"syscall"
)

// setProcessGroup starts cmd in a process group of its own, and has the
// whole group killed as the context of cmd is done: the processes it starts
// in the background do not outlive the session.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
