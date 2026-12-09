//go:build unix

package session

import (
	"os"
	"syscall"
)

// signaled returns the signal that ended a process, if one did.
func signaled(state *os.ProcessState) (int, bool) {
	status, ok := state.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() {
		return 0, false
	}
	return int(status.Signal()), true
}
