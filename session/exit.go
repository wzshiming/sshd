package session

import "os"

// exitStatus returns the exit status to tell a client for a process that
// has ended: its own, or the one a shell gives the signal that ended it.
func exitStatus(state *os.ProcessState) uint32 {
	if state == nil {
		return 255
	}
	if sig, ok := signaled(state); ok {
		return 128 + uint32(sig)
	}
	if code := state.ExitCode(); code >= 0 {
		return uint32(code)
	}
	return 255
}
