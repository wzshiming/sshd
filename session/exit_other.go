//go:build !unix

package session

import "os"

// signaled returns the signal that ended a process, if one did: none does
// where there are no signals.
func signaled(*os.ProcessState) (int, bool) {
	return 0, false
}
