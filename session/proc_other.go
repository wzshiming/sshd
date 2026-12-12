//go:build !unix

package session

import "os/exec"

// setProcessGroup leaves cmd as it is: only the process itself is killed as
// the context of cmd is done.
func setProcessGroup(cmd *exec.Cmd) {}
