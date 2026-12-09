package sshd

import (
	"context"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Handlers may be registered while they are looked up, as connections are
// served: run with -race.
func TestRegistryConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 100 {
				RegistryHandleChannel("test-registry", func(context.Context, ssh.NewChannel, *ServerConn) {})
				RegistryHandleRequest("test-registry", func(context.Context, *ssh.Request, *ServerConn) {})
			}
		}()
		go func() {
			defer wg.Done()
			for range 100 {
				lookupChannel("test-registry")
				lookupRequest("test-registry")
			}
		}()
	}
	wg.Wait()
}
