// Package accept waits out the temporary errors of Accept for the listeners
// of this module.
package accept

import (
	"context"
	"net"
	"time"
)

// Logger is sshd.Logger, which this package cannot import.
type Logger interface {
	Println(v ...interface{})
}

// Backoff is the wait after a temporary error of Accept, as when the process
// is out of file descriptors: it doubles from 5ms up to 1s, and starts over
// once Reset by an Accept that succeeds.
type Backoff struct {
	delay time.Duration
}

// Reset starts the wait over, for an Accept that succeeded.
func (b *Backoff) Reset() {
	b.delay = 0
}

// Temporary reports whether err, an error of Accept, is to be waited out.
func Temporary(err error) bool {
	//lint:ignore SA1019 as net/http does, for EMFILE and the like.
	ne, ok := err.(net.Error)
	return ok && ne.Temporary()
}

// Wait waits after err, a Temporary error of Accept, and reports whether
// Accept is to be called again: it is not once ctx is done.
func (b *Backoff) Wait(ctx context.Context, logger Logger, err error) bool {
	if b.delay == 0 {
		b.delay = 5 * time.Millisecond
	} else if b.delay *= 2; b.delay > time.Second {
		b.delay = time.Second
	}
	if logger != nil {
		logger.Println("accept error:", err, "retrying in", b.delay)
	}
	timer := time.NewTimer(b.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}
