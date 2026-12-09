// Package tunnel carries data between the two ends of a tunnel for the
// handlers of this module.
package tunnel

import (
	"context"
	"io"

	"golang.org/x/crypto/ssh"
)

// Logger is sshd.Logger, which this package cannot import.
type Logger interface {
	Println(v ...interface{})
}

// DiscardRequests consumes and rejects all requests from the
// passed-in channel.
func DiscardRequests(logger Logger, in <-chan *ssh.Request) {
	for req := range in {
		if logger != nil {
			logger.Println("Ignore Requests", req.Type)
		}
		if req.WantReply {
			req.Reply(false, nil)
		}
	}
}

// Tunnel create tunnels for two io.ReadWriteCloser
//
// When one of them is read to its end, the other is told so with its
// CloseWrite method, as an ssh.Channel, a *net.TCPConn and a *net.UnixConn
// have one, and goes on to be read until its own end: the side that is done
// sending still receives what it is sent. Without that method there is no
// telling, and the tunnel ends with the first of the two.
//
// Both are closed when Tunnel returns, which is also when either fails and
// when ctx is done.
func Tunnel(ctx context.Context, c1, c2 io.ReadWriteCloser, buf1, buf2 []byte) error {
	return tunnel(ctx, c1, c2, buf1, buf2, nil)
}

// Channel is Tunnel for a channel of the client and a connection, which
// discards the requests of the channel. It also ends when the client closes
// the channel, once what the client sent on it is passed on: a connection
// that is not done sending would otherwise be kept open for a client that is
// gone.
func Channel(ctx context.Context, logger Logger, ch ssh.Channel, reqs <-chan *ssh.Request, conn io.ReadWriteCloser, buf1, buf2 []byte) error {
	// The requests of a channel end when it is closed.
	closed := make(chan struct{})
	go func() {
		DiscardRequests(logger, reqs)
		close(closed)
	}()
	return tunnel(ctx, ch, conn, buf1, buf2, closed)
}

// tunnel is Tunnel, which also ends on c1Closed once c1 is read to its end.
func tunnel(ctx context.Context, c1, c2 io.ReadWriteCloser, buf1, buf2 []byte, c1Closed <-chan struct{}) error {
	type end struct {
		err error
		// half is set if the other direction goes on.
		half bool
		// fromC1 is set for the direction that reads c1.
		fromC1 bool
	}
	ends := make(chan end, 2)
	forward := func(dst, src io.ReadWriteCloser, buf []byte, fromC1 bool) {
		_, err := io.CopyBuffer(dst, src, buf)
		half := false
		if err == nil {
			if dst, ok := dst.(interface{ CloseWrite() error }); ok {
				half = dst.CloseWrite() == nil
			}
		}
		ends <- end{err, half, fromC1}
	}
	go forward(c1, c2, buf1, false)
	go forward(c2, c1, buf2, true)
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()

	var closed <-chan struct{}
	for n := 0; n < 2; {
		select {
		case end := <-ends:
			n++
			if end.err != nil || !end.half {
				return end.err
			}
			if end.fromC1 {
				closed = c1Closed
			}
		case <-closed:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
