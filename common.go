package sshd

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"runtime"
	"strings"
)

// BytesPool is an interface for getting and returning temporary
// bytes for use by io.CopyBuffer.
type BytesPool interface {
	Get() []byte
	Put([]byte)
}

type Logger interface {
	Println(v ...interface{})
}

// IsClosedConnError reports whether err is an error from use of a closed
// network connection.
func IsClosedConnError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, net.ErrClosed) {
		return true
	}

	str := err.Error()
	if strings.Contains(str, "use of closed network connection") {
		return true
	}

	if runtime.GOOS == "windows" {
		if oe, ok := err.(*net.OpError); ok && oe.Op == "read" {
			if se, ok := oe.Err.(*os.SyscallError); ok && se.Syscall == "wsarecv" {
				const WSAECONNABORTED = 10053
				const WSAECONNRESET = 10054
				if n := errno(se.Err); n == WSAECONNRESET || n == WSAECONNABORTED {
					return true
				}
			}
		}
	}
	return false
}

func errno(v error) uintptr {
	if rv := reflect.ValueOf(v); rv.Kind() == reflect.Uintptr {
		return uintptr(rv.Uint())
	}
	return 0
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
	type end struct {
		err error
		// half is set if the other direction goes on.
		half bool
	}
	ends := make(chan end, 2)
	forward := func(dst, src io.ReadWriteCloser, buf []byte) {
		_, err := io.CopyBuffer(dst, src, buf)
		half := false
		if err == nil {
			if dst, ok := dst.(interface{ CloseWrite() error }); ok {
				half = dst.CloseWrite() == nil
			}
		}
		ends <- end{err, half}
	}
	go forward(c1, c2, buf1)
	go forward(c2, c1, buf2)
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()

	for range 2 {
		select {
		case end := <-ends:
			if end.err != nil || !end.half {
				return end.err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
