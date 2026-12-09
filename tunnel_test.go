package sshd_test

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/wzshiming/sshd"
	"github.com/wzshiming/sshd/internal/sshdtest"
)

// tcpPair returns the two ends of a TCP connection.
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- c
	}()
	a, err := net.DialTimeout("tcp", ln.Addr().String(), sshdtest.Timeout)
	if err != nil {
		t.Fatal(err)
	}
	b, ok := <-accepted
	if !ok {
		a.Close()
		t.Fatal("no connection was accepted")
	}
	t.Cleanup(func() {
		a.Close()
		b.Close()
	})
	deadline := time.Now().Add(sshdtest.Timeout)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	return a.(*net.TCPConn), b.(*net.TCPConn)
}

// A side that is done sending still gets the answer to what it sent.
func TestTunnelHalfClose(t *testing.T) {
	client, c1 := tcpPair(t)
	c2, remote := tcpPair(t)

	done := make(chan error, 1)
	go func() {
		done <- sshd.Tunnel(context.Background(), c1, c2, make([]byte, 1024), make([]byte, 1024))
	}()

	go func() {
		defer remote.Close()
		// Answers once the client is done sending.
		req, err := io.ReadAll(remote)
		if err != nil {
			return
		}
		remote.Write(append([]byte("re: "), req...))
	}()

	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(client)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "re: ping" {
		t.Errorf("the client read %q, want %q", got, "re: ping")
	}
	if err := sshdtest.Await(t, "the tunnel to end", func() error { return <-done }); err != nil {
		t.Errorf("Tunnel: %v", err)
	}
}

// Without a way to tell a side that the other is done sending, the tunnel
// ends with the first of them.
func TestTunnelWithoutHalfClose(t *testing.T) {
	client, c1 := net.Pipe()
	c2, remote := net.Pipe()
	defer client.Close()
	defer remote.Close()

	done := make(chan error, 1)
	go func() {
		done <- sshd.Tunnel(context.Background(), c1, c2, make([]byte, 1024), make([]byte, 1024))
	}()

	client.Close()
	if err := sshdtest.Await(t, "the tunnel to end", func() error { return <-done }); err != nil {
		t.Errorf("Tunnel: %v", err)
	}
	if _, err := remote.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("the other side read %v, want io.EOF", err)
	}
}

func TestTunnelContext(t *testing.T) {
	client, c1 := net.Pipe()
	c2, remote := net.Pipe()
	defer client.Close()
	defer remote.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- sshd.Tunnel(ctx, c1, c2, make([]byte, 1024), make([]byte, 1024))
	}()

	cancel()
	err := sshdtest.Await(t, "the tunnel to end", func() error { return <-done })
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Tunnel: %v, want context.Canceled", err)
	}
	for _, c := range []net.Conn{client, remote} {
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("a side read %v, want io.EOF", err)
		}
	}
}

func TestIsClosedConnError(t *testing.T) {
	a, b := net.Pipe()
	b.Close()
	a.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	_, acceptErr := ln.Accept()

	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"EOF", io.EOF, false},
		{"net.ErrClosed", net.ErrClosed, true},
		{"accept on a closed listener", acceptErr, true},
		{"other", errors.New("other"), false},
	} {
		if got := sshd.IsClosedConnError(tt.err); got != tt.want {
			t.Errorf("IsClosedConnError(%s) = %v, want %v", tt.name, got, tt.want)
		}
	}
}
