package sshd_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/wzshiming/sshd"
	_ "github.com/wzshiming/sshd/directtcp"
	"github.com/wzshiming/sshd/internal/sshdtest"
)

type connKey struct{}

// The dials for a connection get the context ConnContext made for it.
func TestConnContext(t *testing.T) {
	conns, dialled := make(chan net.Conn, 1), make(chan any, 1)
	server := sshd.NewServer()
	server.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		conns <- conn
		return context.WithValue(ctx, connKey{}, conn)
	}
	server.ProxyDial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		dialled <- ctx.Value(connKey{})
		return nil, errors.New("refused by test")
	}
	for range 2 {
		cli := sshdtest.Dial(t, server)
		conn := <-conns
		if _, err := cli.Dial("tcp", "192.0.2.1:80"); err == nil {
			t.Fatal("the dial succeeded")
		}
		select {
		case got := <-dialled:
			if got != any(conn) {
				t.Errorf("dialled for %v, want %v", got, conn)
			}
		case <-time.After(sshdtest.Timeout):
			t.Fatal("nothing was dialled")
		}
	}
}

// A nil context of ConnContext is as if there were no ConnContext.
func TestConnContextNil(t *testing.T) {
	dialled := make(chan any, 1)
	server := sshd.NewServer()
	server.Context = context.WithValue(context.Background(), connKey{}, "server")
	server.ConnContext = func(context.Context, net.Conn) context.Context { return nil }
	server.ProxyDial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		dialled <- ctx.Value(connKey{})
		return nil, errors.New("refused by test")
	}
	if _, err := sshdtest.Dial(t, server).Dial("tcp", "192.0.2.1:80"); err == nil {
		t.Fatal("the dial succeeded")
	}
	if got := <-dialled; got != "server" {
		t.Errorf("dialled with the context of %v, want that of the server", got)
	}
}
