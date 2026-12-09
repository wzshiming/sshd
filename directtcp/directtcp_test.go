package directtcp_test

import (
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"testing"

	"github.com/wzshiming/sshd"
	_ "github.com/wzshiming/sshd/directtcp"
	"github.com/wzshiming/sshd/internal/sshdtest"
	"golang.org/x/crypto/ssh"
)

// serve accepts the connections of a listener of its own on addr, hands
// each to handle and closes it after. It returns the address listened on.
func serve(t *testing.T, addr string, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("unable to listen on %s: %v", addr, err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handle(c)
			}()
		}
	}()
	return ln.Addr().String()
}

func echo(c net.Conn) { io.Copy(c, c) }

func roundTrip(t *testing.T, conn net.Conn) {
	t.Helper()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	err := sshdtest.Await(t, "the echo", func() error {
		_, err := io.ReadFull(conn, buf)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Errorf("read %q, want %q", buf, "ping")
	}
}

func TestDirectTCP(t *testing.T) {
	for _, listen := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(listen, func(t *testing.T) {
			addr := serve(t, listen, echo)
			cli := sshdtest.Dial(t, sshd.NewServer())
			conn, err := cli.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			roundTrip(t, conn)
		})
	}
}

// The address is dialed as the net package takes it, an IPv6 one too.
func TestDirectTCPDialAddress(t *testing.T) {
	addr := serve(t, "127.0.0.1:0", echo)
	dialed := make(chan string, 1)
	srv := sshd.NewServer()
	srv.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed <- network + " " + address
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", addr)
	}
	cli := sshdtest.Dial(t, srv)
	conn, err := cli.Dial("tcp", "[2001:db8::1]:80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	roundTrip(t, conn)
	if got, want := <-dialed, "tcp [2001:db8::1]:80"; got != want {
		t.Errorf("dialed %q, want %q", got, want)
	}
}

// A client that is done sending still gets the answer to what it sent.
func TestDirectTCPHalfClose(t *testing.T) {
	addr := serve(t, "127.0.0.1:0", func(c net.Conn) {
		req, err := io.ReadAll(c)
		if err != nil {
			return
		}
		c.Write(append([]byte("re: "), req...))
	})
	cli := sshdtest.Dial(t, sshd.NewServer())
	conn, err := cli.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var got []byte
	err = sshdtest.Await(t, "the answer", func() (err error) {
		got, err = io.ReadAll(conn)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "re: ping" {
		t.Errorf("read %q, want %q", got, "re: ping")
	}
}

// A client that closes its channel leaves no connection to the target
// behind, even to one that is not done sending, once what it sent is passed
// on.
func TestDirectTCPEndsWithChannel(t *testing.T) {
	received := make(chan string, 1)
	hold := make(chan struct{})
	addr := serve(t, "127.0.0.1:0", func(c net.Conn) {
		got, _ := io.ReadAll(c)
		received <- string(got)
		// Never done sending.
		<-hold
	})
	t.Cleanup(func() { close(hold) })

	outbound := make(chan *sshdtest.Closing, 1)
	srv := sshd.NewServer()
	srv.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		var dialer net.Dialer
		conn, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		closing := sshdtest.NotifyClose(conn)
		outbound <- closing
		return closing, nil
	}
	cli := sshdtest.Dial(t, srv)
	conn, err := cli.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}

	if got := sshdtest.Await(t, "what the client sent", func() string { return <-received }); got != "ping" {
		t.Errorf("the target received %q, want %q", got, "ping")
	}
	closing := <-outbound
	sshdtest.Await(t, "the connection to the target to be closed", func() struct{} {
		<-closing.Closed()
		return struct{}{}
	})
}

func TestDirectTCPProhibited(t *testing.T) {
	addr := serve(t, "127.0.0.1:0", echo)
	asked := &sshdtest.Asked{}
	srv := sshd.NewServer()
	srv.UserPermissions = asked.For
	cli := sshdtest.Dial(t, srv)

	_, err := cli.Dial("tcp", addr)
	var open *ssh.OpenChannelError
	if !errors.As(err, &open) || open.Reason != ssh.Prohibited {
		t.Fatalf("Dial: %v, want a Prohibited rejection", err)
	}
	if got, want := asked.List(), []string{"direct-tcpip " + addr}; !reflect.DeepEqual(got, want) {
		t.Errorf("permissions were asked %q, want %q", got, want)
	}
}

func TestDirectTCPDialFailure(t *testing.T) {
	// An address nothing listens on.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	cli := sshdtest.Dial(t, sshd.NewServer())
	_, err = cli.Dial("tcp", addr)
	var open *ssh.OpenChannelError
	if !errors.As(err, &open) || open.Reason != ssh.ConnectionFailed {
		t.Fatalf("Dial: %v, want a ConnectionFailed rejection", err)
	}
}
