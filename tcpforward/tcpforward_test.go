package tcpforward_test

import (
	"context"
	"io"
	"net"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/wzshiming/sshd"
	"github.com/wzshiming/sshd/internal/sshdtest"
	_ "github.com/wzshiming/sshd/tcpforward"
	"golang.org/x/crypto/ssh"
)

// echo serves ln by sending back what each connection sends.
func echo(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			io.Copy(c, c)
		}()
	}
}

func dial(t *testing.T, host string, port int) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), sshdtest.Timeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(sshdtest.Timeout))
	return conn
}

func roundTrip(t *testing.T, conn net.Conn) {
	t.Helper()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("no echo through the forward: %v", err)
	}
	if string(buf) != "ping" {
		t.Errorf("read %q, want %q", buf, "ping")
	}
}

// free reports whether the port can be listened on.
func free(port int) bool {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

// A forward is found again by the client under the address it asked for,
// whatever that was.
func TestTCPForward(t *testing.T) {
	for _, tt := range []struct {
		// host is asked to be listened on, and reach is where that is.
		host, reach string
	}{
		{"127.0.0.1", "127.0.0.1"},
		{"localhost", "127.0.0.1"},
		{"0.0.0.0", "127.0.0.1"},
		{"", "127.0.0.1"},
		{"::1", "::1"},
	} {
		t.Run(tt.host, func(t *testing.T) {
			if tt.reach == "::1" {
				ln, err := net.Listen("tcp", "[::1]:0")
				if err != nil {
					t.Skipf("no IPv6: %v", err)
				}
				ln.Close()
			}
			cli := sshdtest.Dial(t, sshd.NewServer())
			ln, err := cli.Listen("tcp", net.JoinHostPort(tt.host, "0"))
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go echo(ln)

			port := ln.Addr().(*net.TCPAddr).Port
			if port == 0 {
				t.Fatal("the server did not tell the port it listens on")
			}
			// More than one connection: the forward outlives the first.
			for range 3 {
				roundTrip(t, dial(t, tt.reach, port))
			}
		})
	}
}

// The address is listened on as the net package takes it, an IPv6 one too.
func TestTCPForwardListenAddress(t *testing.T) {
	listened := make(chan string, 1)
	srv := sshd.NewServer()
	srv.ProxyListen = func(ctx context.Context, network, address string) (net.Listener, error) {
		listened <- network + " " + address
		return net.Listen("tcp", "127.0.0.1:0")
	}
	cli := sshdtest.Dial(t, srv)
	ln, err := cli.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go echo(ln)

	if got, want := <-listened, "tcp [::1]:0"; got != want {
		t.Errorf("listened on %q, want %q", got, want)
	}
	roundTrip(t, dial(t, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port))
}

func TestTCPForwardCancel(t *testing.T) {
	cli := sshdtest.Dial(t, sshd.NewServer())
	ln, err := cli.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if free(port) {
		t.Fatal("the server does not listen on the port it told")
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	sshdtest.Eventually(t, "the port to be released", func() bool { return free(port) })
}

// A client that goes without cancelling its forwards leaves none behind.
func TestTCPForwardEndsWithConnection(t *testing.T) {
	cli := sshdtest.Dial(t, sshd.NewServer())
	ln, err := cli.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port

	cli.Close()
	sshdtest.Eventually(t, "the port to be released", func() bool { return free(port) })
}

// notifyListener hands out the connections it accepts.
type notifyListener struct {
	net.Listener
	accepted chan<- *sshdtest.Closing
}

func (l notifyListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	closing := sshdtest.NotifyClose(conn)
	l.accepted <- closing
	return closing, nil
}

// A client that closes a forwarded channel leaves no connection behind, even
// from a peer that is not done sending, once what it sent is passed on.
func TestTCPForwardEndsWithChannel(t *testing.T) {
	accepted := make(chan *sshdtest.Closing, 1)
	srv := sshd.NewServer()
	srv.ProxyListen = func(ctx context.Context, network, address string) (net.Listener, error) {
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return notifyListener{ln, accepted}, nil
	}
	cli := sshdtest.Dial(t, srv)
	ln, err := cli.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		conn.Write([]byte("ping"))
		conn.Close()
	}()

	// The peer reads what the client sent, and sends nothing.
	conn := dial(t, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "ping" {
		t.Fatalf("the peer read %q, %v, want %q", got, err, "ping")
	}
	closing := sshdtest.Await(t, "the connection to be accepted", func() *sshdtest.Closing { return <-accepted })
	sshdtest.Await(t, "the connection to be closed", func() struct{} {
		<-closing.Closed()
		return struct{}{}
	})
}

// A connection the client refuses is closed, and the forward goes on.
func TestTCPForwardRefusedChannel(t *testing.T) {
	conn, chans, reqs := sshdtest.DialConn(t, sshd.NewServer())
	go ssh.DiscardRequests(reqs)

	ok, resp, err := conn.SendRequest("tcpip-forward", true, ssh.Marshal(sshd.ForwardMsg{LAddr: "127.0.0.1"}))
	if err != nil || !ok {
		t.Fatalf("tcpip-forward: %v, %v", ok, err)
	}
	var listening sshd.ForwardResponseMsg
	if err := ssh.Unmarshal(resp, &listening); err != nil {
		t.Fatal(err)
	}

	// The client refuses the first connection and echoes the second.
	payloads := make(chan []byte, 2)
	go func() {
		refused := false
		for newChan := range chans {
			payloads <- newChan.ExtraData()
			if !refused {
				refused = true
				newChan.Reject(ssh.ConnectionFailed, "refused")
				continue
			}
			ch, reqs, err := newChan.Accept()
			if err != nil {
				return
			}
			go ssh.DiscardRequests(reqs)
			go func() {
				defer ch.Close()
				io.Copy(ch, ch)
			}()
		}
	}()

	first := dial(t, "127.0.0.1", int(listening.Port))
	if _, err := first.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("the refused connection read %v, want io.EOF", err)
	}

	second := dial(t, "127.0.0.1", int(listening.Port))
	roundTrip(t, second)

	// Both were announced as connections to what the client asked for.
	origin := second.LocalAddr().(*net.TCPAddr)
	want := sshd.ForwardedTCPPayload{
		Addr:       "127.0.0.1",
		Port:       listening.Port,
		OriginAddr: origin.IP.String(),
		OriginPort: uint32(origin.Port),
	}
	<-payloads
	var got sshd.ForwardedTCPPayload
	if err := ssh.Unmarshal(<-payloads, &got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("the connection was announced as %+v, want %+v", got, want)
	}
}

func TestTCPForwardProhibited(t *testing.T) {
	asked := &sshdtest.Asked{}
	srv := sshd.NewServer()
	srv.UserPermissions = asked.For
	cli := sshdtest.Dial(t, srv)

	if ln, err := cli.Listen("tcp", "127.0.0.1:0"); err == nil {
		ln.Close()
		t.Fatal("a prohibited forward was set up")
	}
	if got, want := asked.List(), []string{"tcpip-forward 127.0.0.1:0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("permissions were asked %q, want %q", got, want)
	}
}

// A forward with GatewayPorts no is listened on the loopback, whatever the
// client asks for.
func TestTCPForwardGatewayPortsLoopback(t *testing.T) {
	listened := make(chan string, 1)
	srv := sshd.NewServer()
	srv.GatewayPorts = sshd.GatewayPortsLoopback
	srv.ProxyListen = func(ctx context.Context, network, address string) (net.Listener, error) {
		listened <- address
		return net.Listen(network, address)
	}
	cli := sshdtest.Dial(t, srv)
	ln, err := cli.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go echo(ln)

	if got, want := <-listened, "127.0.0.1:0"; got != want {
		t.Errorf("listened on %q, want %q", got, want)
	}
	roundTrip(t, dial(t, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port))
}

func TestTCPForwardMaxForwards(t *testing.T) {
	srv := sshd.NewServer()
	srv.MaxForwards = 1
	cli := sshdtest.Dial(t, srv)
	ln, err := cli.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if other, err := cli.Listen("tcp", "127.0.0.1:0"); err == nil {
		other.Close()
		t.Fatal("a forward beyond MaxForwards was listened on")
	}

	// A canceled one makes room for another at once.
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	ln, err = cli.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no room after a cancel: %v", err)
	}
	ln.Close()
}

type forwardMsg struct {
	Addr string
	Port uint32
}

// Two forwards of one port on different addresses are apart: canceling one
// leaves the other.
func TestTCPForwardSamePortOtherAddress(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skip("127.0.0.2 cannot be listened on:", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	cli := sshdtest.Dial(t, sshd.NewServer())
	for _, addr := range []string{"127.0.0.1", "127.0.0.2"} {
		ok, _, err := cli.SendRequest("tcpip-forward", true, ssh.Marshal(forwardMsg{addr, uint32(port)}))
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Fatalf("forward of %s:%d refused", addr, port)
		}
	}
	ok, _, err := cli.SendRequest("cancel-tcpip-forward", true, ssh.Marshal(forwardMsg{"127.0.0.1", uint32(port)}))
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("cancel refused")
	}
	sshdtest.Eventually(t, "127.0.0.1 to be released", func() bool { return free(port) })
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.2", strconv.Itoa(port)), sshdtest.Timeout)
	if err != nil {
		t.Fatalf("the forward of 127.0.0.2 ended with the other: %v", err)
	}
	conn.Close()
}

// A port the connection forwards already is refused, and the forward it has
// goes on.
func TestTCPForwardAgain(t *testing.T) {
	cli := sshdtest.Dial(t, sshd.NewServer())
	ln, err := cli.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go echo(ln)
	port := ln.Addr().(*net.TCPAddr).Port
	ok, _, err := cli.SendRequest("tcpip-forward", true, ssh.Marshal(forwardMsg{"127.0.0.1", uint32(port)}))
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("a port forwarded already was forwarded again")
	}
	roundTrip(t, dial(t, "127.0.0.1", port))
}

// Canceling a forward the connection does not have fails.
func TestTCPForwardCancelUnknown(t *testing.T) {
	cli := sshdtest.Dial(t, sshd.NewServer())
	ok, _, err := cli.SendRequest("cancel-tcpip-forward", true, ssh.Marshal(forwardMsg{"127.0.0.1", 1}))
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("canceling no forward succeeded")
	}
}
