package tun_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/sshd"
	_ "github.com/wzshiming/sshd/tun"
	"golang.org/x/crypto/ssh"
)

// memDevice is a tunnel device in memory: the test feeds packets to send
// and receives the packets written.
type memDevice struct {
	send   chan []byte
	recv   chan []byte
	closed chan struct{}
	once   sync.Once
}

func newMemDevice() *memDevice {
	return &memDevice{send: make(chan []byte), recv: make(chan []byte, 1024), closed: make(chan struct{})}
}

func (d *memDevice) Read(p []byte) (int, error) {
	select {
	case pkt := <-d.send:
		return copy(p, pkt), nil
	case <-d.closed:
		return 0, io.EOF
	}
}

func (d *memDevice) Write(p []byte) (int, error) {
	select {
	case d.recv <- bytes.Clone(p):
		return len(p), nil
	case <-d.closed:
		return 0, io.ErrClosedPipe
	}
}

func (d *memDevice) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

type permissions func(req, args string) bool

func (p permissions) Allow(req, args string) bool { return p(req, args) }

// dial serves one connection with srv and returns a client of it.
func dial(t *testing.T, srv *sshd.Server) *ssh.Client {
	t.Helper()
	key, err := sshd.RandomHostkey()
	if err != nil {
		t.Fatal(err)
	}
	srv.ServerConfig.NoClientAuth = true
	srv.ServerConfig.AddHostKey(key)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go srv.Serve(ln)

	cli, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "u",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close() })
	return cli
}

func open(cli *ssh.Client, mode, unit uint32) (ssh.Channel, error) {
	ch, reqs, err := cli.OpenChannel(sshd.TunChannelType, ssh.Marshal(&sshd.TunChannelOpenMsg{Mode: mode, Unit: unit}))
	if err != nil {
		return nil, err
	}
	go ssh.DiscardRequests(reqs)
	return ch, nil
}

func ipv4Packet(size int) []byte {
	p := make([]byte, size)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(size))
	for i := 20; i < size; i++ {
		p[i] = byte(i + size)
	}
	return p
}

func ipv6Packet(size int) []byte {
	p := make([]byte, size)
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(size-40))
	for i := 40; i < size; i++ {
		p[i] = byte(i + size)
	}
	return p
}

func wire(af uint32, p []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, af), p...)
}

func receive(t *testing.T, dev *memDevice) []byte {
	t.Helper()
	select {
	case p := <-dev.recv:
		return p
	case <-time.After(10 * time.Second):
		t.Fatal("the device received no packet")
		return nil
	}
}

func TestTun(t *testing.T) {
	dev := newMemDevice()
	type request struct{ network, address string }
	opened := make(chan request, 1)
	srv := sshd.NewServer()
	srv.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		opened <- request{network, address}
		return sshd.TunDeviceConn(dev, address), nil
	}
	ch, err := open(dial(t, srv), sshd.TunModePointToPoint, 7)
	if err != nil {
		t.Fatal(err)
	}
	if got := <-opened; got != (request{"tun", "7"}) {
		t.Fatalf("ProxyDial got %+v, want the network tun and the address 7", got)
	}

	for _, c := range []struct {
		name string
		af   uint32
		pkt  []byte
	}{
		{"ipv4", 2, ipv4Packet(1500)},
		{"ipv6", 24, ipv6Packet(1280)},
	} {
		t.Run(c.name, func(t *testing.T) {
			// Client to device: the address family is stripped.
			if _, err := ch.Write(wire(c.af, c.pkt)); err != nil {
				t.Fatal(err)
			}
			if got := receive(t, dev); !bytes.Equal(got, c.pkt) {
				t.Fatalf("device received %d bytes, want the %d byte packet", len(got), len(c.pkt))
			}
			// Device to client: the address family is put in front.
			dev.send <- c.pkt
			got := make([]byte, 4+len(c.pkt))
			if _, err := io.ReadFull(ch, got); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, wire(c.af, c.pkt)) {
				t.Fatalf("client received something other than address family %d and the packet", c.af)
			}
		})
	}

	t.Run("many packets stay apart", func(t *testing.T) {
		var want [][]byte
		for i := range 500 {
			if i%2 == 0 {
				want = append(want, ipv4Packet(20+i*3))
			} else {
				want = append(want, ipv6Packet(40+i*3))
			}
		}
		go func() {
			for _, p := range want {
				af := uint32(2)
				if p[0]>>4 == 6 {
					af = 24
				}
				ch.Write(wire(af, p))
			}
		}()
		for i, p := range want {
			if got := receive(t, dev); !bytes.Equal(got, p) {
				t.Fatalf("packet %d: device received %d bytes, want %d", i, len(got), len(p))
			}
		}
	})

	t.Run("closing the channel closes the device", func(t *testing.T) {
		ch.Close()
		select {
		case <-dev.closed:
		case <-time.After(10 * time.Second):
			t.Fatal("the device was not closed")
		}
	})
}

func TestTunRejected(t *testing.T) {
	openErr := errors.New("no device left")
	for _, c := range []struct {
		name   string
		setup  func(*sshd.Server)
		mode   uint32
		reason ssh.RejectionReason
		opens  bool
	}{
		{
			name:   "no ProxyDial",
			setup:  func(*sshd.Server) {},
			mode:   sshd.TunModePointToPoint,
			reason: ssh.Prohibited,
		},
		{
			name: "permission denied",
			setup: func(s *sshd.Server) {
				s.UserPermissions = func(string) sshd.Permissions {
					return permissions(func(req, args string) bool {
						return !(req == "tun@openssh.com" && args == "any")
					})
				}
			},
			mode:   sshd.TunModePointToPoint,
			reason: ssh.Prohibited,
		},
		{
			name:   "ProxyDial fails",
			setup:  func(*sshd.Server) {},
			mode:   sshd.TunModePointToPoint,
			reason: ssh.ConnectionFailed,
			opens:  true,
		},
		{
			name:   "ethernet",
			setup:  func(*sshd.Server) {},
			mode:   sshd.TunModeEthernet,
			reason: ssh.ConnectionFailed,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := sshd.NewServer()
			called := false
			if c.name != "no ProxyDial" {
				srv.ProxyDial = func(context.Context, string, string) (net.Conn, error) {
					called = true
					return nil, openErr
				}
			}
			c.setup(srv)
			_, err := open(dial(t, srv), c.mode, sshd.TunUnitAny)
			var openChErr *ssh.OpenChannelError
			if !errors.As(err, &openChErr) || openChErr.Reason != c.reason {
				t.Fatalf("err = %v, want an OpenChannelError with reason %v", err, c.reason)
			}
			if called != c.opens {
				t.Errorf("ProxyDial called = %v, want %v", called, c.opens)
			}
			if c.opens && openChErr.Message != openErr.Error() {
				t.Errorf("message = %q, want %q", openChErr.Message, openErr)
			}
		})
	}
}

func TestTunPermissionArg(t *testing.T) {
	asked := make(chan string, 1)
	srv := sshd.NewServer()
	srv.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		return sshd.TunDeviceConn(newMemDevice(), address), nil
	}
	srv.UserPermissions = func(string) sshd.Permissions {
		return permissions(func(req, args string) bool {
			asked <- req + " " + args
			return true
		})
	}
	ch, err := open(dial(t, srv), sshd.TunModePointToPoint, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	if got := <-asked; got != "tun@openssh.com 3" {
		t.Fatalf("Permissions asked about %q", got)
	}
}
