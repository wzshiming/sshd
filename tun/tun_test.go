package tun_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/sshd"
	"github.com/wzshiming/sshd/tun"
	"golang.org/x/crypto/ssh"
)

// memDevice is a tunnel device in memory: the test feeds packets to send
// and receives the packets written.
type memDevice struct {
	send   chan []byte
	recv   chan []byte
	closed chan struct{}
	once   sync.Once
	// hold, if set, keeps Write waiting until it is closed.
	hold chan struct{}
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
	if d.hold != nil {
		select {
		case <-d.hold:
		case <-d.closed:
			return 0, io.ErrClosedPipe
		}
	}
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

// logs is a Logger that keeps what it is given.
type logs struct {
	mu    sync.Mutex
	lines []string
}

func (l *logs) Println(v ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintln(v...))
}

func (l *logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "")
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
	ch, reqs, err := cli.OpenChannel(tun.ChannelType, ssh.Marshal(&tun.ChannelOpenMsg{Mode: mode, Unit: unit}))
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

// frame returns an Ethernet frame of a type no one could tell the length of.
func frame(size int) []byte {
	p := make([]byte, size)
	copy(p, []byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x88, 0xb5})
	for i := 14; i < size; i++ {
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

// feed hands the device a packet to send.
func feed(t *testing.T, dev *memDevice, p []byte) {
	t.Helper()
	select {
	case dev.send <- p:
	case <-dev.closed:
		t.Fatal("the device was closed")
	case <-time.After(10 * time.Second):
		t.Fatal("the device was not read")
	}
}

func TestTun(t *testing.T) {
	dev := newMemDevice()
	type request struct{ network, address string }
	opened := make(chan request, 1)
	srv := sshd.NewServer()
	srv.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		opened <- request{network, address}
		return tun.DeviceConn(dev, network, address), nil
	}
	ch, err := open(dial(t, srv), tun.ModePointToPoint, 7)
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

// A packet one side refuses is dropped, and the tunnel goes on.
func TestTunDropsRefusedPackets(t *testing.T) {
	dev := newMemDevice()
	srv := sshd.NewServer()
	logger := &logs{}
	srv.Logger = logger
	srv.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		return tun.DeviceConn(dev, network, address), nil
	}
	ch, err := open(dial(t, srv), tun.ModePointToPoint, tun.UnitAny)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()

	t.Run("from the device", func(t *testing.T) {
		notIP := ipv4Packet(100)
		notIP[0] = 0x15
		for _, p := range [][]byte{
			ipv4Packet(20)[:10],
			ipv4Packet(100)[:60],
			notIP,
			ipv4Packet(tun.MaxPacket + 1),
		} {
			feed(t, dev, p)
		}
		want := ipv4Packet(100)
		feed(t, dev, want)
		got := make([]byte, 4+len(want))
		if _, err := io.ReadFull(ch, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, wire(2, want)) {
			t.Fatal("client received something other than the one packet the channel can carry")
		}
		if got := logger.String(); !strings.Contains(got, "drop tunnel packet:") {
			t.Errorf("logged %q, want it to tell of a dropped packet", got)
		}
	})

	// The channel splits it over two messages, and the device is the one
	// to say whether it takes a packet of that size.
	t.Run("larger than MaxPacket from the client", func(t *testing.T) {
		for _, p := range [][]byte{ipv4Packet(tun.MaxPacket + 1), ipv4Packet(100)} {
			if _, err := ch.Write(wire(2, p)); err != nil {
				t.Fatal(err)
			}
			if got := receive(t, dev); !bytes.Equal(got, p) {
				t.Fatalf("device received %d bytes, want the %d byte packet", len(got), len(p))
			}
		}
	})
}

func TestTunRejected(t *testing.T) {
	openErr := errors.New("no device left")
	open := func(mode, unit uint32) []byte {
		return ssh.Marshal(&tun.ChannelOpenMsg{Mode: mode, Unit: unit})
	}
	for _, c := range []struct {
		name   string
		setup  func(*sshd.Server)
		open   []byte
		reason ssh.RejectionReason
		opens  bool
		logged string
	}{
		{
			name:   "no ProxyDial",
			setup:  func(*sshd.Server) {},
			open:   open(tun.ModePointToPoint, tun.UnitAny),
			reason: ssh.Prohibited,
			logged: "no ProxyDial",
		},
		{
			name: "permission denied",
			setup: func(s *sshd.Server) {
				s.UserPermissions = func(string) sshd.Permissions {
					return permissions(func(req, args string) bool {
						return !(req == "tun@openssh.com" && args == "tun:any")
					})
				}
			},
			open:   open(tun.ModePointToPoint, tun.UnitAny),
			reason: ssh.Prohibited,
			logged: "prohibited",
		},
		{
			name:   "ProxyDial fails",
			setup:  func(*sshd.Server) {},
			open:   open(tun.ModePointToPoint, tun.UnitAny),
			reason: ssh.ConnectionFailed,
			opens:  true,
		},
		{
			name:   "unknown mode",
			setup:  func(*sshd.Server) {},
			open:   open(3, tun.UnitAny),
			reason: ssh.ConnectionFailed,
			logged: "unsupported tunnel mode",
		},
		{
			// SSH_TUNID_ERR, which OpenSSH keeps to itself.
			name:   "the unit below any",
			setup:  func(*sshd.Server) {},
			open:   open(tun.ModePointToPoint, tun.UnitAny-1),
			reason: ssh.ConnectionFailed,
			logged: "invalid tunnel unit: 2147483646",
		},
		{
			name:   "a unit above any",
			setup:  func(*sshd.Server) {},
			open:   open(tun.ModeEthernet, 0xffffffff),
			reason: ssh.ConnectionFailed,
			logged: "invalid tunnel unit: 4294967295",
		},
		{
			name:   "no message",
			setup:  func(*sshd.Server) {},
			open:   []byte{0, 0, 0, 1},
			reason: ssh.ResourceShortage,
			logged: "unable to setup tunnel",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := sshd.NewServer()
			logger := &logs{}
			srv.Logger = logger
			called := false
			if c.name != "no ProxyDial" {
				srv.ProxyDial = func(context.Context, string, string) (net.Conn, error) {
					called = true
					return nil, openErr
				}
			}
			c.setup(srv)
			_, _, err := dial(t, srv).OpenChannel(tun.ChannelType, c.open)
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
			if got := logger.String(); !strings.Contains(got, c.logged) || c.name == "no ProxyDial" && strings.Contains(got, "prohibited") {
				t.Errorf("logged %q, want it to tell %q", got, c.logged)
			}
		})
	}
}

func TestTunPermissionArg(t *testing.T) {
	for _, c := range []struct {
		name string
		mode uint32
		want string
	}{
		{"point-to-point", tun.ModePointToPoint, "tun@openssh.com tun:3"},
		{"ethernet", tun.ModeEthernet, "tun@openssh.com tap:3"},
	} {
		t.Run(c.name, func(t *testing.T) {
			asked := make(chan string, 1)
			srv := sshd.NewServer()
			srv.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
				return tun.DeviceConn(newMemDevice(), network, address), nil
			}
			srv.UserPermissions = func(string) sshd.Permissions {
				return permissions(func(req, args string) bool {
					asked <- req + " " + args
					return true
				})
			}
			ch, err := open(dial(t, srv), c.mode, 3)
			if err != nil {
				t.Fatal(err)
			}
			defer ch.Close()
			if got := <-asked; got != c.want {
				t.Fatalf("Permissions asked about %q, want %q", got, c.want)
			}
		})
	}
}

func TestTunEthernet(t *testing.T) {
	dev := newMemDevice()
	type request struct{ network, address string }
	opened := make(chan request, 1)
	srv := sshd.NewServer()
	srv.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		opened <- request{network, address}
		return tun.DeviceConn(dev, network, address), nil
	}
	ch, err := open(dial(t, srv), tun.ModeEthernet, 7)
	if err != nil {
		t.Fatal(err)
	}
	if got := <-opened; got != (request{"tap", "7"}) {
		t.Fatalf("ProxyDial got %+v, want the network tap and the address 7", got)
	}

	t.Run("a frame is a message, with nothing in front", func(t *testing.T) {
		want := frame(1514)
		if _, err := ch.Write(want); err != nil {
			t.Fatal(err)
		}
		if got := receive(t, dev); !bytes.Equal(got, want) {
			t.Fatalf("device received %d bytes, want the %d byte frame", len(got), len(want))
		}
		feed(t, dev, want)
		got := make([]byte, len(want))
		if _, err := io.ReadFull(ch, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("client received something other than the frame")
		}
	})

	t.Run("less than a header from the client is dropped", func(t *testing.T) {
		want := frame(60)
		for _, p := range [][]byte{want[:13], want} {
			if _, err := ch.Write(p); err != nil {
				t.Fatal(err)
			}
		}
		if got := receive(t, dev); !bytes.Equal(got, want) {
			t.Fatalf("device received %d bytes, want the %d byte frame", len(got), len(want))
		}
	})

	t.Run("what the channel refuses from the device is dropped", func(t *testing.T) {
		want := frame(60)
		for _, p := range [][]byte{want[:13], frame(tun.MaxFrame + 1), want} {
			feed(t, dev, p)
		}
		got := make([]byte, len(want))
		if _, err := io.ReadFull(ch, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("client received something other than the one frame the channel can carry")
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

// Frames that queue up in the channel reach the device one by one, although
// the channel would return them in one piece and there is nothing in them by
// which that could be cut.
func TestTunEthernetFramesStayApart(t *testing.T) {
	dev := newMemDevice()
	dev.hold = make(chan struct{})
	srv := sshd.NewServer()
	srv.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		return tun.DeviceConn(dev, network, address), nil
	}
	ch, err := open(dial(t, srv), tun.ModeEthernet, tun.UnitAny)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()

	var want [][]byte
	for i := range 300 {
		want = append(want, frame(14+i*5))
	}
	for _, f := range want {
		if _, err := ch.Write(f); err != nil {
			t.Fatal(err)
		}
	}
	// The device holds the first of them: the others queue up behind it.
	time.Sleep(200 * time.Millisecond)
	close(dev.hold)
	for i, f := range want {
		if got := receive(t, dev); !bytes.Equal(got, f) {
			t.Fatalf("frame %d: device received %d bytes, want %d", i, len(got), len(f))
		}
	}
}

// The connection a client makes of its channel.
func TestTunEthernetConn(t *testing.T) {
	dev := newMemDevice()
	srv := sshd.NewServer()
	srv.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		return tun.DeviceConn(dev, network, address), nil
	}
	ch, err := open(dial(t, srv), tun.ModeEthernet, 5)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tun.NewConn(ch, tun.ModeEthernet, "5")
	if err != nil {
		t.Fatal(err)
	}
	if got := conn.RemoteAddr(); got.Network() != "tap" || got.String() != "5" || conn.LocalAddr() != got {
		t.Errorf("addresses = %v and %v, want tap 5 for both", conn.LocalAddr(), got)
	}

	t.Run("write", func(t *testing.T) {
		for name, p := range map[string][]byte{
			"empty":     nil,
			"too short": frame(60)[:13],
			"too large": frame(tun.MaxFrame + 1),
		} {
			if _, err := conn.Write(p); err == nil {
				t.Errorf("%s: Write succeeded", name)
			}
		}
		for _, want := range [][]byte{frame(14), frame(tun.MaxFrame)} {
			if n, err := conn.Write(want); err != nil || n != len(want) {
				t.Fatalf("Write = %d, %v", n, err)
			}
			if got := receive(t, dev); !bytes.Equal(got, want) {
				t.Fatalf("device received %d bytes, want the %d byte frame", len(got), len(want))
			}
		}
	})

	t.Run("one frame per read", func(t *testing.T) {
		want := [][]byte{frame(60), frame(1514), frame(14), frame(tun.MaxFrame), frame(61)}
		for _, f := range want {
			feed(t, dev, f)
		}
		time.Sleep(200 * time.Millisecond) // let them queue up
		buf := make([]byte, tun.MaxFrame)
		for i, f := range want {
			n, err := conn.Read(buf)
			if err != nil {
				t.Fatalf("frame %d: %v", i, err)
			}
			if !bytes.Equal(buf[:n], f) {
				t.Fatalf("frame %d: got %d bytes, want the %d sent", i, n, len(f))
			}
		}
	})

	t.Run("a frame larger than the buffer is dropped", func(t *testing.T) {
		feed(t, dev, frame(200))
		feed(t, dev, frame(60))
		buf := make([]byte, 100)
		if _, err := conn.Read(buf); err != io.ErrShortBuffer {
			t.Fatalf("err = %v, want io.ErrShortBuffer", err)
		}
		n, err := conn.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], frame(60)) {
			t.Fatalf("the frame after a dropped one: n = %d, err = %v", n, err)
		}
	})

	t.Run("close", func(t *testing.T) {
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Read(make([]byte, tun.MaxFrame)); err != io.EOF {
			t.Fatalf("Read after Close: err = %v, want io.EOF", err)
		}
	})
}

// channelPair returns the two ends of a tunnel channel between a client and
// a server of golang.org/x/crypto/ssh, without the handler of this package.
func channelPair(t *testing.T) (client, server ssh.Channel) {
	t.Helper()
	key, err := sshd.RandomHostkey()
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(key)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan ssh.Channel, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, chans, reqs, err := ssh.NewServerConn(c, config)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for newChan := range chans {
			ch, reqs, err := newChan.Accept()
			if err != nil {
				return
			}
			go ssh.DiscardRequests(reqs)
			accepted <- ch
		}
	}()

	cli, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "u",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close() })
	client, reqs, err := cli.OpenChannel(tun.ChannelType, nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	return client, <-accepted
}

// messages returns a connection that reads a channel one message at a time,
// whatever is in them: the one of an Ethernet tunnel.
func messages(t *testing.T, ch ssh.Channel) net.Conn {
	t.Helper()
	conn, err := tun.NewConn(ch, tun.ModeEthernet, tun.AddressAny)
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// more than the window of a channel, 2MiB, holds.
const overWindow = 2500

// A packet travels in one message also when the window of the peer has less
// room than the packet: the peer, if it is OpenSSH, does not put the pieces
// of a packet together again.
func TestConnKeepsPacketsWhole(t *testing.T) {
	for _, c := range []struct {
		name   string
		mode   uint32
		packet []byte
		wire   []byte
	}{
		{"point-to-point", tun.ModePointToPoint, ipv4Packet(1400), wire(2, ipv4Packet(1400))},
		{"ethernet", tun.ModeEthernet, frame(1400), frame(1400)},
	} {
		t.Run(c.name, func(t *testing.T) {
			client, server := channelPair(t)
			conn, err := tun.NewConn(client, c.mode, tun.AddressAny)
			if err != nil {
				t.Fatal(err)
			}
			wrote := make(chan error, 1)
			go func() {
				for range overWindow {
					if _, err := conn.Write(c.packet); err != nil {
						wrote <- err
						return
					}
				}
				wrote <- nil
			}()
			// No one reads: the window fills up, and the writer waits.
			time.Sleep(300 * time.Millisecond)

			from := messages(t, server)
			buf := make([]byte, 64*1024)
			for i := range overWindow {
				n, err := from.Read(buf)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(buf[:n], c.wire) {
					t.Fatalf("message %d is of %d bytes, want the packet in %d", i, n, len(c.wire))
				}
			}
			if err := <-wrote; err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The same through the handler, with a device that is slow to take what the
// client sends, and a client that is slow to read what the device sends.
func TestTunFullWindow(t *testing.T) {
	for _, c := range []struct {
		name   string
		mode   uint32
		packet []byte
		wire   []byte
	}{
		{"point-to-point", tun.ModePointToPoint, ipv4Packet(1400), wire(2, ipv4Packet(1400))},
		{"ethernet", tun.ModeEthernet, frame(1400), frame(1400)},
	} {
		t.Run(c.name, func(t *testing.T) {
			dev := newMemDevice()
			dev.hold = make(chan struct{})
			srv := sshd.NewServer()
			srv.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
				return tun.DeviceConn(dev, network, address), nil
			}
			ch, err := open(dial(t, srv), c.mode, tun.UnitAny)
			if err != nil {
				t.Fatal(err)
			}
			defer ch.Close()

			t.Run("to a slow device", func(t *testing.T) {
				conn, err := tun.NewConn(ch, c.mode, tun.AddressAny)
				if err != nil {
					t.Fatal(err)
				}
				go func() {
					for range overWindow {
						if _, err := conn.Write(c.packet); err != nil {
							return
						}
					}
				}()
				time.Sleep(300 * time.Millisecond)
				close(dev.hold)
				for i := range overWindow {
					if got := receive(t, dev); !bytes.Equal(got, c.packet) {
						t.Fatalf("packet %d: device received %d bytes, want %d", i, len(got), len(c.packet))
					}
				}
			})

			t.Run("to a slow client", func(t *testing.T) {
				go func() {
					for range overWindow {
						select {
						case dev.send <- c.packet:
						case <-dev.closed:
							return
						}
					}
				}()
				time.Sleep(300 * time.Millisecond)
				from := messages(t, ch)
				buf := make([]byte, 64*1024)
				for i := range overWindow {
					n, err := from.Read(buf)
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(buf[:n], c.wire) {
						t.Fatalf("message %d is of %d bytes, want the packet in %d", i, n, len(c.wire))
					}
				}
			})
		})
	}
}
