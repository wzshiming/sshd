package sshd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// fakeChannel is an ssh.Channel reading from one buffer and writing to another.
type fakeChannel struct {
	ssh.Channel
	in     *bytes.Buffer
	out    bytes.Buffer
	writes int
	closed bool
}

func (c *fakeChannel) Read(p []byte) (int, error)  { return c.in.Read(p) }
func (c *fakeChannel) Write(p []byte) (int, error) { c.writes++; return c.out.Write(p) }
func (c *fakeChannel) Close() error                { c.closed = true; return nil }

func ipv4Packet(size int) []byte {
	p := make([]byte, size)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(size))
	for i := 20; i < size; i++ {
		p[i] = byte(i)
	}
	return p
}

func ipv6Packet(size int) []byte {
	p := make([]byte, size)
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(size-40))
	for i := 40; i < size; i++ {
		p[i] = byte(i)
	}
	return p
}

func wire(af uint32, p []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, af), p...)
}

func TestNewTunConnMode(t *testing.T) {
	if _, err := NewTunConn(&fakeChannel{}, TunModeEthernet, TunAddressAny); !errors.Is(err, ErrTunModeUnsupported) {
		t.Fatalf("ethernet: err = %v, want ErrTunModeUnsupported", err)
	}
	if _, err := NewTunConn(&fakeChannel{}, 0, TunAddressAny); !errors.Is(err, ErrTunModeUnsupported) {
		t.Fatalf("mode 0: err = %v, want ErrTunModeUnsupported", err)
	}
}

func TestTunConnWrite(t *testing.T) {
	ch := &fakeChannel{}
	conn, err := NewTunConn(ch, TunModePointToPoint, "5")
	if err != nil {
		t.Fatal(err)
	}
	if got := conn.RemoteAddr(); got.Network() != "tun" || got.String() != "5" || conn.LocalAddr() != got {
		t.Errorf("addresses = %v and %v, want tun 5 for both", conn.LocalAddr(), got)
	}
	if conn.SetDeadline(time.Now()) == nil || conn.SetReadDeadline(time.Now()) == nil || conn.SetWriteDeadline(time.Now()) == nil {
		t.Error("a deadline was accepted")
	}
	v4, v6 := ipv4Packet(100), ipv6Packet(TunMaxPacket)
	for _, p := range [][]byte{v4, v6} {
		if n, err := conn.Write(p); err != nil || n != len(p) {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	if ch.writes != 2 {
		t.Errorf("channel saw %d writes, want one per packet", ch.writes)
	}
	want := append(wire(2, v4), wire(24, v6)...)
	if !bytes.Equal(ch.out.Bytes(), want) {
		t.Errorf("wire bytes differ from address family 2 + IPv4 packet, 24 + IPv6 packet")
	}

	short := ipv4Packet(100)[:60]
	notIP := ipv4Packet(100)
	notIP[0] = 0x15
	for name, p := range map[string][]byte{
		"empty":           nil,
		"tiny":            ipv4Packet(20)[:10],
		"length mismatch": short,
		"not IP":          notIP,
		"too large":       ipv4Packet(TunMaxPacket + 1),
	} {
		before := ch.out.Len()
		if _, err := conn.Write(p); err == nil {
			t.Errorf("%s: Write succeeded", name)
		}
		if ch.out.Len() != before {
			t.Errorf("%s: Write reached the channel", name)
		}
	}

	if err := conn.Close(); err != nil || !ch.closed {
		t.Errorf("Close = %v, channel closed = %v", err, ch.closed)
	}
}

// The channel hands out the packets as one stream, here all at once.
func TestTunConnReadCutsStream(t *testing.T) {
	packets := [][]byte{ipv4Packet(20), ipv6Packet(40), ipv4Packet(1500), ipv6Packet(1280), ipv4Packet(TunMaxPacket)}
	var stream bytes.Buffer
	for _, p := range packets {
		af := uint32(2)
		if p[0]>>4 == 6 {
			af = 24
		}
		stream.Write(wire(af, p))
	}
	conn, _ := NewTunConn(&fakeChannel{in: &stream}, TunModePointToPoint, TunAddressAny)
	buf := make([]byte, TunMaxPacket)
	for i, want := range packets {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		if !bytes.Equal(buf[:n], want) {
			t.Fatalf("packet %d: got %d bytes, want the %d sent", i, n, len(want))
		}
	}
	if _, err := conn.Read(buf); err != io.EOF {
		t.Fatalf("after the last packet: err = %v, want io.EOF", err)
	}
}

func TestTunConnReadShortBuffer(t *testing.T) {
	var stream bytes.Buffer
	stream.Write(wire(2, ipv4Packet(200)))
	stream.Write(wire(2, ipv4Packet(60)))
	conn, _ := NewTunConn(&fakeChannel{in: &stream}, TunModePointToPoint, TunAddressAny)
	buf := make([]byte, 100)
	if _, err := conn.Read(buf); err != io.ErrShortBuffer {
		t.Fatalf("err = %v, want io.ErrShortBuffer", err)
	}
	n, err := conn.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], ipv4Packet(60)) {
		t.Fatalf("the packet after a dropped one: n = %d, err = %v", n, err)
	}
}

func TestTunConnReadMalformed(t *testing.T) {
	bad := ipv4Packet(60)
	bad[0] = 0x25
	var stream bytes.Buffer
	stream.Write(wire(2, bad))
	stream.Write(wire(2, ipv4Packet(60)))
	conn, _ := NewTunConn(&fakeChannel{in: &stream}, TunModePointToPoint, TunAddressAny)
	buf := make([]byte, 100)
	_, err := conn.Read(buf)
	if err == nil {
		t.Fatal("Read of a non-IP packet succeeded")
	}
	if _, again := conn.Read(buf); again != err {
		t.Fatalf("Read after a malformed packet = %v, want the same error %v", again, err)
	}

	truncated := bytes.NewBuffer(wire(2, ipv4Packet(60))[:30])
	conn, _ = NewTunConn(&fakeChannel{in: truncated}, TunModePointToPoint, TunAddressAny)
	if _, err := conn.Read(buf); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated packet: err = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestTunAddress(t *testing.T) {
	for address, unit := range map[string]uint32{"any": TunUnitAny, "0": 0, "5": 5, "2147483646": 0x7ffffffe} {
		got, err := ParseTunAddress(address)
		if err != nil || got != unit {
			t.Errorf("ParseTunAddress(%q) = %d, %v, want %d", address, got, err, unit)
		}
		if back := FormatTunAddress(unit); back != address {
			t.Errorf("FormatTunAddress(%d) = %q, want %q", unit, back, address)
		}
	}
	for _, address := range []string{"", "tun0", "-1", "2147483647", "4294967296"} {
		var addrErr *net.AddrError
		if _, err := ParseTunAddress(address); !errors.As(err, &addrErr) {
			t.Errorf("ParseTunAddress(%q) = %v, want a net.AddrError", address, err)
		}
	}
}
