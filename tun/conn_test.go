package tun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"slices"
	"sync"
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
	// A channel that is not of golang.org/x/crypto/ssh, and so has no
	// boundaries of its messages to go by.
	if _, err := NewConn(&fakeChannel{}, ModeEthernet, AddressAny); !errors.Is(err, ErrModeUnsupported) {
		t.Fatalf("ethernet: err = %v, want ErrModeUnsupported", err)
	}
	if _, err := NewConn(&fakeChannel{}, 0, AddressAny); !errors.Is(err, ErrModeUnsupported) {
		t.Fatalf("mode 0: err = %v, want ErrModeUnsupported", err)
	}
}

func TestTunConnWrite(t *testing.T) {
	ch := &fakeChannel{}
	conn, err := NewConn(ch, ModePointToPoint, "5")
	if err != nil {
		t.Fatal(err)
	}
	if got := conn.RemoteAddr(); got.Network() != "tun" || got.String() != "5" || conn.LocalAddr() != got {
		t.Errorf("addresses = %v and %v, want tun 5 for both", conn.LocalAddr(), got)
	}
	if conn.SetDeadline(time.Now()) == nil || conn.SetReadDeadline(time.Now()) == nil || conn.SetWriteDeadline(time.Now()) == nil {
		t.Error("a deadline was accepted")
	}
	v4, v6 := ipv4Packet(100), ipv6Packet(MaxPacket)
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
		"too large":       ipv4Packet(MaxPacket + 1),
	} {
		before := ch.out.Len()
		var refused *packetError
		if _, err := conn.Write(p); !errors.As(err, &refused) {
			t.Errorf("%s: Write = %v, want a packetError", name, err)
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
	packets := [][]byte{ipv4Packet(20), ipv6Packet(40), ipv4Packet(1500), ipv6Packet(1280), ipv4Packet(MaxPacket)}
	var stream bytes.Buffer
	for _, p := range packets {
		af := uint32(2)
		if p[0]>>4 == 6 {
			af = 24
		}
		stream.Write(wire(af, p))
	}
	conn, _ := NewConn(&fakeChannel{in: &stream}, ModePointToPoint, AddressAny)
	buf := make([]byte, MaxPacket)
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
	conn, _ := NewConn(&fakeChannel{in: &stream}, ModePointToPoint, AddressAny)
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
	conn, _ := NewConn(&fakeChannel{in: &stream}, ModePointToPoint, AddressAny)
	buf := make([]byte, 100)
	_, err := conn.Read(buf)
	if err == nil {
		t.Fatal("Read of a non-IP packet succeeded")
	}
	if _, again := conn.Read(buf); again != err {
		t.Fatalf("Read after a malformed packet = %v, want the same error %v", again, err)
	}

	truncated := bytes.NewBuffer(wire(2, ipv4Packet(60))[:30])
	conn, _ = NewConn(&fakeChannel{in: truncated}, ModePointToPoint, AddressAny)
	if _, err := conn.Read(buf); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated packet: err = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestLookIntoOtherChannels(t *testing.T) {
	cond := sync.NewCond(new(sync.Mutex))
	list := &chanBuffer{Cond: cond, head: &chanElement{}}
	list.tail = list.head
	type channel struct {
		maxRemotePayload uint32
		remoteWin        chanWindow
		pending          *chanBuffer
	}
	if look(&channel{remoteWin: chanWindow{Cond: cond}, pending: list}) == nil {
		t.Fatal("a channel that keeps all there is to look at was not looked into")
	}

	for name, ch := range map[string]any{
		"nil":               nil,
		"no pointer":        channel{remoteWin: chanWindow{Cond: cond}, pending: list},
		"another type":      &fakeChannel{},
		"a nil pointer":     (*channel)(nil),
		"a list not set":    &channel{remoteWin: chanWindow{Cond: cond}},
		"a window not set":  &channel{pending: list},
		"a list not set up": &channel{remoteWin: chanWindow{Cond: cond}, pending: &chanBuffer{}},
		"another list": &struct {
			maxRemotePayload uint32
			remoteWin        chanWindow
			pending          *bytes.Buffer
		}{remoteWin: chanWindow{Cond: cond}, pending: &bytes.Buffer{}},
		"another window": &struct {
			maxRemotePayload uint32
			remoteWin        uint32
			pending          *chanBuffer
		}{pending: list},
		"no window": &struct {
			maxRemotePayload uint32
			pending          *chanBuffer
		}{pending: list},
		"another limit": &struct {
			maxRemotePayload int
			remoteWin        chanWindow
			pending          *chanBuffer
		}{remoteWin: chanWindow{Cond: cond}, pending: list},
	} {
		if look(ch) != nil {
			t.Errorf("%s: was looked into", name)
		}
	}
}

// What a packet waits for, and what it does not wait for.
func TestFit(t *testing.T) {
	window := &chanWindow{Cond: sync.NewCond(new(sync.Mutex)), win: 1000}
	in := &inside{window: window, maxMessage: 2000}
	add := func(n uint32) {
		window.L.Lock()
		window.win += n
		window.Broadcast()
		window.L.Unlock()
	}
	fits := func(n int) chan error {
		done := make(chan error, 1)
		go func() { done <- in.fit(n) }()
		return done
	}
	waits := func(t *testing.T, done chan error) {
		t.Helper()
		select {
		case err := <-done:
			t.Fatalf("did not wait: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
	}
	ends := func(t *testing.T, done chan error) error {
		t.Helper()
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("still waiting")
			return nil
		}
	}

	if err := ends(t, fits(1000)); err != nil {
		t.Fatalf("what the window has room for: %v", err)
	}
	if err := ends(t, fits(2001)); err == nil {
		t.Fatal("more than the peer takes in a message was not refused")
	}
	if err := ends(t, fits(1001)); err == nil {
		t.Fatal("more than the window ever had room for was not refused")
	}

	// As after a Write of 900 bytes: the window had room for more before.
	window.win = 100
	done := fits(1000)
	waits(t, done)
	add(500)
	waits(t, done)
	add(400)
	if err := ends(t, done); err != nil {
		t.Fatalf("after the peer made room: %v", err)
	}

	// The peer may widen its window.
	add(1000)
	if err := ends(t, fits(2000)); err != nil {
		t.Fatalf("after the peer widened its window: %v", err)
	}

	window.win = 0
	done = fits(1000)
	waits(t, done)
	window.L.Lock()
	window.closed = true
	window.Broadcast()
	window.L.Unlock()
	if err := ends(t, done); err != nil {
		t.Fatalf("on a closed channel: %v", err)
	}
}

func TestSameLayout(t *testing.T) {
	mirror := reflect.TypeFor[*chanBuffer]()

	type element struct {
		buf  []byte
		next *element
	}
	type buffer struct {
		*sync.Cond
		head, tail *element
		closed     bool
	}
	if !sameLayout(reflect.TypeFor[*buffer](), mirror, nil) {
		t.Error("a copy of the mirror is not laid out like it")
	}

	type renamed struct {
		*sync.Cond
		first, tail *element
		closed      bool
	}
	type reordered struct {
		*sync.Cond
		closed     bool
		head, tail *element
	}
	type grown struct {
		*sync.Cond
		head, tail *element
		closed     bool
		length     int
	}
	type wide struct {
		buf  []uint16
		next *wide
	}
	type deep struct {
		*sync.Cond
		head, tail *wide
		closed     bool
	}
	for name, other := range map[string]reflect.Type{
		"a field renamed":       reflect.TypeFor[*renamed](),
		"fields reordered":      reflect.TypeFor[*reordered](),
		"a field added":         reflect.TypeFor[*grown](),
		"an element of another": reflect.TypeFor[*deep](),
		"no pointer":            reflect.TypeFor[buffer](),
	} {
		if sameLayout(other, mirror, nil) {
			t.Errorf("%s: taken for the layout of the mirror", name)
		}
	}
}

type closeCounter struct {
	io.ReadWriter
	closes int
	err    error
}

func (c *closeCounter) Close() error { c.closes++; return c.err }

func TestDeviceConnClosesOnce(t *testing.T) {
	closeErr := errors.New("close failed")
	dev := &closeCounter{err: closeErr}
	conn := DeviceConn(dev, NetworkPointToPoint, "5")
	for range 2 {
		if err := conn.Close(); err != closeErr {
			t.Errorf("Close = %v, want %v", err, closeErr)
		}
	}
	if dev.closes != 1 {
		t.Errorf("the device was closed %d times, want once", dev.closes)
	}
}

func TestTunAddress(t *testing.T) {
	for address, unit := range map[string]uint32{"any": UnitAny, "0": 0, "5": 5, "2147483645": 0x7ffffffd} {
		got, err := ParseAddress(address)
		if err != nil || got != unit {
			t.Errorf("ParseAddress(%q) = %d, %v, want %d", address, got, err, unit)
		}
		if back := FormatAddress(unit); back != address {
			t.Errorf("FormatAddress(%d) = %q, want %q", unit, back, address)
		}
	}
	for _, address := range []string{"", "tun0", "-1", "2147483646", "2147483647", "4294967296"} {
		var addrErr *net.AddrError
		if _, err := ParseAddress(address); !errors.As(err, &addrErr) {
			t.Errorf("ParseAddress(%q) = %v, want a net.AddrError", address, err)
		}
	}
}

type refusingConn struct{ net.Conn }

func (refusingConn) Write(p []byte) (int, error) {
	return 0, &packetError{errors.New("refused")}
}

type logLines []string

func (l *logLines) Println(v ...interface{}) { *l = append(*l, fmt.Sprintln(v...)) }

// What is dropped is up to the peers: the log does not grow with it.
func TestLossyLog(t *testing.T) {
	var logged logLines
	conn := &lossy{Conn: refusingConn{}, logger: &logged}
	write := func(times int) {
		t.Helper()
		for range times {
			if n, err := conn.Write(make([]byte, 100)); n != 100 || err != nil {
				t.Fatalf("Write = %d, %v, want the packet dropped", n, err)
			}
		}
	}
	want := func(lines ...string) {
		t.Helper()
		if !slices.Equal(logged, lines) {
			t.Fatalf("logged %q, want %q", []string(logged), lines)
		}
	}

	write(1)
	want("drop tunnel packet: refused\n")

	// Within the interval, however long the test takes to get here.
	conn.logged = time.Now().Add(time.Hour)
	write(5)
	want("drop tunnel packet: refused\n")

	conn.logged = time.Now().Add(-dropLogInterval)
	write(1)
	want("drop tunnel packet: refused\n", "drop tunnel packet: refused and 5 before it\n")

	conn.logged = time.Now().Add(time.Hour)
	write(3)
	conn.done()
	conn.done()
	want("drop tunnel packet: refused\n", "drop tunnel packet: refused and 5 before it\n", "dropped 3 more tunnel packets\n")

	// Without a logger there is nothing to count for.
	silent := &lossy{Conn: refusingConn{}}
	if n, err := silent.Write(make([]byte, 100)); n != 100 || err != nil {
		t.Fatalf("Write = %d, %v, want the packet dropped", n, err)
	}
	silent.done()
}
