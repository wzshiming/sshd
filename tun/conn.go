package tun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// ChannelType is the name of the OpenSSH tunnel channel.
const ChannelType = "tun@openssh.com"

// NetworkPointToPoint and NetworkEthernet are the networks a tunnel is
// dialed as, a point-to-point tunnel of IP packets and an Ethernet tunnel of
// frames: a client dials one to open the channel, and the ProxyDial of a
// server is called with it to open the device the channel forwards to. The
// address is the unit of the device, "5" for tun5 or tap5, or AddressAny.
const (
	NetworkPointToPoint = "tun"
	NetworkEthernet     = "tap"
)

// AddressAny is the address that leaves the unit of the device to the
// host that opens it.
const AddressAny = "any"

// MaxPacket is the largest packet a tunnel channel carries: one channel
// data message of 32KiB holds the address family and the packet.
const MaxPacket = 32*1024 - headerLen

// MaxFrame is the largest frame an Ethernet tunnel channel carries: one
// channel data message of 32KiB holds the frame and nothing else.
const MaxFrame = 32 * 1024

const (
	headerLen = 4
	// Address families as OpenSSH numbers them on the wire.
	afInet  = 2
	afInet6 = 24
	// minFrame is the header of an Ethernet frame.
	minFrame = 14
)

// maxUnit is the largest unit of a device. OpenSSH keeps the one between it
// and UnitAny to report errors: SSH_TUNID_MAX and SSH_TUNID_ERR.
const maxUnit = UnitAny - 2

// ErrModeUnsupported reports a tunnel mode a channel cannot carry: one that
// is neither ModePointToPoint nor ModeEthernet, or ModeEthernet on a channel
// that does not tell its messages apart.
//
// An ssh.Channel returns the data of consecutive messages as one stream, so
// the boundaries between packets are lost. An IP packet carries its length
// and can be cut out of the stream again; an Ethernet frame cannot, and
// needs a channel of golang.org/x/crypto/ssh, in a version this package
// knows to look into for the boundaries: see the package documentation.
var ErrModeUnsupported = errors.New("tun: tunnel mode not supported")

// ParseAddress returns the unit a tunnel address names.
func ParseAddress(address string) (unit uint32, err error) {
	if address == AddressAny {
		return UnitAny, nil
	}
	n, err := strconv.ParseUint(address, 10, 32)
	if err != nil || n > uint64(maxUnit) {
		return 0, &net.AddrError{Err: "invalid tunnel unit", Addr: address}
	}
	return uint32(n), nil
}

// FormatAddress returns the tunnel address of a unit.
func FormatAddress(unit uint32) string {
	if unit == UnitAny {
		return AddressAny
	}
	return strconv.FormatUint(uint64(unit), 10)
}

// DeviceConn returns a tunnel device as the connection a ProxyDial returns
// for network, which is NetworkPointToPoint or NetworkEthernet, and address.
// Each Read of dev must return one IP packet, or one Ethernet frame for
// NetworkEthernet, and each Write take one, without a packet information
// header, as a Linux TUN or TAP opened with IFF_NO_PI does. Both addresses
// of the connection are the tunnel's and deadlines are not supported.
// However often the connection is closed, dev is closed once.
//
// A server ends the tunnel on an error of Read or Write, and by closing the
// connection. So Write is to return an error only once the device is lost:
// a packet the device does not take, as one written before its interface is
// up, is a packet lost, and Write reports it written. And Close is to make
// a Read that waits for a packet return.
func DeviceConn(dev io.ReadWriteCloser, network, address string) net.Conn {
	return &deviceConn{ReadWriteCloser: dev, addr: addr{network, address}}
}

type deviceConn struct {
	io.ReadWriteCloser
	addr net.Addr

	closeOnce sync.Once
	closeErr  error
}

// Close closes the device once and returns what that returned ever after: a
// tunnel is closed from more than one place, and what a second Close of an
// io.Closer does is undefined.
func (c *deviceConn) Close() error {
	c.closeOnce.Do(func() { c.closeErr = c.ReadWriteCloser.Close() })
	return c.closeErr
}

var errDeadline = errors.New("tun: tunnel: deadline not supported")

func (c *deviceConn) LocalAddr() net.Addr              { return c.addr }
func (c *deviceConn) RemoteAddr() net.Addr             { return c.addr }
func (c *deviceConn) SetDeadline(time.Time) error      { return errDeadline }
func (c *deviceConn) SetReadDeadline(time.Time) error  { return errDeadline }
func (c *deviceConn) SetWriteDeadline(time.Time) error { return errDeadline }

type addr struct{ network, address string }

func (a addr) Network() string { return a.network }
func (a addr) String() string  { return a.address }

// NewConn wraps a "tun@openssh.com" channel, opened in mode for the unit
// address names, into a connection that reads and writes one packet per
// call: for ModePointToPoint an IP packet, without the address family the
// channel puts in front of each of them, and for ModeEthernet a frame.
//
// A packet passed to Write must be a whole IPv4 or IPv6 packet of at most
// MaxPacket bytes, a frame an Ethernet header at least and at most MaxFrame
// bytes; any other is not sent, and the connection stays usable after the
// error. Read returns io.ErrShortBuffer, and drops the packet, when the
// buffer is smaller than the packet; a buffer of MaxPacket bytes holds any
// packet a peer using this package sends, one of MaxFrame bytes any frame.
// Deadlines are not supported.
//
// The channel is to be one of golang.org/x/crypto/ssh, as that package
// returns it and not wrapped into another type, and nothing else may read
// from it or write to it. Write then sends a packet in one message, as the
// peer expects it: it waits until the window of the peer has room for the
// whole packet, and does not send one the peer never has room for. On any
// other channel, ModeEthernet returns ErrModeUnsupported, and ModePointToPoint
// leaves it to the channel in how many messages a packet is sent.
//
// Read and Write may be called concurrently with each other.
func NewConn(ch ssh.Channel, mode uint32, address string) (net.Conn, error) {
	in := look(ch)
	switch mode {
	case ModePointToPoint:
		return DeviceConn(&chanConn{ch: ch, in: in}, NetworkPointToPoint, address), nil
	case ModeEthernet:
		if in != nil {
			return DeviceConn(&frameConn{ch: ch, in: in}, NetworkEthernet, address), nil
		}
	}
	return nil, ErrModeUnsupported
}

type chanConn struct {
	ch ssh.Channel
	// in is nil if the channel is not one to look into.
	in *inside

	rmu  sync.Mutex
	rerr error

	wmu  sync.Mutex
	wbuf []byte
}

// ipPacketLen returns the length the header of an IP packet declares, given
// at least its first 6 bytes.
func ipPacketLen(b []byte) (n int, af uint32, err error) {
	switch b[0] >> 4 {
	case 4:
		n, af = int(binary.BigEndian.Uint16(b[2:4])), afInet
		if n < 20 {
			return 0, 0, fmt.Errorf("tun: IPv4 packet declares %d bytes", n)
		}
	case 6:
		// A jumbogram, which declares no length here, exceeds MaxPacket
		// anyway and fails the comparison with the length written.
		n, af = int(binary.BigEndian.Uint16(b[4:6]))+40, afInet6
	default:
		return 0, 0, fmt.Errorf("tun: not an IP packet, version %d", b[0]>>4)
	}
	return n, af, nil
}

func (c *chanConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if c.rerr != nil {
		return 0, c.rerr
	}
	n, err := c.read(p)
	if err != nil && err != io.ErrShortBuffer {
		// The stream cannot be cut into packets again past this point.
		c.rerr = err
	}
	return n, err
}

func (c *chanConn) read(p []byte) (int, error) {
	// The address family and the bytes of the packet that hold its length.
	var head [headerLen + 6]byte
	if _, err := io.ReadFull(c.ch, head[:]); err != nil {
		if err == io.ErrUnexpectedEOF {
			err = io.EOF
		}
		return 0, err
	}
	start := head[headerLen:]
	n, _, err := ipPacketLen(start)
	if err != nil {
		return 0, err
	}
	if len(p) < n {
		if _, err := io.CopyN(io.Discard, c.ch, int64(n-len(start))); err != nil {
			return 0, err
		}
		return 0, io.ErrShortBuffer
	}
	copy(p, start)
	if _, err := io.ReadFull(c.ch, p[len(start):n]); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, err
	}
	return n, nil
}

// packetError is the error of a Write that refuses its packet. Nothing of
// the packet reached the channel, so the connection stays usable.
type packetError struct{ err error }

func (e *packetError) Error() string { return e.err.Error() }
func (e *packetError) Unwrap() error { return e.err }

// checkPacket returns the address family of a packet a channel can carry.
func checkPacket(p []byte) (af uint32, err error) {
	if len(p) < 20 {
		return 0, fmt.Errorf("tun: packet of %d bytes is too short", len(p))
	}
	if len(p) > MaxPacket {
		return 0, fmt.Errorf("tun: packet of %d bytes exceeds %d", len(p), MaxPacket)
	}
	n, af, err := ipPacketLen(p)
	if err != nil {
		return 0, err
	}
	if n != len(p) {
		// The reader cuts the stream by this length, so a packet that
		// disagrees with it would corrupt every packet that follows.
		return 0, fmt.Errorf("tun: packet of %d bytes declares %d", len(p), n)
	}
	return af, nil
}

func (c *chanConn) Write(p []byte) (int, error) {
	af, err := checkPacket(p)
	if err != nil {
		return 0, &packetError{err}
	}

	c.wmu.Lock()
	defer c.wmu.Unlock()
	// One Write, of no more than the peer has room for, so that the packet
	// travels in one channel data message, as OpenSSH expects.
	c.wbuf = binary.BigEndian.AppendUint32(c.wbuf[:0], af)
	c.wbuf = append(c.wbuf, p...)
	if c.in != nil {
		if err := c.in.fit(len(c.wbuf)); err != nil {
			return 0, &packetError{err}
		}
	}
	if _, err := c.ch.Write(c.wbuf); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *chanConn) Close() error {
	return c.ch.Close()
}

// frameConn is the connection of an Ethernet tunnel: a frame is the data of
// one channel data message, with nothing in front of it.
type frameConn struct {
	ch ssh.Channel
	in *inside

	rmu sync.Mutex
	wmu sync.Mutex
}

func (c *frameConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for {
		// The length of the message that is next, to read just that.
		n, err := c.in.next()
		if err != nil {
			return 0, err
		}
		if n < minFrame || n > len(p) {
			if _, err := io.CopyN(io.Discard, c.ch, int64(n)); err != nil {
				return 0, err
			}
			if n < minFrame {
				// Not a frame, and nothing a device takes.
				continue
			}
			return 0, io.ErrShortBuffer
		}
		return io.ReadFull(c.ch, p[:n])
	}
}

func (c *frameConn) Write(p []byte) (int, error) {
	if len(p) < minFrame {
		return 0, &packetError{fmt.Errorf("tun: frame of %d bytes is too short", len(p))}
	}
	if len(p) > MaxFrame {
		return 0, &packetError{fmt.Errorf("tun: frame of %d bytes exceeds %d", len(p), MaxFrame)}
	}

	c.wmu.Lock()
	defer c.wmu.Unlock()
	// One Write, of no more than the peer has room for, so that the frame
	// travels in one channel data message, as OpenSSH expects.
	if err := c.in.fit(len(p)); err != nil {
		return 0, &packetError{err}
	}
	return c.ch.Write(p)
}

func (c *frameConn) Close() error {
	return c.ch.Close()
}
