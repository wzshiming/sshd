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

	"github.com/wzshiming/sshd"
	"golang.org/x/crypto/ssh"
)

// ChannelType is the name of the OpenSSH tunnel channel.
const ChannelType = "tun@openssh.com"

// Network is the network a tunnel is dialed as: a client dials it to open
// the channel, and the ProxyDial of a server is called with it to open the
// device the channel forwards to. The address is the unit of the device, "5"
// for tun5, or AddressAny.
const Network = "tun"

// AddressAny is the address that leaves the unit of the device to the
// host that opens it.
const AddressAny = "any"

// MaxPacket is the largest packet a tunnel channel carries: one channel
// data message of 32KiB holds the address family and the packet.
const MaxPacket = 32*1024 - headerLen

const (
	headerLen = 4
	// Address families as OpenSSH numbers them on the wire.
	afInet  = 2
	afInet6 = 24
)

// ErrModeUnsupported reports a tunnel mode other than sshd.TunModePointToPoint.
//
// An ssh.Channel returns the data of consecutive messages as one stream, so
// the boundaries between packets are lost. An IP packet carries its length
// and can be cut out of the stream again; an Ethernet frame cannot.
var ErrModeUnsupported = errors.New("tun: tunnel mode not supported")

// ParseAddress returns the unit a tunnel address names.
func ParseAddress(address string) (unit uint32, err error) {
	if address == AddressAny {
		return sshd.TunUnitAny, nil
	}
	n, err := strconv.ParseUint(address, 10, 32)
	if err != nil || n >= uint64(sshd.TunUnitAny) {
		return 0, &net.AddrError{Err: "invalid tunnel unit", Addr: address}
	}
	return uint32(n), nil
}

// FormatAddress returns the tunnel address of a unit.
func FormatAddress(unit uint32) string {
	if unit == sshd.TunUnitAny {
		return AddressAny
	}
	return strconv.FormatUint(uint64(unit), 10)
}

// DeviceConn returns a tunnel device as the connection a ProxyDial
// returns for Network and address. Each Read of dev must return one IP
// packet and each Write take one, without a packet information header, as a
// Linux TUN opened with IFF_NO_PI does. Both addresses of the connection are
// the tunnel's and deadlines are not supported.
func DeviceConn(dev io.ReadWriteCloser, address string) net.Conn {
	return &deviceConn{ReadWriteCloser: dev, addr: addr(address)}
}

type deviceConn struct {
	io.ReadWriteCloser
	addr net.Addr
}

var errDeadline = errors.New("tun: tunnel: deadline not supported")

func (c *deviceConn) LocalAddr() net.Addr              { return c.addr }
func (c *deviceConn) RemoteAddr() net.Addr             { return c.addr }
func (c *deviceConn) SetDeadline(time.Time) error      { return errDeadline }
func (c *deviceConn) SetReadDeadline(time.Time) error  { return errDeadline }
func (c *deviceConn) SetWriteDeadline(time.Time) error { return errDeadline }

type addr string

func (a addr) Network() string { return Network }
func (a addr) String() string  { return string(a) }

// NewConn wraps a "tun@openssh.com" channel, opened for the unit address
// names, into a connection that reads and writes one IP packet per call,
// without the address family the channel puts in front of each of them.
//
// A packet passed to Write must be a whole IPv4 or IPv6 packet of at most
// MaxPacket bytes. Read returns io.ErrShortBuffer, and drops the packet,
// when the buffer is smaller than the packet; a buffer of MaxPacket bytes
// holds any packet a peer using this package sends. Deadlines are not
// supported.
//
// Read and Write may be called concurrently with each other.
func NewConn(ch ssh.Channel, mode uint32, address string) (net.Conn, error) {
	if mode != sshd.TunModePointToPoint {
		return nil, ErrModeUnsupported
	}
	return DeviceConn(&chanConn{ch: ch}, address), nil
}

type chanConn struct {
	ch ssh.Channel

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

func (c *chanConn) Write(p []byte) (int, error) {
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

	c.wmu.Lock()
	defer c.wmu.Unlock()
	// One Write so that the packet travels in one channel data message, as
	// OpenSSH expects. The channel still splits it when the peer's window
	// has less room than the packet, which this package cannot prevent.
	c.wbuf = binary.BigEndian.AppendUint32(c.wbuf[:0], af)
	c.wbuf = append(c.wbuf, p...)
	if _, err := c.ch.Write(c.wbuf); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *chanConn) Close() error {
	return c.ch.Close()
}
