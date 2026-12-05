package sshd

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/ssh"
)

// TunChannelType is the name of the OpenSSH tunnel channel.
const TunChannelType = "tun@openssh.com"

// TunMaxPacket is the largest packet a tunnel channel carries: one channel
// data message of 32KiB holds the address family and the packet.
const TunMaxPacket = 32*1024 - tunHeaderLen

const (
	tunHeaderLen = 4
	// Address families as OpenSSH numbers them on the wire.
	tunAFInet  = 2
	tunAFInet6 = 24
)

// ErrTunModeUnsupported reports a tunnel mode other than TunModePointToPoint.
//
// An ssh.Channel returns the data of consecutive messages as one stream, so
// the boundaries between packets are lost. An IP packet carries its length
// and can be cut out of the stream again; an Ethernet frame cannot.
var ErrTunModeUnsupported = errors.New("sshd: tunnel mode not supported")

// NewTunConn wraps a "tun@openssh.com" channel into a connection that reads
// and writes one IP packet per call, without the address family the channel
// puts in front of each of them.
//
// A packet passed to Write must be a whole IPv4 or IPv6 packet of at most
// TunMaxPacket bytes. Read returns io.ErrShortBuffer, and drops the packet,
// when the buffer is smaller than the packet; a buffer of TunMaxPacket bytes
// holds any packet a peer using this package sends.
//
// Read and Write may be called concurrently with each other.
func NewTunConn(ch ssh.Channel, mode uint32) (io.ReadWriteCloser, error) {
	if mode != TunModePointToPoint {
		return nil, ErrTunModeUnsupported
	}
	return &tunConn{ch: ch}, nil
}

type tunConn struct {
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
		n, af = int(binary.BigEndian.Uint16(b[2:4])), tunAFInet
		if n < 20 {
			return 0, 0, fmt.Errorf("sshd: IPv4 packet declares %d bytes", n)
		}
	case 6:
		// A jumbogram, which declares no length here, exceeds TunMaxPacket
		// anyway and fails the comparison with the length written.
		n, af = int(binary.BigEndian.Uint16(b[4:6]))+40, tunAFInet6
	default:
		return 0, 0, fmt.Errorf("sshd: not an IP packet, version %d", b[0]>>4)
	}
	return n, af, nil
}

func (c *tunConn) Read(p []byte) (int, error) {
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

func (c *tunConn) read(p []byte) (int, error) {
	// The address family and the bytes of the packet that hold its length.
	var head [tunHeaderLen + 6]byte
	if _, err := io.ReadFull(c.ch, head[:]); err != nil {
		if err == io.ErrUnexpectedEOF {
			err = io.EOF
		}
		return 0, err
	}
	start := head[tunHeaderLen:]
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

func (c *tunConn) Write(p []byte) (int, error) {
	if len(p) < 20 {
		return 0, fmt.Errorf("sshd: packet of %d bytes is too short", len(p))
	}
	if len(p) > TunMaxPacket {
		return 0, fmt.Errorf("sshd: packet of %d bytes exceeds %d", len(p), TunMaxPacket)
	}
	n, af, err := ipPacketLen(p)
	if err != nil {
		return 0, err
	}
	if n != len(p) {
		// The reader cuts the stream by this length, so a packet that
		// disagrees with it would corrupt every packet that follows.
		return 0, fmt.Errorf("sshd: packet of %d bytes declares %d", len(p), n)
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

func (c *tunConn) Close() error {
	return c.ch.Close()
}
