// Package tun implements "tun@openssh.com" channels, the tunnel forwarding
// of "ssh -w".
//
// Importing it makes a server serve them with the device its ProxyDial opens
// for NetworkPointToPoint, or for NetworkEthernet if the tunnel is one of
// Ethernet frames; a client wraps the channel it opens with NewConn. There
// is no device in this package. The sshd command of this module has no
// ProxyDial that opens one, and does not import the package.
//
// # Dependence on golang.org/x/crypto/ssh
//
// A tunnel carries one packet per channel message, and golang.org/x/crypto/ssh
// gives a channel as a stream. This package therefore looks into the channel
// of that package, at fields it does not export: for where one message it
// received ends and the next begins, and for the room the window of the peer
// has left. It is written against v0.53.0 of golang.org/x/crypto.
//
// The layout of those fields is compared with the one expected before they
// are used. With a version that lays them out otherwise, or a channel that
// is wrapped into another type, this package does without them: an Ethernet
// tunnel is refused, by the server and by NewConn with ErrModeUnsupported,
// and a point-to-point tunnel leaves it to the channel in how many messages
// a packet is sent, which is more than one when the window is short. Fields
// that keep their layout and change their meaning are not noticed that way,
// only by the tests of this package: run them after golang.org/x/crypto is
// updated, in the module that uses this one too, where another version of
// it may be selected than here.
package tun

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/wzshiming/sshd"
	"github.com/wzshiming/sshd/internal/tunnel"
	"golang.org/x/crypto/ssh"
)

// Tun Handling for a single incoming connection
type Tun struct{}

func (s *Tun) Handle(ctx context.Context, newChan ssh.NewChannel, serverConn *sshd.ServerConn) {
	var msg ChannelOpenMsg
	if err := ssh.Unmarshal(newChan.ExtraData(), &msg); err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("unable to setup tunnel:", err)
		}
		newChan.Reject(ssh.ResourceShortage, "Error parsing message")
		return
	}

	// The units ParseAddress does not return either: OpenSSH keeps the two
	// below UnitAny to itself, and has none above.
	if msg.Unit > maxUnit && msg.Unit != UnitAny {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("invalid tunnel unit:", msg.Unit)
		}
		newChan.Reject(ssh.ConnectionFailed, "Error invalid tunnel unit")
		return
	}

	unit := FormatAddress(msg.Unit)
	network := NetworkPointToPoint
	switch {
	case msg.Mode == ModePointToPoint:
	case msg.Mode == ModeEthernet && look(newChan) != nil:
		// The channel tells its messages apart: see NewConn.
		network = NetworkEthernet
	default:
		if serverConn.Logger != nil {
			serverConn.Logger.Println("unsupported tunnel mode:", msg.Mode)
		}
		newChan.Reject(ssh.ConnectionFailed, "Error tunnel mode not supported")
		return
	}

	// Permissions are asked about a tunnel as it is dialed, with the
	// network in front of the unit: "tun:5", "tap:any".
	asked := network + ":" + unit

	// Without a ProxyDial there is nothing to open a device with: the
	// dialer of the net package knows no tunnels.
	if serverConn.ProxyDial == nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("unable to dial tunnel device: no ProxyDial:", name, asked)
		}
		newChan.Reject(ssh.Prohibited, "Error administratively prohibited")
		return
	}

	if serverConn.Permissions != nil && !serverConn.Permissions.Allow(name, asked) {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("prohibited:", name, asked)
		}
		newChan.Reject(ssh.Prohibited, "Error administratively prohibited")
		return
	}

	dev, err := serverConn.ProxyDial(ctx, network, unit)
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("unable to dial tunnel device:", err)
		}
		newChan.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	defer dev.Close()

	ch, reqs, err := newChan.Accept()
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("unable to accept chan:", err)
		}
		return
	}
	defer ch.Close()

	conn, err := NewConn(ch, msg.Mode, unit)
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("unable to setup tunnel:", err)
		}
		return
	}

	// Not from BytesPool: a buffer must hold a whole packet or frame, also
	// one larger than MaxPacket or MaxFrame. Read whole, such a packet is
	// dropped by the side that cannot take it; an io.ErrShortBuffer for it
	// would end the tunnel.
	buf1 := make([]byte, maxIPPacket)
	buf2 := make([]byte, maxIPPacket)

	toClient := &lossy{Conn: conn, logger: serverConn.Logger}
	toDevice := &lossy{Conn: dev, logger: serverConn.Logger}
	defer toClient.done()
	defer toDevice.done()

	go tunnel.DiscardRequests(serverConn.Logger, reqs)
	err = tunnel.Tunnel(ctx, toClient, toDevice, buf1, buf2)
	if err != nil && !sshd.IsClosedConnError(err) && !errors.Is(err, context.Canceled) {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("Tunnel:", err)
		}
		return
	}
}

// maxIPPacket is the largest IP packet there is: an IPv6 header and the
// largest payload it can declare. No frame of a device is larger either.
const maxIPPacket = 40 + 0xffff

// dropLogInterval is how often at most a tunnel logs a packet it drops.
const dropLogInterval = time.Second

// lossy drops the packets its connection refuses to write, as the network a
// tunnel stands for drops them, instead of ending the tunnel on them. Only
// an error of the connection itself is returned.
type lossy struct {
	net.Conn
	logger sshd.Logger

	mu sync.Mutex
	// logged is when a dropped packet was logged last, and unlogged the
	// number of those dropped since.
	logged   time.Time
	unlogged int
}

func (c *lossy) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	var refused *packetError
	if errors.As(err, &refused) {
		c.drop(err)
		return len(p), nil
	}
	return n, err
}

// drop logs a dropped packet, or counts it if one was logged just before:
// what is dropped is up to the peers, and so would be the size of the log.
func (c *lossy) drop(err error) {
	if c.logger == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if now.Sub(c.logged) < dropLogInterval {
		c.unlogged++
		return
	}
	if c.unlogged > 0 {
		c.logger.Println("drop tunnel packet:", err, "and", c.unlogged, "before it")
	} else {
		c.logger.Println("drop tunnel packet:", err)
	}
	c.logged, c.unlogged = now, 0
}

// done logs the packets that were dropped and only counted.
func (c *lossy) done() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.unlogged > 0 {
		c.logger.Println("dropped", c.unlogged, "more tunnel packets")
		c.unlogged = 0
	}
}
