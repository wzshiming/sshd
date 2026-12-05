// Package tun serves "tun@openssh.com" channels, the tunnel forwarding of
// "ssh -w", with the device ServerConn.ProxyDial opens for sshd.TunNetwork.
package tun

import (
	"context"

	"github.com/wzshiming/sshd"
	"golang.org/x/crypto/ssh"
)

// Tun Handling for a single incoming connection
type Tun struct{}

func (s *Tun) Handle(ctx context.Context, newChan ssh.NewChannel, serverConn *sshd.ServerConn) {
	var msg sshd.TunChannelOpenMsg
	if err := ssh.Unmarshal(newChan.ExtraData(), &msg); err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("unable to setup tunnel:", err)
		}
		newChan.Reject(ssh.ConnectionFailed, "Error parsing message")
		return
	}

	if msg.Mode != sshd.TunModePointToPoint {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("unsupported tunnel mode:", msg.Mode)
		}
		newChan.Reject(ssh.ConnectionFailed, "Error tunnel mode not supported")
		return
	}

	// Without a ProxyDial there is nothing to open a device with: the
	// dialer of the net package knows no tunnels.
	unit := sshd.FormatTunAddress(msg.Unit)
	if serverConn.ProxyDial == nil || serverConn.Permissions != nil && !serverConn.Permissions.Allow(name, unit) {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("prohibited:", name, unit)
		}
		newChan.Reject(ssh.Prohibited, "Error administratively prohibited")
		return
	}

	dev, err := serverConn.ProxyDial(ctx, sshd.TunNetwork, unit)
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

	conn, err := sshd.NewTunConn(ch, msg.Mode, unit)
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("unable to setup tunnel:", err)
		}
		return
	}

	// Not from BytesPool: a buffer must hold a whole packet.
	buf1 := make([]byte, sshd.TunMaxPacket)
	buf2 := make([]byte, sshd.TunMaxPacket)

	go sshd.DiscardRequests(serverConn.Logger, reqs)
	err = sshd.Tunnel(ctx, conn, dev, buf1, buf2)
	if err != nil && !sshd.IsClosedConnError(err) {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("Tunnel:", err)
		}
		return
	}
}
