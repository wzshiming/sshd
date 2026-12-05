// Package tun serves "tun@openssh.com" channels, the tunnel forwarding of
// "ssh -w", with the device ServerConn.OpenTun opens.
package tun

import (
	"context"
	"fmt"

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

	arg := permissionArg(msg)
	if serverConn.OpenTun == nil || serverConn.Permissions != nil && !serverConn.Permissions.Allow(name, arg) {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("prohibited:", name, arg)
		}
		newChan.Reject(ssh.Prohibited, "Error administratively prohibited")
		return
	}

	dev, err := serverConn.OpenTun(ctx, msg.Mode, msg.Unit)
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("unable to open tunnel device:", err)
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

	conn, err := sshd.NewTunConn(ch, msg.Mode)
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

// permissionArg is what Permissions.Allow is asked about: the mode and the
// unit, "point-to-point:0" or "point-to-point:any".
func permissionArg(msg sshd.TunChannelOpenMsg) string {
	if msg.Unit == sshd.TunUnitAny {
		return "point-to-point:any"
	}
	return fmt.Sprintf("point-to-point:%d", msg.Unit)
}
