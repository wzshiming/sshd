package directstreamlocal

import (
	"context"
	"errors"
	"net"

	"github.com/wzshiming/sshd"
	"github.com/wzshiming/sshd/internal/tunnel"
	"golang.org/x/crypto/ssh"
)

// DirectStreamLocal Handling for a single incoming connection
type DirectStreamLocal struct{}

func (s *DirectStreamLocal) Handle(ctx context.Context, newChan ssh.NewChannel, serverConn *sshd.ServerConn) {
	var msg sshd.StreamLocalChannelOpenDirectMsg
	if err := ssh.Unmarshal(newChan.ExtraData(), &msg); err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("unable to setup forwarding:", err)
		}
		newChan.Reject(ssh.ResourceShortage, "Error parsing message")
		return
	}

	if serverConn.Permissions != nil && !serverConn.Permissions.Allow(name, msg.SocketPath) {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("prohibited:", name, msg.SocketPath)
		}
		newChan.Reject(ssh.Prohibited, "Error administratively prohibited")
		return
	}

	outbound, err := s.proxyDial(ctx, serverConn, "unix", msg.SocketPath)
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("unable to dial forward:", err)
		}
		newChan.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	defer outbound.Close()

	ch, reqs, err := newChan.Accept()
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("unable to accept chan:", err)
		}
		return
	}
	defer ch.Close()

	err = tunnel.Channel(ctx, serverConn.Logger, ch, reqs, outbound, serverConn.BytesPool)
	if err != nil && !sshd.IsClosedConnError(err) && !errors.Is(err, context.Canceled) {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("Tunnel:", err)
		}
		return
	}
}

func (s *DirectStreamLocal) proxyDial(ctx context.Context, serverConn *sshd.ServerConn, network, address string) (net.Conn, error) {
	proxyDial := serverConn.ProxyDial
	if proxyDial == nil {
		var dialer net.Dialer
		proxyDial = dialer.DialContext
	}
	return proxyDial(ctx, network, address)
}
