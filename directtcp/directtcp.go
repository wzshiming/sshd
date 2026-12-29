package directtcp

import (
	"context"
	"errors"
	"net"
	"strconv"

	"github.com/wzshiming/sshd"
	"github.com/wzshiming/sshd/internal/tunnel"
	"golang.org/x/crypto/ssh"
)

// DirectTCP Handling for a single incoming connection
type DirectTCP struct{}

func (s *DirectTCP) Handle(ctx context.Context, newChan ssh.NewChannel, serverConn *sshd.ServerConn) {
	var msg sshd.ChannelOpenDirectMsg
	if err := ssh.Unmarshal(newChan.ExtraData(), &msg); err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("unable to setup forwarding:", err)
		}
		newChan.Reject(ssh.ResourceShortage, "Error parsing message")
		return
	}

	remote := net.JoinHostPort(msg.RAddr, strconv.FormatUint(uint64(msg.RPort), 10))
	if serverConn.Permissions != nil && !serverConn.Permissions.Allow(name, remote) {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("prohibited:", name, remote)
		}
		newChan.Reject(ssh.Prohibited, "Error administratively prohibited")
		return
	}

	outbound, err := s.proxyDial(ctx, serverConn, "tcp", remote)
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

func (s *DirectTCP) proxyDial(ctx context.Context, serverConn *sshd.ServerConn, network, address string) (net.Conn, error) {
	proxyDial := serverConn.ProxyDial
	if proxyDial == nil {
		var dialer net.Dialer
		proxyDial = dialer.DialContext
	}
	return proxyDial(ctx, network, address)
}
