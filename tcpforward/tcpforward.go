package tcpforward

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"

	"github.com/wzshiming/sshd"
	"github.com/wzshiming/sshd/internal/accept"
	"github.com/wzshiming/sshd/internal/tunnel"
	"golang.org/x/crypto/ssh"
)

// TCPForward Handling for a single incoming connection
type TCPForward struct {
	mut     sync.Mutex
	cancels map[cancelKey]*forward
}

// cancelKey is a forward as the client names it, by the address it asked
// for and the port listened on, scoped to its connection so one connection
// cannot cancel another connection's forward. Two forwards of one port on
// different addresses are apart, as OpenSSH has them.
type cancelKey struct {
	conn *sshd.ServerConn
	addr string
	port uint32
}

// forward is one port listened on for a connection.
type forward struct {
	listener net.Listener
	// done releases what the forward counts against the connection.
	done func()
	// addr is the address the client asked to be listened on, as it asked.
	addr string
	port uint32
}

func (s *TCPForward) forwardListener(ctx context.Context, serverConn *sshd.ServerConn, f *forward) {
	defer s.release(serverConn, f)
	// The forward is of the connection, and ends with it.
	stop := context.AfterFunc(ctx, func() { f.listener.Close() })
	defer stop()

	// A temporary error, as when the process is out of file descriptors, is
	// waited out: the forward is not to end while the client counts on it.
	var backoff accept.Backoff
	for {
		conn, err := f.listener.Accept()
		if err != nil {
			if sshd.IsClosedConnError(err) {
				return
			}
			if accept.Temporary(err) && backoff.Wait(ctx, serverConn.Logger, err) {
				continue
			}
			if serverConn.Logger != nil {
				serverConn.Logger.Println("listen Accept:", err)
			}
			return
		}
		backoff.Reset()

		// The client takes its time to answer, or refuses: neither is to
		// keep the connections after this one waiting.
		go s.forward(ctx, serverConn, f, conn)
	}
}

func (s *TCPForward) forward(ctx context.Context, serverConn *sshd.ServerConn, f *forward, conn net.Conn) {
	ohost, oport, err := ParseAddr(conn.RemoteAddr().String())
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("ParseAddr:", err)
		}
		conn.Close()
		return
	}
	// The address that was connected is the one of the request: a client
	// finds the forward by it.
	resp := sshd.ForwardedTCPPayload{
		Addr:       f.addr,
		Port:       f.port,
		OriginAddr: ohost,
		OriginPort: oport,
	}

	data := ssh.Marshal(resp)
	chans, reqs, err := serverConn.OpenChannel("forwarded-tcpip", data)
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("OpenChannel:", err)
		}
		conn.Close()
		return
	}

	s.tunnel(ctx, serverConn, conn, chans, reqs)
}

func (s *TCPForward) tunnel(ctx context.Context, serverConn *sshd.ServerConn, conn net.Conn, chans ssh.Channel, reqs <-chan *ssh.Request) {
	var buf1, buf2 []byte
	if serverConn.BytesPool != nil {
		buf1 = serverConn.BytesPool.Get()
		buf2 = serverConn.BytesPool.Get()
		defer func() {
			serverConn.BytesPool.Put(buf1)
			serverConn.BytesPool.Put(buf2)
		}()
	} else {
		buf1 = make([]byte, 32*1024)
		buf2 = make([]byte, 32*1024)
	}
	err := tunnel.Channel(ctx, serverConn.Logger, chans, reqs, conn, buf1, buf2)
	if err != nil && !sshd.IsClosedConnError(err) && !errors.Is(err, context.Canceled) {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("Tunnel:", err)
		}
	}
}

func (s *TCPForward) Forward(ctx context.Context, req *ssh.Request, serverConn *sshd.ServerConn) {
	m := sshd.ForwardMsg{}
	err := ssh.Unmarshal(req.Payload, &m)
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("Unmarshal:", err)
		}
		req.Reply(false, nil)
		return
	}

	local := localAddr(m, serverConn.GatewayPorts)
	if serverConn.Permissions != nil && !serverConn.Permissions.Allow(name, local) {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("prohibited:", name, local)
		}
		req.Reply(false, nil)
		return
	}

	// A port asked for again is refused, as OpenSSH does: the forward the
	// client has is not to end behind its back.
	if m.LPort != 0 && s.has(cancelKey{serverConn, m.LAddr, m.LPort}) {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("forward refused, already forwarded:", name, local)
		}
		req.Reply(false, nil)
		return
	}

	done, ok := serverConn.AcquireForward()
	if !ok {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("forward refused, at MaxForwards or ending:", name, local)
		}
		req.Reply(false, nil)
		return
	}

	listener, err := s.proxyListen(ctx, serverConn, "tcp", local)
	if err != nil {
		done()
		if serverConn.Logger != nil {
			serverConn.Logger.Println("Listen:", err)
		}
		req.Reply(false, nil)
		return
	}

	_, port, err := ParseAddr(listener.Addr().String())
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("ParseAddr:", err)
		}
		listener.Close()
		done()
		req.Reply(false, nil)
		return
	}

	f := &forward{listener: listener, done: done, addr: m.LAddr, port: port}
	if !s.add(serverConn, f) {
		listener.Close()
		done()
		if serverConn.Logger != nil {
			serverConn.Logger.Println("forward refused, already forwarded:", name, local)
		}
		req.Reply(false, nil)
		return
	}
	go s.forwardListener(ctx, serverConn, f)

	resp := ssh.Marshal(sshd.ForwardResponseMsg{
		Port: port,
	})
	req.Reply(true, resp)
}

func (s *TCPForward) proxyListen(ctx context.Context, serverConn *sshd.ServerConn, network, address string) (net.Listener, error) {
	proxyListen := serverConn.ProxyListen
	if proxyListen == nil {
		var listenConfig net.ListenConfig
		proxyListen = listenConfig.Listen
	}
	return proxyListen(ctx, network, address)
}

func (s *TCPForward) Cancel(ctx context.Context, req *ssh.Request, serverConn *sshd.ServerConn) {
	m := sshd.ForwardMsg{}
	err := ssh.Unmarshal(req.Payload, &m)
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("Unmarshal:", err)
		}
		req.Reply(false, nil)
		return
	}

	local := localAddr(m, serverConn.GatewayPorts)
	if serverConn.Permissions != nil && !serverConn.Permissions.Allow(name, local) {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("prohibited:", name, local)
		}
		req.Reply(false, nil)
		return
	}

	// Only a forward the connection has is canceled, and the client is
	// told so.
	req.Reply(s.cancel(cancelKey{serverConn, m.LAddr, m.LPort}), nil)
}

func (s *TCPForward) has(key cancelKey) bool {
	s.mut.Lock()
	defer s.mut.Unlock()
	_, ok := s.cancels[key]
	return ok
}

// cancel ends the forward of key, and reports whether there was one.
func (s *TCPForward) cancel(key cancelKey) bool {
	s.mut.Lock()
	defer s.mut.Unlock()
	f, ok := s.cancels[key]
	if !ok {
		return false
	}
	f.listener.Close()
	f.done()
	delete(s.cancels, key)
	return true
}

// add records f to be canceled by the client, and reports false if the
// connection has a forward of the same address and port already.
func (s *TCPForward) add(serverConn *sshd.ServerConn, f *forward) bool {
	s.mut.Lock()
	defer s.mut.Unlock()
	if s.cancels == nil {
		s.cancels = map[cancelKey]*forward{}
	}
	key := cancelKey{serverConn, f.addr, f.port}
	if _, ok := s.cancels[key]; ok {
		return false
	}
	s.cancels[key] = f
	return true
}

// release closes a forward that is over, and forgets it unless another has
// taken its address and port since.
func (s *TCPForward) release(serverConn *sshd.ServerConn, f *forward) {
	f.listener.Close()
	f.done()
	s.mut.Lock()
	defer s.mut.Unlock()
	key := cancelKey{serverConn, f.addr, f.port}
	if s.cancels[key] == f {
		delete(s.cancels, key)
	}
}

func ParseAddr(addr string) (string, uint32, error) {
	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.ParseUint(p, 10, 32)
	if err != nil {
		return "", 0, err
	}
	return host, uint32(port), nil
}

// localAddr returns the address listened on for a request, which is also
// what permissions are asked about.
func localAddr(m sshd.ForwardMsg, gatewayPorts sshd.GatewayPorts) string {
	var host string
	switch gatewayPorts {
	case sshd.GatewayPortsAny:
		host = ""
	case sshd.GatewayPortsLoopback:
		host = loopbackAddr(m.LAddr)
	default:
		host = formatLocalAddr(m.LAddr)
	}
	return net.JoinHostPort(host, strconv.FormatUint(uint64(m.LPort), 10))
}

// loopbackAddr returns the host to listen on for the address of a request
// that may only be reached from the host itself: the address if it is a
// loopback one, else 127.0.0.1.
func loopbackAddr(addr string) string {
	if ip := net.ParseIP(addr); ip != nil && ip.IsLoopback() {
		return ip.String()
	}
	return "127.0.0.1"
}

// formatLocalAddr returns the host to listen on for the address of a
// request: none for every interface, the address itself if it is one, and
// the loopback for a name, which is not resolved.
func formatLocalAddr(addr string) string {
	if addr == "" || addr == "*" {
		return ""
	}
	ip := net.ParseIP(addr)
	if ip == nil {
		return "127.0.0.1"
	}
	return ip.String()
}
