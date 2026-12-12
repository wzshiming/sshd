package streamlocalforward

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/wzshiming/sshd"
	"github.com/wzshiming/sshd/internal/accept"
	"github.com/wzshiming/sshd/internal/tunnel"
	"golang.org/x/crypto/ssh"
)

// StreamLocalForward Handling for a single incoming connection
type StreamLocalForward struct {
	mut     sync.Mutex
	cancels map[cancelKey]*forward
}

// cancelKey scopes a forwarded socket path to its connection so one
// connection cannot cancel another connection's forward.
type cancelKey struct {
	conn *sshd.ServerConn
	path string
}

// forward is one socket listened on for a connection.
type forward struct {
	listener net.Listener
	// done releases what the forward counts against the connection.
	done func()
	// path is the path the client asked to be listened on, as it asked.
	path string
}

func (s *StreamLocalForward) forwardListener(ctx context.Context, serverConn *sshd.ServerConn, f *forward) {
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

func (s *StreamLocalForward) forward(ctx context.Context, serverConn *sshd.ServerConn, f *forward, conn net.Conn) {
	// The path is the one of the request: a client finds the forward by it.
	resp := sshd.ForwardedStreamLocalPayload{
		SocketPath: f.path,
	}

	data := ssh.Marshal(resp)
	chans, reqs, err := serverConn.OpenChannel("forwarded-streamlocal@openssh.com", data)
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("OpenChannel:", err)
		}
		conn.Close()
		return
	}

	s.tunnel(ctx, serverConn, conn, chans, reqs)
}

func (s *StreamLocalForward) tunnel(ctx context.Context, serverConn *sshd.ServerConn, conn net.Conn, chans ssh.Channel, reqs <-chan *ssh.Request) {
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

func (s *StreamLocalForward) Forward(ctx context.Context, req *ssh.Request, serverConn *sshd.ServerConn) {
	m := sshd.StreamLocalChannelForwardMsg{}
	err := ssh.Unmarshal(req.Payload, &m)
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("Unmarshal:", err)
		}
		req.Reply(false, nil)
		return
	}

	if serverConn.Permissions != nil && !serverConn.Permissions.Allow(name, m.SocketPath) {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("prohibited:", name, m.SocketPath)
		}
		req.Reply(false, nil)
		return
	}

	s.cancelPath(serverConn, m.SocketPath)

	done, ok := serverConn.AcquireForward()
	if !ok {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("forward refused, at MaxForwards or ending:", name, m.SocketPath)
		}
		req.Reply(false, nil)
		return
	}

	listener, err := s.proxyListen(ctx, serverConn, "unix", m.SocketPath)
	if err != nil {
		done()
		if serverConn.Logger != nil {
			serverConn.Logger.Println("Listen:", err)
		}
		req.Reply(false, nil)
		return
	}

	f := &forward{listener: listener, done: done, path: m.SocketPath}
	s.setCancelPath(serverConn, f)
	go s.forwardListener(ctx, serverConn, f)

	req.Reply(true, nil)
}

func (s *StreamLocalForward) proxyListen(ctx context.Context, serverConn *sshd.ServerConn, network, address string) (net.Listener, error) {
	proxyListen := serverConn.ProxyListen
	if proxyListen == nil {
		var listenConfig net.ListenConfig
		proxyListen = listenConfig.Listen
	}
	return proxyListen(ctx, network, address)
}

func (s *StreamLocalForward) Cancel(ctx context.Context, req *ssh.Request, serverConn *sshd.ServerConn) {
	m := sshd.StreamLocalChannelForwardMsg{}
	err := ssh.Unmarshal(req.Payload, &m)
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("Unmarshal:", err)
		}
		req.Reply(false, nil)
		return
	}

	if serverConn.Permissions != nil && !serverConn.Permissions.Allow(name, m.SocketPath) {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("prohibited:", name, m.SocketPath)
		}
		req.Reply(false, nil)
		return
	}

	s.cancelPath(serverConn, m.SocketPath)
	req.Reply(true, nil)
}

func (s *StreamLocalForward) cancelPath(serverConn *sshd.ServerConn, path string) {
	s.mut.Lock()
	defer s.mut.Unlock()
	key := cancelKey{serverConn, path}
	if f, ok := s.cancels[key]; ok {
		f.listener.Close()
		f.done()
		delete(s.cancels, key)
	}
}

func (s *StreamLocalForward) setCancelPath(serverConn *sshd.ServerConn, f *forward) {
	s.mut.Lock()
	defer s.mut.Unlock()
	if s.cancels == nil {
		s.cancels = map[cancelKey]*forward{}
	}
	key := cancelKey{serverConn, f.path}
	if old, ok := s.cancels[key]; ok {
		old.listener.Close()
		old.done()
	}
	s.cancels[key] = f
}

// release closes a forward that is over, and forgets it unless another has
// taken its path since.
func (s *StreamLocalForward) release(serverConn *sshd.ServerConn, f *forward) {
	f.listener.Close()
	f.done()
	s.mut.Lock()
	defer s.mut.Unlock()
	key := cancelKey{serverConn, f.path}
	if s.cancels[key] == f {
		delete(s.cancels, key)
	}
}
