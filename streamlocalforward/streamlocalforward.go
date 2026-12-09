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

	// A path asked for again is refused, as OpenSSH does: the forward the
	// client has is not to end behind its back.
	if s.has(cancelKey{serverConn, m.SocketPath}) {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("forward refused, already forwarded:", name, m.SocketPath)
		}
		req.Reply(false, nil)
		return
	}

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
	if !s.add(serverConn, f) {
		listener.Close()
		done()
		if serverConn.Logger != nil {
			serverConn.Logger.Println("forward refused, already forwarded:", name, m.SocketPath)
		}
		req.Reply(false, nil)
		return
	}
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

	// Only a forward the connection has is canceled, and the client is
	// told so.
	req.Reply(s.cancel(cancelKey{serverConn, m.SocketPath}), nil)
}

func (s *StreamLocalForward) has(key cancelKey) bool {
	s.mut.Lock()
	defer s.mut.Unlock()
	_, ok := s.cancels[key]
	return ok
}

// cancel ends the forward of key, and reports whether there was one.
func (s *StreamLocalForward) cancel(key cancelKey) bool {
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
// connection has a forward of the same path already.
func (s *StreamLocalForward) add(serverConn *sshd.ServerConn, f *forward) bool {
	s.mut.Lock()
	defer s.mut.Unlock()
	if s.cancels == nil {
		s.cancels = map[cancelKey]*forward{}
	}
	key := cancelKey{serverConn, f.path}
	if _, ok := s.cancels[key]; ok {
		return false
	}
	s.cancels[key] = f
	return true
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
