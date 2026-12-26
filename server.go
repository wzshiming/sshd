package sshd

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// Server is accepting connections and handling the details of the SSH protocol
type Server struct {
	// Context is default context
	Context context.Context
	// ConnContext optionally modifies the context used for a new connection,
	// as that of http.Server does: the dials and listens for the connection
	// get the context it returns, or Context if that is nil. The provided ctx
	// is Context.
	ConnContext func(ctx context.Context, conn net.Conn) context.Context
	// ServerConfig SSH Server config
	ServerConfig ssh.ServerConfig
	// Logger error log
	Logger Logger
	// ProxyDial specifies the optional proxyDial function for
	// establishing the transport connection.
	//
	// With the tun package imported it also opens the tunnel devices of
	// "tun@openssh.com" channels: it is called with the network "tun", or
	// "tap" for an Ethernet tunnel, and the unit the client asks for as the
	// address, see tun.DeviceConn.
	// Without a ProxyDial those channels are rejected.
	ProxyDial func(context.Context, string, string) (net.Conn, error)
	// ProxyListen specifies the optional proxyListen function for
	// establishing the transport connection.
	ProxyListen func(context.Context, string, string) (net.Listener, error)
	// UserPermissions are based on the user getting all their permissions
	// If nil, then allow all
	UserPermissions func(user string) Permissions
	// BytesPool getting and returning temporary bytes for use by io.CopyBuffer
	BytesPool BytesPool
	// Default environment
	Environ []string
	// Default workdir
	Dir string
	// HandshakeTimeout is the maximum amount of time allowed to
	// complete the ssh handshake. Zero means no timeout.
	HandshakeTimeout time.Duration

	// AcceptEnv reports whether a session may set the environment variable
	// of a name with an "env" request, as the AcceptEnv option of OpenSSH
	// does; see AcceptEnvPatterns. Variables it refuses are not set, and
	// the request is answered with a failure.
	// If nil, then allow all.
	AcceptEnv func(name string) bool
	// GatewayPorts says which addresses a remote forwarding may listen on.
	// The default lets the client choose.
	GatewayPorts GatewayPorts

	// MaxConnections is how many connections are served at once: one more
	// is closed as it comes in. Zero means no limit.
	MaxConnections int
	// MaxChannels is how many channels a connection may have open at once:
	// sessions, direct forwardings and tunnels. One more is rejected.
	// Zero means no limit.
	MaxChannels int
	// MaxForwards is how many remote forwardings a connection may have at
	// once, of TCP ports and of Unix sockets together. One more is refused.
	// Zero means no limit.
	MaxForwards int

	// IdleTimeout closes a connection once it has had no channel open and
	// no remote forwarding for this long. Zero means never.
	IdleTimeout time.Duration
	// KeepAliveInterval is how often a client is asked for an answer, as
	// the ClientAliveInterval option of OpenSSH does: a connection whose
	// client misses KeepAliveCountMax answers in a row is closed, as the
	// client or the network to it is gone. Zero means never.
	KeepAliveInterval time.Duration
	// KeepAliveCountMax is how many answers in a row a client may miss.
	// Zero means 3.
	KeepAliveCountMax int

	mu        sync.Mutex
	listeners map[*net.Listener]struct{}
	// conns are the connections being served, with the ServerConn of each
	// once its handshake is done.
	conns    map[net.Conn]*ServerConn
	shutdown atomic.Bool
}

// ErrServerClosed is returned by Serve and ListenAndServe once Shutdown or
// Close has been called.
var ErrServerClosed = errors.New("sshd: Server closed")

func NewServer() *Server {
	s := &Server{
		HandshakeTimeout: 10 * time.Second,
	}
	s.Environ = os.Environ()
	if userInfo, err := user.Current(); err == nil {
		s.Dir = userInfo.HomeDir
	}
	return s
}

func (s *Server) context() context.Context {
	if s.Context == nil {
		return context.Background()
	}
	return s.Context
}

// connContext is the context to serve conn with.
func (s *Server) connContext(conn net.Conn) context.Context {
	ctx := s.context()
	if s.ConnContext != nil {
		if connCtx := s.ConnContext(ctx, conn); connCtx != nil {
			return connCtx
		}
	}
	return ctx
}

// ListenAndServe is used to create a listener and serve on it
func (s *Server) ListenAndServe(network, addr string) error {
	l, err := s.proxyListen(s.context(), network, addr)
	if err != nil {
		return err
	}
	return s.Serve(l)
}

func (s *Server) proxyListen(ctx context.Context, network, address string) (net.Listener, error) {
	proxyListen := s.ProxyListen
	if proxyListen == nil {
		var listenConfig net.ListenConfig
		proxyListen = listenConfig.Listen
	}
	return proxyListen(ctx, network, address)
}

// Serve is used to serve connections from a listener
//
// It returns ErrServerClosed once Shutdown or Close is called, which close
// the listener. A temporary error of Accept, as when the process is out of
// file descriptors, is waited out.
func (s *Server) Serve(l net.Listener) error {
	if !s.trackListener(&l, true) {
		l.Close()
		return ErrServerClosed
	}
	defer s.trackListener(&l, false)

	var delay time.Duration
	for {
		conn, err := l.Accept()
		if err != nil {
			if s.shutdown.Load() {
				return ErrServerClosed
			}
			//lint:ignore SA1019 as net/http does, for EMFILE and the like.
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				if delay == 0 {
					delay = 5 * time.Millisecond
				} else if delay *= 2; delay > time.Second {
					delay = time.Second
				}
				if s.Logger != nil {
					s.Logger.Println("accept error:", err, "retrying in", delay)
				}
				select {
				case <-time.After(delay):
				case <-s.context().Done():
					return s.context().Err()
				}
				continue
			}
			return err
		}
		delay = 0
		go s.ServeConn(conn)
	}
}

func (s *Server) trackListener(l *net.Listener, add bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !add {
		delete(s.listeners, l)
		return true
	}
	if s.shutdown.Load() {
		return false
	}
	if s.listeners == nil {
		s.listeners = map[*net.Listener]struct{}{}
	}
	s.listeners[l] = struct{}{}
	return true
}

// trackConn starts serving conn, unless the server is closed or serves as
// many as it may.
func (s *Server) trackConn(conn net.Conn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shutdown.Load() {
		return ErrServerClosed
	}
	if s.MaxConnections > 0 && len(s.conns) >= s.MaxConnections {
		return errors.New("too many connections")
	}
	if s.conns == nil {
		s.conns = map[net.Conn]*ServerConn{}
	}
	s.conns[conn] = nil
	return nil
}

// setConn sets the ServerConn of conn once its handshake is done. It
// reports false if the server is shutting down: the connection is to end.
func (s *Server) setConn(conn net.Conn, c *ServerConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns[conn] = c
	return !s.shutdown.Load()
}

func (s *Server) untrackConn(conn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, conn)
}

// Shutdown shuts the server down gracefully: it closes the listeners, so
// that no connection comes in, closes the connections that are idle, and
// waits for the others to end, which take no new channel nor forwarding
// meanwhile. A connection becomes idle once it has no channel open and no
// remote forwarding.
//
// If ctx is done before they have ended, Shutdown closes them, and
// returns the error of ctx. Serve and ListenAndServe return
// ErrServerClosed at once.
func (s *Server) Shutdown(ctx context.Context) error {
	s.shutdown.Store(true)
	err := s.closeListeners()

	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if s.drainConns() {
			return err
		}
		select {
		case <-ctx.Done():
			s.closeConns()
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Close closes the listeners and all the connections of the server at once.
// Serve and ListenAndServe return ErrServerClosed.
func (s *Server) Close() error {
	s.shutdown.Store(true)
	err := s.closeListeners()
	s.closeConns()
	return err
}

func (s *Server) closeListeners() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for l := range s.listeners {
		if err := (*l).Close(); err != nil && !IsClosedConnError(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Server) closeConns() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for conn := range s.conns {
		conn.Close()
	}
}

// drainConns drains the connections being served, which closes those that
// are idle. It reports whether none is left.
func (s *Server) drainConns() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for conn, c := range s.conns {
		if c == nil {
			// Still in its handshake: nothing is lost with it.
			conn.Close()
			continue
		}
		c.drain()
	}
	return len(s.conns) == 0
}

// ServeConn is used to serve a single connection.
func (s *Server) ServeConn(conn net.Conn) {
	if err := s.trackConn(conn); err != nil {
		conn.Close()
		if s.Logger != nil && err != ErrServerClosed {
			s.Logger.Println("refusing connection:", conn.RemoteAddr(), err)
		}
		return
	}
	defer s.untrackConn(conn)
	ctx := s.connContext(conn)

	// Bound the handshake so a stalled client cannot hold the
	// goroutine and fd forever.
	if t := s.HandshakeTimeout; t > 0 {
		conn.SetDeadline(time.Now().Add(t))
	}
	c, err := NewServerConn(conn, &s.ServerConfig)
	if err != nil {
		defer conn.Close()
		if s.Logger != nil {
			s.Logger.Println("unable to negotiate ssh:", err)
		}
		return
	}
	defer c.Close()

	if s.HandshakeTimeout > 0 {
		conn.SetDeadline(time.Time{})
	}
	c.ProxyDial = s.ProxyDial
	c.ProxyListen = s.ProxyListen
	c.Logger = s.Logger
	c.BytesPool = s.BytesPool
	// Copy so per-connection env changes don't leak to other connections.
	c.Environ = append([]string(nil), s.Environ...)
	c.Dir = s.Dir
	if s.UserPermissions != nil {
		c.Permissions = s.UserPermissions(c.ServerConn.User())
	}
	c.AcceptEnv = s.AcceptEnv
	c.GatewayPorts = s.GatewayPorts
	c.MaxChannels = s.MaxChannels
	c.MaxForwards = s.MaxForwards
	c.IdleTimeout = s.IdleTimeout
	c.KeepAliveInterval = s.KeepAliveInterval
	c.KeepAliveCountMax = s.KeepAliveCountMax
	if !s.setConn(conn, c) {
		// Shutdown is under way, and found it in its handshake.
		c.drain()
	}
	c.Handle(ctx)
}

func GetHostkey(key string) (ssh.Signer, error) {
	f, err := os.ReadFile(key)
	if err != nil {
		return nil, err
	}
	return ParseHostkey(f)
}

func ParseHostkey(keyData []byte) (ssh.Signer, error) {
	return ssh.ParsePrivateKey(keyData)
}

func RandomHostkey() (ssh.Signer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromSigner(key)
}

type Authorized struct {
	Data map[string]map[string]string
}

func (a *Authorized) Allow(pk ssh.PublicKey) (bool, string) {
	pks, ok := a.Data[pk.Type()]
	if !ok {
		return false, ""
	}
	comment, ok := pks[FormatPublicKey(pk)]
	return ok, comment
}

func GetAuthorizedFile(authorized string) (*Authorized, error) {
	f, err := os.Open(authorized)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return ParseAuthorized(f)
}

// ParseAuthorized reads the keys of an authorized_keys file. Lines that hold
// no key are skipped, and so are the options in front of a key: a key is
// allowed whatever its line restricts it to.
func ParseAuthorized(r io.Reader) (*Authorized, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	keys := map[string]map[string]string{}
	for len(data) > 0 {
		key, cmt, _, rest, err := ssh.ParseAuthorizedKey(data)
		if err != nil {
			// No key in what is left.
			break
		}
		keyType := key.Type()
		if keys[keyType] == nil {
			keys[keyType] = map[string]string{}
		}
		keys[keyType][FormatPublicKey(key)] = cmt
		data = rest
	}
	return &Authorized{keys}, nil
}

func FormatPublicKey(pk ssh.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pk.Marshal())
}
