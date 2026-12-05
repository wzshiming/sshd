package sshd

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"io"
	"net"
	"os"
	"os/user"
	"time"

	"golang.org/x/crypto/ssh"
)

// Server is accepting connections and handling the details of the SSH protocol
type Server struct {
	// Context is default context
	Context context.Context
	// ServerConfig SSH Server config
	ServerConfig ssh.ServerConfig
	// Logger error log
	Logger Logger
	// ProxyDial specifies the optional proxyDial function for
	// establishing the transport connection.
	ProxyDial func(context.Context, string, string) (net.Conn, error)
	// ProxyListen specifies the optional proxyListen function for
	// establishing the transport connection.
	ProxyListen func(context.Context, string, string) (net.Listener, error)
	// OpenTun opens the tunnel device a "tun@openssh.com" channel forwards
	// to; the tun package must be imported for the channel to be served.
	// mode is TunModePointToPoint and unit the device the client asks for,
	// TunUnitAny for any. Each Read of the device returns one IP packet and
	// each Write takes one; the device is closed as the channel ends.
	// If nil, the channel is rejected.
	OpenTun func(ctx context.Context, mode, unit uint32) (io.ReadWriteCloser, error)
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
}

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
func (s *Server) Serve(l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		go s.ServeConn(conn)
	}
}

// ServeConn is used to serve a single connection.
func (s *Server) ServeConn(conn net.Conn) {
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
	c.OpenTun = s.OpenTun
	c.Logger = s.Logger
	c.BytesPool = s.BytesPool
	// Copy so per-connection env changes don't leak to other connections.
	c.Environ = append([]string(nil), s.Environ...)
	c.Dir = s.Dir
	if s.UserPermissions != nil {
		c.Permissions = s.UserPermissions(c.ServerConn.User())
	}
	c.Handle(s.context())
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

func ParseAuthorized(r io.Reader) (*Authorized, error) {
	keys := map[string]map[string]string{}
	read := bufio.NewReader(r)
	for {
		line, _, err := read.ReadLine()
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
		if key, cmt, _, _, err := ssh.ParseAuthorizedKey(line); err == nil {
			keyType := key.Type()
			if keys[keyType] == nil {
				keys[keyType] = map[string]string{}
			}
			keys[keyType][FormatPublicKey(key)] = cmt
		}
	}
	return &Authorized{keys}, nil
}

func FormatPublicKey(pk ssh.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pk.Marshal())
}
