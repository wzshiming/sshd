package sshd

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/wzshiming/sshd/internal/tunnel"
	"golang.org/x/crypto/ssh"
)

type HandleChannelFunc func(ctx context.Context, newChan ssh.NewChannel, serverConn *ServerConn)

// registryMu guards registryChannel and registryRequest: a handler may be
// registered while connections are being served.
var registryMu sync.RWMutex

var registryChannel = map[string]HandleChannelFunc{}

// RegistryHandleChannel registers the handler of the channels of a type, for
// every Server of the process. It may be called while connections are served.
func RegistryHandleChannel(name string, fun HandleChannelFunc) {
	registryMu.Lock()
	defer registryMu.Unlock()
	registryChannel[name] = fun
}

func lookupChannel(name string) HandleChannelFunc {
	registryMu.RLock()
	defer registryMu.RUnlock()
	return registryChannel[name]
}

type HandleRequestFunc func(ctx context.Context, req *ssh.Request, serverConn *ServerConn)

var registryRequest = map[string]HandleRequestFunc{}

// RegistryHandleRequest registers the handler of the global requests of a
// type, for every Server of the process. It may be called while connections
// are served.
func RegistryHandleRequest(name string, fun HandleRequestFunc) {
	registryMu.Lock()
	defer registryMu.Unlock()
	registryRequest[name] = fun
}

func lookupRequest(name string) HandleRequestFunc {
	registryMu.RLock()
	defer registryMu.RUnlock()
	return registryRequest[name]
}

// ServerConn Handling for a single incoming connection
type ServerConn struct {
	*ssh.ServerConn
	// BytesPool getting and returning temporary bytes for use by io.CopyBuffer
	BytesPool BytesPool
	// Logger error log
	Logger Logger
	// Newly Request
	Requests <-chan *ssh.Request
	// Newly channel
	Channels <-chan ssh.NewChannel
	// ProxyDial specifies the optional proxyDial function for
	// establishing the transport connection.
	ProxyDial func(context.Context, string, string) (net.Conn, error)
	// ProxyListen specifies the optional proxyListen function for
	// establishing the transport connection.
	ProxyListen func(context.Context, string, string) (net.Listener, error)
	// Default environment
	Environ []string
	// Default workdir
	Dir string
	// Permissions specify the permissions that the user has
	// If nil, then allow all
	Permissions Permissions
	// AcceptEnv reports whether a session may set the environment
	// variable of a name, see Server.AcceptEnv. If nil, then allow all.
	AcceptEnv func(name string) bool
	// GatewayPorts says which addresses a remote forwarding may listen on.
	GatewayPorts GatewayPorts
	// MaxChannels is how many channels the client may have open at once.
	// Zero means no limit.
	MaxChannels int
	// MaxForwards is how many forwardings the client may have asked for
	// and not canceled at once. Zero means no limit.
	MaxForwards int
	// IdleTimeout closes the connection once it has had no channel and no
	// forwarding open for this long. Zero means never.
	IdleTimeout time.Duration
	// KeepAliveInterval is how often the client is asked for an answer, to
	// tell that it is still there. Zero means never.
	KeepAliveInterval time.Duration
	// KeepAliveCountMax is how many answers in a row the client may miss
	// before the connection is closed. Zero means 3.
	KeepAliveCountMax int

	usage *connUsage
}

func NewServerConn(conn net.Conn, config *ssh.ServerConfig) (*ServerConn, error) {
	serverConn, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return nil, err
	}
	return &ServerConn{
		ServerConn: serverConn,
		Requests:   requests,
		Channels:   channels,
		usage:      &connUsage{},
	}, nil
}

// Handle a single established connection
//
// The context the handlers of its channels and requests are given is done
// when Handle returns, which is when the connection ends or ctx is done:
// what they start for the connection is to end with that context.
func (s *ServerConn) Handle(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if s.usage == nil {
		s.usage = &connUsage{}
	}
	s.startIdle()
	defer s.stopIdle()
	if s.KeepAliveInterval > 0 {
		go s.keepAlive(ctx.Done())
	}
	go s.handleRequests(ctx)
	s.handleChannels(ctx)
}

func (s *ServerConn) handleRequests(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case req, ok := <-s.Requests:
			if !ok {
				return
			}
			if handle := lookupRequest(req.Type); handle != nil {
				handle(ctx, req, s)
				continue
			} else if req.WantReply {
				req.Reply(false, nil)
			}
		}
	}
}

func (s *ServerConn) handleChannels(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case newChan, ok := <-s.Channels:
			if !ok {
				return
			}
			chType := newChan.ChannelType()
			if channel := lookupChannel(chType); channel != nil {
				release, ok := s.acquireChannel()
				if !ok {
					if s.Logger != nil {
						s.Logger.Println("channel refused, at MaxChannels or ending:", chType)
					}
					newChan.Reject(ssh.ResourceShortage, "too many channels or connection ending")
					continue
				}
				go func() {
					defer release()
					channel(ctx, newChan, s)
				}()
			} else {
				if s.Logger != nil {
					s.Logger.Println("unknown channel type:", chType)
				}
				newChan.Reject(ssh.UnknownChannelType, "unknown channel type")
			}
		}
	}
}

// DiscardRequests consumes and rejects all requests from the
// passed-in channel.
//
// Deprecated: DiscardRequests serves the handlers of this module, which no
// longer use it, and will be removed.
func DiscardRequests(logger Logger, in <-chan *ssh.Request) {
	tunnel.DiscardRequests(logger, in)
}
