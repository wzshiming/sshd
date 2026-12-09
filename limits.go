package sshd

import (
	"fmt"
	"path"
	"sync"
	"time"
)

// GatewayPorts says which addresses a remote forwarding ("tcpip-forward",
// "ssh -R") may listen on, as the GatewayPorts option of OpenSSH does.
type GatewayPorts int

const (
	// GatewayPortsClientSpecified listens on the address the client asks
	// for: an empty address or "*" is every interface. It is the default.
	GatewayPortsClientSpecified GatewayPorts = iota
	// GatewayPortsLoopback listens on a loopback address whatever the
	// client asks for, so that only the host itself reaches the forward:
	// the loopback address the client asks for, else 127.0.0.1.
	GatewayPortsLoopback
	// GatewayPortsAny listens on every interface whatever the client asks
	// for.
	GatewayPortsAny
)

// ParseGatewayPorts parses the values of the GatewayPorts option of OpenSSH:
// "no", "yes" and "clientspecified".
func ParseGatewayPorts(s string) (GatewayPorts, error) {
	switch s {
	case "clientspecified":
		return GatewayPortsClientSpecified, nil
	case "no":
		return GatewayPortsLoopback, nil
	case "yes":
		return GatewayPortsAny, nil
	}
	return 0, fmt.Errorf("invalid gateway ports %q: want no, yes or clientspecified", s)
}

// AcceptEnvPatterns returns a function for the AcceptEnv of a Server that
// accepts the names of environment variables that match one of patterns, as
// the AcceptEnv option of OpenSSH does: "*" matches any run of characters,
// "?" any one, as in path.Match. With no pattern no variable is accepted.
func AcceptEnvPatterns(patterns ...string) (func(name string) bool, error) {
	for _, p := range patterns {
		if _, err := path.Match(p, ""); err != nil {
			return nil, fmt.Errorf("invalid environment pattern %q: %w", p, err)
		}
	}
	patterns = append([]string(nil), patterns...)
	return func(name string) bool {
		for _, p := range patterns {
			if ok, _ := path.Match(p, name); ok {
				return true
			}
		}
		return false
	}, nil
}

// connUsage is what a connection has open: the channels the client opened
// and the forwardings it asked for. A connection without either is idle.
type connUsage struct {
	mu       sync.Mutex
	channels int
	forwards int
	// draining is set once the connection is to end: it takes nothing more.
	draining bool
	// idle closes the connection once it has been idle for idleTimeout.
	idle        *time.Timer
	idleTimeout time.Duration
}

// acquire counts one more in count, unless it is at max or the connection
// is ending. The release it returns may be called more than once.
func (u *connUsage) acquire(count *int, max int) (release func(), ok bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.draining || (max > 0 && *count >= max) {
		return nil, false
	}
	*count++
	if u.idle != nil {
		u.idle.Stop()
	}
	return sync.OnceFunc(func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		*count--
		if u.channels+u.forwards == 0 && u.idle != nil && !u.draining {
			u.idle.Reset(u.idleTimeout)
		}
	}), true
}

// AcquireForward counts a forwarding the client asked for against the
// MaxForwards of the connection, and keeps the connection from being idle
// until release is called. It reports false if the connection has as many
// as it may have, or is ending. release may be called more than once.
func (s *ServerConn) AcquireForward() (release func(), ok bool) {
	return s.usage.acquire(&s.usage.forwards, s.MaxForwards)
}

func (s *ServerConn) acquireChannel() (release func(), ok bool) {
	return s.usage.acquire(&s.usage.channels, s.MaxChannels)
}

// startIdle starts closing the connection once it has been idle for its
// IdleTimeout, if it has one.
func (s *ServerConn) startIdle() {
	if s.IdleTimeout <= 0 {
		return
	}
	u := s.usage
	u.mu.Lock()
	defer u.mu.Unlock()
	u.idleTimeout = s.IdleTimeout
	u.idle = time.AfterFunc(s.IdleTimeout, func() {
		u.mu.Lock()
		// Taken into use as the timer fired.
		if u.channels+u.forwards > 0 || u.draining {
			u.mu.Unlock()
			return
		}
		u.draining = true
		u.mu.Unlock()
		if s.Logger != nil {
			s.Logger.Println("closing idle connection:", s.RemoteAddr())
		}
		s.Close()
	})
	if u.channels+u.forwards > 0 {
		u.idle.Stop()
	}
}

// stopIdle stops what startIdle started, as the connection has ended.
func (s *ServerConn) stopIdle() {
	u := s.usage
	u.mu.Lock()
	defer u.mu.Unlock()
	u.draining = true
	if u.idle != nil {
		u.idle.Stop()
	}
}

// drain makes the connection take no more channels and forwardings, and
// closes it if it is idle.
func (s *ServerConn) drain() {
	u := s.usage
	u.mu.Lock()
	u.draining = true
	idle := u.channels+u.forwards == 0
	u.mu.Unlock()
	if idle {
		s.Close()
	}
}

// keepAlive asks the client for an answer every KeepAliveInterval, and closes
// the connection once KeepAliveCountMax intervals in a row have gone by
// without the answer: the client, or the network to it, is gone.
//
// One request at most is in flight: one sent while the previous is still
// unanswered would only queue up behind it.
func (s *ServerConn) keepAlive(done <-chan struct{}) {
	max := s.KeepAliveCountMax
	if max <= 0 {
		max = 3
	}
	ticker := time.NewTicker(s.KeepAliveInterval)
	defer ticker.Stop()
	answered := make(chan error, 1)
	pending := false
	missed := 0
	for {
		select {
		case <-done:
			return
		case err := <-answered:
			pending = false
			if err != nil {
				// The connection is gone.
				return
			}
			missed = 0
		case <-ticker.C:
			if pending {
				missed++
				if missed >= max {
					if s.Logger != nil {
						s.Logger.Println("closing unresponsive connection:", s.RemoteAddr())
					}
					s.Close()
					return
				}
				continue
			}
			pending = true
			go func() {
				// A client that does not know the request answers that it
				// does not: an answer all the same.
				_, _, err := s.SendRequest("keepalive@openssh.com", true, nil)
				answered <- err
			}()
		}
	}
}
