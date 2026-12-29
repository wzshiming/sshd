// Package sshdtest has what the tests of this module share: a client of a
// server under test, and a Logger and Permissions to give that server.
package sshdtest

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/sshd"
	"golang.org/x/crypto/ssh"
)

// Timeout is how long a test waits for what it expects to happen.
const Timeout = 5 * time.Second

// Serve serves a listener of its own with srv, which is made to let every
// client in, and returns the address of the listener.
func Serve(t testing.TB, srv *sshd.Server) string {
	t.Helper()
	ln := Listen(t, srv)
	go srv.Serve(ln)
	return ln.Addr().String()
}

// Listen makes srv let every client in, and returns a listener for it to
// serve.
func Listen(t testing.TB, srv *sshd.Server) net.Listener {
	t.Helper()
	key, err := sshd.RandomHostkey()
	if err != nil {
		t.Fatal(err)
	}
	srv.ServerConfig.NoClientAuth = true
	srv.ServerConfig.AddHostKey(key)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// ClientConfig is the configuration of the clients of a server under test.
func ClientConfig() *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:            "u",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         Timeout,
	}
}

// Dial serves srv as Serve does and returns a client of it.
func Dial(t testing.TB, srv *sshd.Server) *ssh.Client {
	t.Helper()
	cli, err := ssh.Dial("tcp", Serve(t, srv), ClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close() })
	return cli
}

// DialConn is Dial for a test that answers the channels and the requests of
// the server itself: both must be received, or the connection stalls.
func DialConn(t testing.TB, srv *sshd.Server) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request) {
	t.Helper()
	addr := Serve(t, srv)
	nc, err := net.DialTimeout("tcp", addr, Timeout)
	if err != nil {
		t.Fatal(err)
	}
	conn, chans, reqs, err := ssh.NewClientConn(nc, addr, ClientConfig())
	if err != nil {
		nc.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn, chans, reqs
}

// Await returns what f returns, and fails the test if f takes longer than
// Timeout. f runs on another goroutine and must not fail the test itself.
func Await[T any](t testing.TB, what string, f func() T) T {
	t.Helper()
	done := make(chan T, 1)
	go func() { done <- f() }()
	select {
	case v := <-done:
		return v
	case <-time.After(Timeout):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

// Eventually fails the test unless cond becomes true within Timeout.
func Eventually(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(Timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Logs is a Logger that keeps what it is given.
type Logs struct {
	mu    sync.Mutex
	lines []string
}

func (l *Logs) Println(v ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintln(v...))
}

func (l *Logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "")
}

// Permissions is a function as the Permissions of a user.
type Permissions func(req, args string) bool

func (p Permissions) Allow(req, args string) bool { return p(req, args) }

// Asked is a Permissions that answers allow to everything it is asked, and
// keeps what that was.
type Asked struct {
	// Allowed is the answer to everything.
	Allowed bool

	mu    sync.Mutex
	asked []string
}

func (a *Asked) Allow(req, args string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked = append(a.asked, req+" "+args)
	return a.Allowed
}

// List returns what was asked, each as the request, a space and its
// arguments.
func (a *Asked) List() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.asked...)
}

// For returns a as the UserPermissions of a server.
func (a *Asked) For(string) sshd.Permissions { return a }

type closeWriter interface {
	CloseWrite() error
}

// Closing is a connection that tells when it is closed. Its CloseWrite is
// that of the connection it wraps.
type Closing struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

// NotifyClose wraps conn, which has a CloseWrite method.
func NotifyClose(conn net.Conn) *Closing {
	return &Closing{Conn: conn, closed: make(chan struct{})}
}

func (c *Closing) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (c *Closing) CloseWrite() error {
	return c.Conn.(closeWriter).CloseWrite()
}

// Closed is closed once Close is called.
func (c *Closing) Closed() <-chan struct{} {
	return c.closed
}
