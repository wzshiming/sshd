package sshd_test

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/wzshiming/sshd"
	"github.com/wzshiming/sshd/internal/sshdtest"
	"golang.org/x/crypto/ssh"
)

// holdChannel is a channel that stays open until the client closes it.
const holdChannel = "hold@sshdtest"

func init() {
	sshd.RegistryHandleChannel(holdChannel, func(ctx context.Context, newChan ssh.NewChannel, _ *sshd.ServerConn) {
		ch, reqs, err := newChan.Accept()
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		defer ch.Close()
		go func() {
			<-ctx.Done()
			ch.Close()
		}()
		io.Copy(io.Discard, ch)
	})
}

func hold(t *testing.T, cli ssh.Conn) ssh.Channel {
	t.Helper()
	ch, reqs, err := cli.OpenChannel(holdChannel, nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	return ch
}

// waitClosed fails the test unless the connection of cli ends within
// Timeout.
func waitClosed(t *testing.T, cli ssh.Conn, what string) {
	t.Helper()
	sshdtest.Await(t, what, func() error { return cli.Wait() })
}

func alive(t *testing.T, cli ssh.Conn) {
	t.Helper()
	// Any answer will do: the server answers unknown requests too.
	err := sshdtest.Await(t, "an answer", func() error {
		_, _, err := cli.SendRequest("ping@sshdtest", true, nil)
		return err
	})
	if err != nil {
		t.Fatalf("the connection was closed: %v", err)
	}
}

func TestMaxConnections(t *testing.T) {
	srv := sshd.NewServer()
	srv.MaxConnections = 1
	addr := sshdtest.Serve(t, srv)
	config := sshdtest.ClientConfig()

	first, err := ssh.Dial("tcp", addr, config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ssh.Dial("tcp", addr, config); err == nil {
		t.Fatal("a connection beyond MaxConnections was served")
	}

	// The one that ends makes room for another.
	first.Close()
	sshdtest.Eventually(t, "room for a connection", func() bool {
		cli, err := ssh.Dial("tcp", addr, config)
		if err != nil {
			return false
		}
		cli.Close()
		return true
	})
}

func TestMaxChannels(t *testing.T) {
	srv := sshd.NewServer()
	srv.MaxChannels = 2
	cli := sshdtest.Dial(t, srv)
	first := hold(t, cli)
	hold(t, cli)

	_, _, err := cli.OpenChannel(holdChannel, nil)
	var open *ssh.OpenChannelError
	if !errors.As(err, &open) || open.Reason != ssh.ResourceShortage {
		t.Fatalf("OpenChannel: %v, want a ResourceShortage rejection", err)
	}

	first.Close()
	sshdtest.Eventually(t, "room for a channel", func() bool {
		ch, reqs, err := cli.OpenChannel(holdChannel, nil)
		if err != nil {
			return false
		}
		go ssh.DiscardRequests(reqs)
		ch.Close()
		return true
	})
}

func TestIdleTimeout(t *testing.T) {
	srv := sshd.NewServer()
	// Long enough for the channel to be opened before it runs out, also in
	// a slow test.
	srv.IdleTimeout = 500 * time.Millisecond
	cli := sshdtest.Dial(t, srv)

	// In use, it is kept however long.
	ch := hold(t, cli)
	time.Sleep(3 * srv.IdleTimeout)
	alive(t, cli)

	ch.Close()
	waitClosed(t, cli, "the idle connection to be closed")
}

func TestKeepAlive(t *testing.T) {
	srv := sshd.NewServer()
	srv.KeepAliveInterval = 50 * time.Millisecond
	srv.KeepAliveCountMax = 4

	// A client that answers is kept.
	cli := sshdtest.Dial(t, srv)
	time.Sleep(10 * srv.KeepAliveInterval)
	alive(t, cli)

	// A client that does not is let go.
	conn, _, _ := sshdtest.DialConn(t, srv)
	waitClosed(t, conn, "the unresponsive connection to be closed")
}

func TestShutdown(t *testing.T) {
	srv := sshd.NewServer()
	ln := sshdtest.Listen(t, srv)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()

	config := sshdtest.ClientConfig()
	idle, err := ssh.Dial("tcp", ln.Addr().String(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	busy, err := ssh.Dial("tcp", ln.Addr().String(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	ch := hold(t, busy)

	shutdown := make(chan error, 1)
	go func() { shutdown <- srv.Shutdown(context.Background()) }()

	if err := sshdtest.Await(t, "Serve to return", func() error { return <-served }); err != sshd.ErrServerClosed {
		t.Errorf("Serve: %v, want ErrServerClosed", err)
	}
	waitClosed(t, idle, "the idle connection to be closed")

	// The busy one takes no more, and is waited for.
	if _, _, err := busy.OpenChannel(holdChannel, nil); err == nil {
		t.Error("a channel was opened during Shutdown")
	}
	select {
	case err := <-shutdown:
		t.Fatalf("Shutdown returned with a busy connection: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	ch.Close()
	if err := sshdtest.Await(t, "Shutdown to return", func() error { return <-shutdown }); err != nil {
		t.Errorf("Shutdown: %v", err)
	}
	waitClosed(t, busy, "the drained connection to be closed")

	if err := srv.Serve(ln); err != sshd.ErrServerClosed {
		t.Errorf("Serve after Shutdown: %v, want ErrServerClosed", err)
	}
}

// A Shutdown that runs out of time closes what is left.
func TestShutdownContext(t *testing.T) {
	srv := sshd.NewServer()
	cli := sshdtest.Dial(t, srv)
	hold(t, cli)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := srv.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Shutdown: %v, want DeadlineExceeded", err)
	}
	waitClosed(t, cli, "the connection to be closed")
}

func TestClose(t *testing.T) {
	srv := sshd.NewServer()
	cli := sshdtest.Dial(t, srv)
	hold(t, cli)
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, cli, "the connection to be closed")
}

// temporaryListener fails its first Accepts with a temporary error.
type temporaryListener struct {
	net.Listener
	fails int
}

type temporaryError struct{}

func (temporaryError) Error() string   { return "temporary" }
func (temporaryError) Timeout() bool   { return false }
func (temporaryError) Temporary() bool { return true }

func (l *temporaryListener) Accept() (net.Conn, error) {
	if l.fails > 0 {
		l.fails--
		return nil, temporaryError{}
	}
	return l.Listener.Accept()
}

// Serve waits out a temporary error of Accept, as one for too many open
// files, instead of ending.
func TestServeTemporaryError(t *testing.T) {
	srv := sshd.NewServer()
	ln := sshdtest.Listen(t, srv)
	defer srv.Close()
	go srv.Serve(&temporaryListener{Listener: ln, fails: 3})

	cli, err := ssh.Dial("tcp", ln.Addr().String(), sshdtest.ClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	cli.Close()
}

func TestParseGatewayPorts(t *testing.T) {
	for in, want := range map[string]sshd.GatewayPorts{
		"clientspecified": sshd.GatewayPortsClientSpecified,
		"no":              sshd.GatewayPortsLoopback,
		"yes":             sshd.GatewayPortsAny,
	} {
		got, err := sshd.ParseGatewayPorts(in)
		if err != nil || got != want {
			t.Errorf("ParseGatewayPorts(%q) = %v, %v, want %v", in, got, err, want)
		}
	}
	if _, err := sshd.ParseGatewayPorts(""); err == nil {
		t.Error("ParseGatewayPorts took an invalid value")
	}
}

func TestAcceptEnvPatterns(t *testing.T) {
	accept, err := sshd.AcceptEnvPatterns("LANG", "LC_*")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"LANG":       true,
		"LC_ALL":     true,
		"LC_":        true,
		"LANGUAGE":   false,
		"LD_PRELOAD": false,
		"PATH":       false,
	} {
		if got := accept(name); got != want {
			t.Errorf("accept(%q) = %v, want %v", name, got, want)
		}
	}

	none, err := sshd.AcceptEnvPatterns()
	if err != nil {
		t.Fatal(err)
	}
	if none("LANG") {
		t.Error("no pattern accepted a variable")
	}

	if _, err := sshd.AcceptEnvPatterns("["); err == nil {
		t.Error("AcceptEnvPatterns took an invalid pattern")
	}
}
