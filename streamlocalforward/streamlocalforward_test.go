//go:build unix

package streamlocalforward_test

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/wzshiming/sshd"
	"github.com/wzshiming/sshd/internal/sshdtest"
	_ "github.com/wzshiming/sshd/streamlocalforward"
	"golang.org/x/crypto/ssh"
)

// echo serves ln by sending back what each connection sends.
func echo(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			io.Copy(c, c)
		}()
	}
}

func dial(t *testing.T, path string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("unix", path, sshdtest.Timeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(sshdtest.Timeout))
	return conn
}

func roundTrip(t *testing.T, conn net.Conn) {
	t.Helper()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("no echo through the forward: %v", err)
	}
	if string(buf) != "ping" {
		t.Errorf("read %q, want %q", buf, "ping")
	}
}

// gone reports whether the socket of a forward was removed.
func gone(path string) bool {
	_, err := os.Stat(path)
	return os.IsNotExist(err)
}

func TestStreamLocalForward(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sock")
	cli := sshdtest.Dial(t, sshd.NewServer())
	ln, err := cli.ListenUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go echo(ln)

	// More than one connection: the forward outlives the first.
	for range 3 {
		roundTrip(t, dial(t, path))
	}
}

func TestStreamLocalForwardCancel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sock")
	cli := sshdtest.Dial(t, sshd.NewServer())
	ln, err := cli.ListenUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	if gone(path) {
		t.Fatal("the server does not listen on the socket")
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	sshdtest.Eventually(t, "the socket to be removed", func() bool { return gone(path) })
}

// A client that goes without cancelling its forwards leaves none behind.
func TestStreamLocalForwardEndsWithConnection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sock")
	cli := sshdtest.Dial(t, sshd.NewServer())
	if _, err := cli.ListenUnix(path); err != nil {
		t.Fatal(err)
	}

	cli.Close()
	sshdtest.Eventually(t, "the socket to be removed", func() bool { return gone(path) })
}

// A connection the client refuses is closed, and the forward goes on.
func TestStreamLocalForwardRefusedChannel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sock")
	conn, chans, reqs := sshdtest.DialConn(t, sshd.NewServer())
	go ssh.DiscardRequests(reqs)

	ok, _, err := conn.SendRequest("streamlocal-forward@openssh.com", true, ssh.Marshal(sshd.StreamLocalChannelForwardMsg{SocketPath: path}))
	if err != nil || !ok {
		t.Fatalf("streamlocal-forward: %v, %v", ok, err)
	}

	// The client refuses the first connection and echoes the second.
	payloads := make(chan []byte, 2)
	go func() {
		refused := false
		for newChan := range chans {
			payloads <- newChan.ExtraData()
			if !refused {
				refused = true
				newChan.Reject(ssh.ConnectionFailed, "refused")
				continue
			}
			ch, reqs, err := newChan.Accept()
			if err != nil {
				return
			}
			go ssh.DiscardRequests(reqs)
			go func() {
				defer ch.Close()
				io.Copy(ch, ch)
			}()
		}
	}()

	first := dial(t, path)
	if _, err := first.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("the refused connection read %v, want io.EOF", err)
	}

	roundTrip(t, dial(t, path))

	// Both were announced as connections to what the client asked for.
	<-payloads
	var got sshd.ForwardedStreamLocalPayload
	if err := ssh.Unmarshal(<-payloads, &got); err != nil {
		t.Fatal(err)
	}
	if got.SocketPath != path {
		t.Errorf("the connection was announced for %q, want %q", got.SocketPath, path)
	}
}

func TestStreamLocalForwardProhibited(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sock")
	asked := &sshdtest.Asked{}
	srv := sshd.NewServer()
	srv.UserPermissions = asked.For
	cli := sshdtest.Dial(t, srv)

	if ln, err := cli.ListenUnix(path); err == nil {
		ln.Close()
		t.Fatal("a prohibited forward was set up")
	}
	if !gone(path) {
		t.Error("a prohibited forward left a socket")
	}
	if got, want := asked.List(), []string{"streamlocal-forward " + path}; !reflect.DeepEqual(got, want) {
		t.Errorf("permissions were asked %q, want %q", got, want)
	}
}

// Forwards of sockets count against MaxForwards as those of ports do.
func TestStreamLocalForwardMaxForwards(t *testing.T) {
	srv := sshd.NewServer()
	srv.MaxForwards = 1
	cli := sshdtest.Dial(t, srv)
	dir := t.TempDir()
	ln, err := cli.ListenUnix(filepath.Join(dir, "first"))
	if err != nil {
		t.Fatal(err)
	}
	if other, err := cli.ListenUnix(filepath.Join(dir, "second")); err == nil {
		other.Close()
		t.Fatal("a forward beyond MaxForwards was listened on")
	}

	// A canceled one makes room for another at once.
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	ln, err = cli.ListenUnix(filepath.Join(dir, "third"))
	if err != nil {
		t.Fatalf("no room after a cancel: %v", err)
	}
	ln.Close()
}

type streamLocalMsg struct {
	SocketPath string
}

// A path the connection forwards already is refused, and the forward it has
// goes on.
func TestStreamLocalForwardAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sock")
	cli := sshdtest.Dial(t, sshd.NewServer())
	ln, err := cli.ListenUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	go echo(ln)
	ok, _, err := cli.SendRequest("streamlocal-forward@openssh.com", true, ssh.Marshal(streamLocalMsg{path}))
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("a path forwarded already was forwarded again")
	}
	roundTrip(t, dial(t, path))
}

// Canceling a forward the connection does not have fails.
func TestStreamLocalForwardCancelUnknown(t *testing.T) {
	cli := sshdtest.Dial(t, sshd.NewServer())
	ok, _, err := cli.SendRequest("cancel-streamlocal-forward@openssh.com", true, ssh.Marshal(streamLocalMsg{filepath.Join(t.TempDir(), "none")}))
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("canceling no forward succeeded")
	}
}
