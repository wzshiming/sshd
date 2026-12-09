//go:build unix

package directstreamlocal_test

import (
	"errors"
	"io"
	"net"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/wzshiming/sshd"
	_ "github.com/wzshiming/sshd/directstreamlocal"
	"github.com/wzshiming/sshd/internal/sshdtest"
	"golang.org/x/crypto/ssh"
)

// serve accepts the connections of a socket of its own, hands each to
// handle and closes it after. It returns the path of the socket.
func serve(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handle(c)
			}()
		}
	}()
	return path
}

func TestDirectStreamLocal(t *testing.T) {
	path := serve(t, func(c net.Conn) { io.Copy(c, c) })
	cli := sshdtest.Dial(t, sshd.NewServer())
	conn, err := cli.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	err = sshdtest.Await(t, "the echo", func() error {
		_, err := io.ReadFull(conn, buf)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Errorf("read %q, want %q", buf, "ping")
	}
}

// A client that is done sending still gets the answer to what it sent.
func TestDirectStreamLocalHalfClose(t *testing.T) {
	path := serve(t, func(c net.Conn) {
		req, err := io.ReadAll(c)
		if err != nil {
			return
		}
		c.Write(append([]byte("re: "), req...))
	})
	cli := sshdtest.Dial(t, sshd.NewServer())
	conn, err := cli.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var got []byte
	err = sshdtest.Await(t, "the answer", func() (err error) {
		got, err = io.ReadAll(conn)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "re: ping" {
		t.Errorf("read %q, want %q", got, "re: ping")
	}
}

func TestDirectStreamLocalProhibited(t *testing.T) {
	path := serve(t, func(c net.Conn) { io.Copy(c, c) })
	asked := &sshdtest.Asked{}
	srv := sshd.NewServer()
	srv.UserPermissions = asked.For
	cli := sshdtest.Dial(t, srv)

	_, err := cli.Dial("unix", path)
	var open *ssh.OpenChannelError
	if !errors.As(err, &open) || open.Reason != ssh.Prohibited {
		t.Fatalf("Dial: %v, want a Prohibited rejection", err)
	}
	if got, want := asked.List(), []string{"direct-streamlocal " + path}; !reflect.DeepEqual(got, want) {
		t.Errorf("permissions were asked %q, want %q", got, want)
	}
}

func TestDirectStreamLocalDialFailure(t *testing.T) {
	cli := sshdtest.Dial(t, sshd.NewServer())
	_, err := cli.Dial("unix", filepath.Join(t.TempDir(), "none"))
	var open *ssh.OpenChannelError
	if !errors.As(err, &open) || open.Reason != ssh.ConnectionFailed {
		t.Fatalf("Dial: %v, want a ConnectionFailed rejection", err)
	}
}
