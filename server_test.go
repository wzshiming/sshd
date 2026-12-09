package sshd_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/sshd"
	"github.com/wzshiming/sshd/internal/sshdtest"
	"golang.org/x/crypto/ssh"
)

const contextChannel = "context@sshdtest"

// contextEnded receives once the context of a contextChannel has ended.
var contextEnded = make(chan struct{}, 1)

func init() {
	sshd.RegistryHandleChannel(contextChannel, func(ctx context.Context, newChan ssh.NewChannel, _ *sshd.ServerConn) {
		ch, reqs, err := newChan.Accept()
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		// The channel is not read: only the context tells that the
		// connection is gone.
		<-ctx.Done()
		ch.Close()
		contextEnded <- struct{}{}
	})
}

// What a handler started for a connection is told when the connection ends.
func TestConnectionContext(t *testing.T) {
	cli := sshdtest.Dial(t, sshd.NewServer())
	_, reqs, err := cli.OpenChannel(contextChannel, nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)

	select {
	case <-contextEnded:
		t.Fatal("the context ended before the connection")
	case <-time.After(50 * time.Millisecond):
	}

	cli.Close()
	select {
	case <-contextEnded:
	case <-time.After(sshdtest.Timeout):
		t.Fatal("the context did not end with the connection")
	}
}

func TestUnknownChannelType(t *testing.T) {
	cli := sshdtest.Dial(t, sshd.NewServer())
	_, _, err := cli.OpenChannel("unknown@sshdtest", nil)
	var open *ssh.OpenChannelError
	if !errors.As(err, &open) || open.Reason != ssh.UnknownChannelType {
		t.Fatalf("OpenChannel: %v, want an UnknownChannelType rejection", err)
	}
}

func TestUnknownGlobalRequest(t *testing.T) {
	cli := sshdtest.Dial(t, sshd.NewServer())
	ok, _, err := cli.SendRequest("unknown@sshdtest", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("an unknown request was answered with success")
	}
}

func TestHandshakeTimeout(t *testing.T) {
	srv := sshd.NewServer()
	srv.HandshakeTimeout = 100 * time.Millisecond
	conn, err := net.DialTimeout("tcp", sshdtest.Serve(t, srv), sshdtest.Timeout)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// A client that never sends its version: the server gives up on it.
	conn.SetReadDeadline(time.Now().Add(sshdtest.Timeout))
	if _, err := io.Copy(io.Discard, conn); err != nil {
		t.Fatalf("the connection was not closed by the server: %v", err)
	}
}

func newPublicKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestParseAuthorized(t *testing.T) {
	line := func(key ssh.PublicKey, comment string) string {
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " " + comment
	}
	first, long, last, unknown := newPublicKey(t), newPublicKey(t), newPublicKey(t), newPublicKey(t)

	file := strings.Join([]string{
		"# a comment",
		"",
		line(first, "first"),
		// A line longer than a buffer a line is read into.
		`command="` + strings.Repeat("x", 3*4096) + `" ` + line(long, "long"),
		"not a key",
		line(last, "last") + "\r",
	}, "\n")

	authorized, err := sshd.ParseAuthorized(strings.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		key     ssh.PublicKey
		comment string
		allow   bool
	}{
		{first, "first", true},
		{long, "long", true},
		{last, "last", true},
		{unknown, "", false},
	} {
		allow, comment := authorized.Allow(tt.key)
		if allow != tt.allow || comment != tt.comment {
			t.Errorf("Allow(key %q) = %v, %q, want %v, %q", tt.comment, allow, comment, tt.allow, tt.comment)
		}
	}
}

func TestParseHostkey(t *testing.T) {
	if _, err := sshd.ParseHostkey([]byte("not a key")); err == nil {
		t.Error("ParseHostkey took what is not a key")
	}
}
