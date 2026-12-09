//go:build unix

// Package e2e_test runs the ssh command of OpenSSH against a server of this
// module. The tests are skipped where there is no such command.
package e2e_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/sshd"
	_ "github.com/wzshiming/sshd/directstreamlocal"
	_ "github.com/wzshiming/sshd/directtcp"
	"github.com/wzshiming/sshd/internal/sshdtest"
	_ "github.com/wzshiming/sshd/session"
	_ "github.com/wzshiming/sshd/streamlocalforward"
	_ "github.com/wzshiming/sshd/tcpforward"
	"golang.org/x/crypto/ssh"
)

// timeout is how long an ssh command may take.
const timeout = 30 * time.Second

// host is a server and what the ssh command needs to log into it.
type host struct {
	// dir is a directory of the test, the one commands are run in too.
	dir string
	// identity is the file of the key ssh logs in with.
	identity string
	// args are the other arguments of ssh that make it log into the server.
	args []string
}

// command returns an ssh command with opts that logs into the server, and
// runs remote there if that is not empty.
func (h *host) command(ctx context.Context, remote string, opts ...string) *exec.Cmd {
	args := append(opts, "-o", "IdentityFile="+h.identity)
	args = append(args, h.args...)
	if remote != "" {
		args = append(args, remote)
	}
	return exec.CommandContext(ctx, "ssh", args...)
}

// newKey returns a new key and writes it to path as ssh reads it.
func newKey(t *testing.T, path string) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if path != "" {
		block, err := ssh.MarshalPrivateKey(key, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return signer
}

// start serves a server that knows one key, and returns it with the
// arguments of an ssh that has that key and knows the key of the server.
func start(t *testing.T) *host {
	t.Helper()
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skipf("no OpenSSH client: %v", err)
	}
	// Not t.TempDir: the path of a socket has to be short.
	dir, err := os.MkdirTemp("", "sshd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	hostKey := newKey(t, "")
	userKey := newKey(t, filepath.Join(dir, "id"))
	authorized, err := sshd.ParseAuthorized(bytes.NewReader(ssh.MarshalAuthorizedKey(userKey.PublicKey())))
	if err != nil {
		t.Fatal(err)
	}

	logs := &sshdtest.Logs{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the server logged:\n%s", logs)
		}
	})
	srv := sshd.NewServer()
	srv.Logger = logs
	srv.Dir = dir
	srv.ServerConfig.AddHostKey(hostKey)
	srv.ServerConfig.PublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if ok, _ := authorized.Allow(key); ok {
			return nil, nil
		}
		return nil, errors.New("denied")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go srv.Serve(ln)

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	knownHosts := filepath.Join(dir, "known_hosts")
	line := fmt.Sprintf("[127.0.0.1]:%s %s", port, ssh.MarshalAuthorizedKey(hostKey.PublicKey()))
	if err := os.WriteFile(knownHosts, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	return &host{
		dir:      dir,
		identity: filepath.Join(dir, "id"),
		args: []string{
			// Nothing of the user that runs the test.
			"-F", "none",
			"-o", "IdentityAgent=none",
			"-o", "IdentitiesOnly=yes",
			"-o", "GlobalKnownHostsFile=/dev/null",
			"-o", "UserKnownHostsFile=" + knownHosts,
			"-o", "StrictHostKeyChecking=yes",
			"-o", "PreferredAuthentications=publickey",
			"-o", "BatchMode=yes",
			"-o", "ExitOnForwardFailure=yes",
			"-o", "ConnectTimeout=10",
			"-o", "LogLevel=ERROR",
			"-p", port,
			"user@127.0.0.1",
		},
	}
}

// result is how an ssh command ended.
type result struct {
	stdout, stderr string
	// code is the exit status, -1 if it did not exit by itself.
	code int
}

// ssh runs the ssh command with opts, and remote on the server if that is
// not empty, and waits for its end.
func (h *host) ssh(t *testing.T, stdin io.Reader, remote string, opts ...string) result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := h.command(ctx, remote, opts...)
	var stdout, stderr bytes.Buffer
	if stdin != nil {
		cmd.Stdin = stdin
	}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("ssh %q %q did not end, it wrote %q and %q", opts, remote, stdout.String(), stderr.String())
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return result{stdout.String(), stderr.String(), cmd.ProcessState.ExitCode()}
}

// forward runs ssh with args, which are forwards, until the test is over or
// the function returned is called.
func (h *host) forward(t *testing.T, args ...string) (stop func()) {
	t.Helper()
	cmd := h.command(context.Background(), "", append([]string{"-N"}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() && stderr.Len() > 0 {
			t.Logf("ssh %q wrote: %s", args, stderr.String())
		}
	}
	t.Cleanup(stop)
	return stop
}

// answer listens on a network address of its own choice, or on the socket
// at path if one is given, and answers each connection once all it sends
// is read, with that. It returns the address listened on.
func answer(t *testing.T, path string) string {
	t.Helper()
	network, addr := "tcp", "127.0.0.1:0"
	if path != "" {
		network, addr = "unix", path
	}
	ln, err := net.Listen(network, addr)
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
				req, err := io.ReadAll(c)
				if err != nil {
					return
				}
				c.Write(append([]byte("re: "), req...))
			}()
		}
	}()
	return ln.Addr().String()
}

// ask sends a question to an address, ends its sending, and returns the
// answer. It fails if the address is not listened on.
func ask(network, addr, question string) (string, error) {
	c, err := net.DialTimeout(network, addr, timeout)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte(question)); err != nil {
		return "", err
	}
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		return "", err
	}
	got, err := io.ReadAll(c)
	return string(got), err
}

// askThrough asks through a forward to an answer, more than once: it waits
// for the forward to be listened on, and the forward is to outlive a
// connection.
func askThrough(t *testing.T, network, addr string) {
	t.Helper()
	listening := func() bool {
		c, err := net.Dial(network, addr)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}
	for deadline := time.Now().Add(timeout); !listening(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the forward does not listen on %s", addr)
		}
	}
	for i := range 3 {
		question := fmt.Sprintf("ping %d", i)
		got, err := ask(network, addr, question)
		if err != nil {
			t.Fatalf("asking through the forward: %v", err)
		}
		if want := "re: " + question; got != want {
			t.Fatalf("the forward answered %q, want %q", got, want)
		}
	}
}

// released waits until nothing listens on an address anymore.
func released(t *testing.T, network, addr string) {
	t.Helper()
	sshdtest.Eventually(t, "the forward on "+addr+" to end", func() bool {
		c, err := net.Dial(network, addr)
		if err != nil {
			return true
		}
		c.Close()
		return false
	})
}

// freePort returns a port nothing listens on.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func TestExec(t *testing.T) {
	h := start(t)
	for _, tt := range []struct {
		cmd            string
		stdout, stderr string
		code           int
	}{
		{"echo hello", "hello\n", "", 0},
		{"pwd", h.dir + "\n", "", 0},
		{"true", "", "", 0},
		{"false", "", "", 1},
		{`sh -c "echo out; echo err >&2; exit 3"`, "out\n", "err\n", 3},
	} {
		got := h.ssh(t, nil, tt.cmd)
		if want := (result{tt.stdout, tt.stderr, tt.code}); got != want {
			t.Errorf("ssh %q: %+v, want %+v", tt.cmd, got, want)
		}
	}
}

func TestExecStdin(t *testing.T) {
	h := start(t)
	got := h.ssh(t, strings.NewReader("abc"), "cat")
	if want := (result{stdout: "abc"}); got != want {
		t.Errorf("ssh cat: %+v, want %+v", got, want)
	}
}

// A command that ends is not kept waiting for input that could still come.
func TestExecOpenStdin(t *testing.T) {
	h := start(t)
	stdin, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	defer w.Close()
	got := h.ssh(t, stdin, "echo hello")
	if want := (result{stdout: "hello\n"}); got != want {
		t.Errorf("ssh echo: %+v, want %+v", got, want)
	}
}

func TestEnv(t *testing.T) {
	h := start(t)
	got := h.ssh(t, nil, `sh -c 'echo $SSHD_E2E'`, "-o", "SetEnv=SSHD_E2E=value")
	if want := (result{stdout: "value\n"}); got != want {
		t.Errorf("ssh: %+v, want %+v", got, want)
	}
}

// A key the server does not know is not let in.
func TestUnknownKey(t *testing.T) {
	h := start(t)
	h.identity = filepath.Join(h.dir, "other")
	newKey(t, h.identity)
	got := h.ssh(t, nil, "echo hello")
	if got.code != 255 || got.stdout != "" || !strings.Contains(got.stderr, "Permission denied") {
		t.Errorf("ssh with an unknown key: %+v, want permission denied", got)
	}
}

// ssh -W: the input is forwarded to an address, and the output is what
// comes back, also after the input has ended.
func TestStdioForward(t *testing.T) {
	h := start(t)
	got := h.ssh(t, strings.NewReader("ping"), "", "-W", answer(t, ""))
	if want := (result{stdout: "re: ping"}); got != want {
		t.Errorf("ssh -W: %+v, want %+v", got, want)
	}
}

// ssh -L: a port of the client is forwarded to an address the server dials.
func TestLocalForward(t *testing.T) {
	h := start(t)
	local := "127.0.0.1:" + freePort(t)
	h.forward(t, "-L", local+":"+answer(t, ""))
	askThrough(t, "tcp", local)
}

// ssh -R: a port of the server is forwarded to an address the client dials.
func TestRemoteForward(t *testing.T) {
	for _, bind := range []string{
		// As the client asks for the loopback when it is given none.
		"",
		"127.0.0.1:",
		"localhost:",
		// Every interface.
		"*:",
	} {
		t.Run(bind, func(t *testing.T) {
			h := start(t)
			port := freePort(t)
			stop := h.forward(t, "-R", bind+port+":"+answer(t, ""))
			askThrough(t, "tcp", "127.0.0.1:"+port)

			// The forward is gone with its client.
			stop()
			released(t, "tcp", "127.0.0.1:"+port)
		})
	}
}

// ssh -L with sockets: a socket of the client is forwarded to one the
// server dials.
func TestLocalForwardUnix(t *testing.T) {
	h := start(t)
	local := filepath.Join(h.dir, "local")
	h.forward(t, "-L", local+":"+answer(t, filepath.Join(h.dir, "target")))
	askThrough(t, "unix", local)
}

// ssh -R with sockets: a socket of the server is forwarded to one the
// client dials.
func TestRemoteForwardUnix(t *testing.T) {
	h := start(t)
	remote := filepath.Join(h.dir, "remote")
	stop := h.forward(t, "-R", remote+":"+answer(t, filepath.Join(h.dir, "target")))
	askThrough(t, "unix", remote)

	// The forward is gone with its client.
	stop()
	released(t, "unix", remote)
}
