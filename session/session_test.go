//go:build unix

package session_test

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/wzshiming/sshd"
	"github.com/wzshiming/sshd/internal/sshdtest"
	_ "github.com/wzshiming/sshd/session"
	"golang.org/x/crypto/ssh"
)

func newServer(t *testing.T) *sshd.Server {
	t.Helper()
	srv := sshd.NewServer()
	srv.Dir = t.TempDir()
	return srv
}

func newSession(t *testing.T, cli *ssh.Client) *ssh.Session {
	t.Helper()
	sess, err := cli.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sess.Close() })
	return sess
}

// run runs cmd in a session of its own and returns what it wrote.
func run(t *testing.T, cli *ssh.Client, cmd string) (stdout, stderr string, err error) {
	t.Helper()
	sess := newSession(t, cli)
	var out, errOut bytes.Buffer
	sess.Stdout, sess.Stderr = &out, &errOut
	err = sshdtest.Await(t, "the command "+cmd, func() error { return sess.Run(cmd) })
	return out.String(), errOut.String(), err
}

func TestExec(t *testing.T) {
	cli := sshdtest.Dial(t, newServer(t))
	stdout, stderr, err := run(t, cli, `sh -c "echo out; echo err >&2"`)
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "out\n" || stderr != "err\n" {
		t.Errorf("the command wrote %q and %q, want %q and %q", stdout, stderr, "out\n", "err\n")
	}
}

func TestExecDir(t *testing.T) {
	srv := newServer(t)
	cli := sshdtest.Dial(t, srv)
	stdout, _, err := run(t, cli, "pwd")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(stdout); got != srv.Dir {
		t.Errorf("the command ran in %q, want %q", got, srv.Dir)
	}
}

// The client is told how the command ended.
func TestExecExitStatus(t *testing.T) {
	cli := sshdtest.Dial(t, newServer(t))
	for _, tt := range []struct {
		cmd    string
		status int
	}{
		{"true", 0},
		{"false", 1},
		{`sh -c "echo out; exit 3"`, 3},
		// Ended by a signal, as a shell reports it.
		{`sh -c 'kill -TERM $$'`, 128 + int(syscall.SIGTERM)},
	} {
		_, _, err := run(t, cli, tt.cmd)
		status := 0
		var exit *ssh.ExitError
		switch {
		case errors.As(err, &exit):
			status = exit.ExitStatus()
		case err != nil:
			t.Errorf("%s: %v", tt.cmd, err)
			continue
		}
		if status != tt.status {
			t.Errorf("%s: exit status %d, want %d", tt.cmd, status, tt.status)
		}
	}
}

func TestExecStdin(t *testing.T) {
	cli := sshdtest.Dial(t, newServer(t))
	sess := newSession(t, cli)
	sess.Stdin = strings.NewReader("abc")
	var out []byte
	err := sshdtest.Await(t, "cat", func() (err error) {
		out, err = sess.Output("cat")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "abc" {
		t.Errorf("cat wrote %q, want %q", out, "abc")
	}
}

// A command that ends is not kept waiting for the input the client could
// still send.
func TestExecEndsWithOpenStdin(t *testing.T) {
	cli := sshdtest.Dial(t, newServer(t))
	sess := newSession(t, cli)
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	var out bytes.Buffer
	sess.Stdout = &out
	if err := sess.Start("echo hello"); err != nil {
		t.Fatal(err)
	}
	if err := sshdtest.Await(t, "the command to end", sess.Wait); err != nil {
		t.Fatal(err)
	}
	if out.String() != "hello\n" {
		t.Errorf("the command wrote %q, want %q", out.String(), "hello\n")
	}
}

// readPid reads a line of a pid from r.
func readPid(r io.Reader) (int, error) {
	var line []byte
	for b := make([]byte, 1); ; {
		if _, err := r.Read(b); err != nil {
			return 0, err
		}
		if b[0] == '\n' {
			break
		}
		line = append(line, b[0])
	}
	return strconv.Atoi(string(line))
}

// The output of a process a command leaves running is sent until its end,
// as OpenSSH does.
func TestExecOutputOfBackground(t *testing.T) {
	cli := sshdtest.Dial(t, newServer(t))
	stdout, _, err := run(t, cli, `sh -c "echo a; (sleep 0.2; echo b) &"`)
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "a\nb\n" {
		t.Errorf("the command wrote %q, want %q", stdout, "a\nb\n")
	}
}

// The processes a command starts do not outlive the session either.
func TestExecProcessGroupEndsWithSession(t *testing.T) {
	cli := sshdtest.Dial(t, newServer(t))
	sess := newSession(t, cli)
	stdout, err := sess.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Start(`sh -c "sleep 600 & echo $!; wait"`); err != nil {
		t.Fatal(err)
	}
	var pid int
	err = sshdtest.Await(t, "the pid of the background process", func() (err error) {
		pid, err = readPid(stdout)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	sess.Close()
	sshdtest.Eventually(t, "the background process to be ended", func() bool {
		return syscall.Kill(pid, 0) == syscall.ESRCH
	})
}

// A command does not outlive the session it was started in.
func TestExecEndsWithSession(t *testing.T) {
	cli := sshdtest.Dial(t, newServer(t))
	sess := newSession(t, cli)
	stdout, err := sess.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Start(`sh -c "echo $$; exec sleep 600"`); err != nil {
		t.Fatal(err)
	}
	var pid int
	err = sshdtest.Await(t, "the pid of the command", func() error {
		var line []byte
		for b := make([]byte, 1); ; {
			if _, err := stdout.Read(b); err != nil {
				return err
			}
			if b[0] == '\n' {
				break
			}
			line = append(line, b[0])
		}
		var err error
		pid, err = strconv.Atoi(string(line))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	sess.Close()
	sshdtest.Eventually(t, "the command to be ended", func() bool {
		return syscall.Kill(pid, 0) == syscall.ESRCH
	})
}

func TestSessionEnv(t *testing.T) {
	cli := sshdtest.Dial(t, newServer(t))
	sess := newSession(t, cli)
	for _, env := range [][2]string{{"SSHD_TEST", "first"}, {"SSHD_TEST_OTHER", "other"}, {"SSHD_TEST", "second"}} {
		if err := sess.Setenv(env[0], env[1]); err != nil {
			t.Fatal(err)
		}
	}
	var out []byte
	err := sshdtest.Await(t, "the command", func() (err error) {
		out, err = sess.Output(`sh -c 'echo $SSHD_TEST $SSHD_TEST_OTHER'`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "second other\n" {
		t.Errorf("the command saw %q, want %q", out, "second other\n")
	}

	// The environment of a session is not the one of the next.
	stdout, _, err := run(t, cli, `sh -c 'echo ${SSHD_TEST-unset}'`)
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "unset\n" {
		t.Errorf("another session saw %q, want %q", stdout, "unset\n")
	}
}

// A request that is not permitted is answered, with a failure.
func TestSessionRequestProhibited(t *testing.T) {
	srv := newServer(t)
	srv.UserPermissions = func(string) sshd.Permissions {
		return sshdtest.Permissions(func(req, args string) bool { return args != "exec" })
	}
	cli := sshdtest.Dial(t, srv)
	stdout, _, err := run(t, cli, "echo hello")
	if err == nil {
		t.Error("a prohibited command was run")
	}
	if stdout != "" {
		t.Errorf("a prohibited command wrote %q", stdout)
	}
}

func TestSessionProhibited(t *testing.T) {
	asked := &sshdtest.Asked{}
	srv := newServer(t)
	srv.UserPermissions = asked.For
	cli := sshdtest.Dial(t, srv)

	_, err := cli.NewSession()
	var open *ssh.OpenChannelError
	if !errors.As(err, &open) || open.Reason != ssh.Prohibited {
		t.Fatalf("NewSession: %v, want a Prohibited rejection", err)
	}
	if got, want := asked.List(), []string{"session "}; !reflect.DeepEqual(got, want) {
		t.Errorf("permissions were asked %q, want %q", got, want)
	}
}

// A session runs one command.
func TestSessionSecondExec(t *testing.T) {
	cli := sshdtest.Dial(t, newServer(t))
	ch, reqs, err := cli.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	go ssh.DiscardRequests(reqs)

	exec := func(cmd string) bool {
		var ok bool
		err := sshdtest.Await(t, "the answer to exec", func() (err error) {
			ok, err = ch.SendRequest("exec", true, ssh.Marshal(sshd.ExecMsg{Command: cmd}))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !exec("cat") {
		t.Fatal("the command was not started")
	}
	if exec("echo again") {
		t.Error("a second command was started in the session")
	}
}

func TestExecFails(t *testing.T) {
	cli := sshdtest.Dial(t, newServer(t))
	for _, cmd := range []string{"", "   ", `echo "unbalanced`, "/nonexistent/command"} {
		if _, _, err := run(t, cli, cmd); err == nil {
			t.Errorf("the command %q was run", cmd)
		}
	}
}

func TestShell(t *testing.T) {
	cli := sshdtest.Dial(t, newServer(t))
	sess := newSession(t, cli)
	if err := sshdtest.Await(t, "the answer to shell", sess.Shell); err == nil {
		t.Error("a shell was started, and there is none")
	}
}

// Variables AcceptEnv refuses are not set, and the client is told so.
func TestSessionAcceptEnv(t *testing.T) {
	srv := newServer(t)
	accept, err := sshd.AcceptEnvPatterns("SSHD_OK_*")
	if err != nil {
		t.Fatal(err)
	}
	srv.AcceptEnv = accept
	cli := sshdtest.Dial(t, srv)
	sess := newSession(t, cli)
	if err := sess.Setenv("SSHD_OK_A", "a"); err != nil {
		t.Errorf("an accepted variable was refused: %v", err)
	}
	if err := sess.Setenv("SSHD_REFUSED", "b"); err == nil {
		t.Error("a refused variable was accepted")
	}
	var out []byte
	err = sshdtest.Await(t, "the command", func() (err error) {
		out, err = sess.Output(`sh -c 'echo $SSHD_OK_A ${SSHD_REFUSED-unset}'`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "a unset\n" {
		t.Errorf("the command saw %q, want %q", out, "a unset\n")
	}
}
