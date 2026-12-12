package session

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/google/shlex"
	"github.com/wzshiming/sshd"
	"golang.org/x/crypto/ssh"
)

// Session Handling for a single incoming connection
type Session struct{}

func (s *Session) Handle(ctx context.Context, newChan ssh.NewChannel, serverConn *sshd.ServerConn) {
	if serverConn.Permissions != nil && !serverConn.Permissions.Allow(name, "") {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("prohibited:", name)
		}
		newChan.Reject(ssh.Prohibited, "Error administratively prohibited")
		return
	}

	ch, reqs, err := newChan.Accept()
	if err != nil {
		if serverConn.Logger != nil {
			serverConn.Logger.Println("unable to accept NewChan:", err)
		}
		return
	}
	defer ch.Close()

	// The environment a session sets is its own: the sessions of a
	// connection are apart from each other, and may be at it at once.
	conn := *serverConn
	conn.Environ = append([]string(nil), serverConn.Environ...)
	serverConn = &conn

	var (
		ptyReq        *sshd.PtyRequestMsg
		winChangeChan chan *sshd.PtyWindowChangeMsg
		// started is set once the session runs its shell or command: it
		// runs one, and no other after.
		started bool
	)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			return
		case req, ok := <-reqs:
			if !ok {
				return
			}
			sess := true

			if serverConn.Permissions != nil && !serverConn.Permissions.Allow(name, req.Type) {
				if serverConn.Logger != nil {
					serverConn.Logger.Println("error administratively req:", req.Type)
				}
				// Answered all the same: the client waits for it.
				if req.WantReply {
					req.Reply(false, nil)
				}
				continue
			}

			switch req.Type {
			case "pty-req":
				ptyreq := &sshd.PtyRequestMsg{}
				if err := ssh.Unmarshal(req.Payload, ptyreq); err != nil {
					if serverConn.Logger != nil {
						serverConn.Logger.Println("error unmarshalling pty-req:", err)
					}
					return
				}
				ptyReq = ptyreq
				winChangeChan = make(chan *sshd.PtyWindowChangeMsg, 1)
				s.Setenv(serverConn, "TERM", ptyreq.Term)
			case "window-change":
				winchangereq := &sshd.PtyWindowChangeMsg{}
				if err := ssh.Unmarshal(req.Payload, winchangereq); err != nil {
					if serverConn.Logger != nil {
						serverConn.Logger.Println("error unmarshalling window-change:", err)
					}
					return
				}
				if winChangeChan == nil {
					// window-change without a prior pty-req
					sess = false
					break
				}
				// Keep only the latest window size; never block the request loop.
				select {
				case <-winChangeChan:
				default:
				}
				winChangeChan <- winchangereq
			case "env":
				envreq := &sshd.SetenvRequest{}
				if err := ssh.Unmarshal(req.Payload, envreq); err != nil {
					if serverConn.Logger != nil {
						serverConn.Logger.Println("error unmarshalling env:", err)
					}
					return
				}
				if serverConn.AcceptEnv != nil && !serverConn.AcceptEnv(envreq.Name) {
					if serverConn.Logger != nil {
						serverConn.Logger.Println("refused environment variable:", envreq.Name)
					}
					sess = false
					break
				}
				s.Setenv(serverConn, envreq.Name, envreq.Value)
			case "shell":
				if started {
					if serverConn.Logger != nil {
						serverConn.Logger.Println("error execute: session already started")
					}
					sess = false
					break
				}
				err := s.Shell(ctx, serverConn, ch, cancel, ptyReq, winChangeChan)
				if err != nil {
					if serverConn.Logger != nil {
						serverConn.Logger.Println("error execute:", err)
					}
					sess = false
					break
				}
				started = true
			case "exec":
				execReq := &sshd.ExecMsg{}
				if err := ssh.Unmarshal(req.Payload, execReq); err != nil {
					if serverConn.Logger != nil {
						serverConn.Logger.Println("error unmarshalling exec:", err)
					}
					return
				}
				if started {
					if serverConn.Logger != nil {
						serverConn.Logger.Println("error execute: session already started")
					}
					sess = false
					break
				}
				err := s.Execute(ctx, serverConn, ch, cancel, execReq.Command)
				if err != nil {
					if serverConn.Logger != nil {
						serverConn.Logger.Println("error execute:", err)
					}
					sess = false
					break
				}
				started = true
			case "subsystem":
				subsystemReq := &sshd.SubsystemRequestMsg{}
				if err := ssh.Unmarshal(req.Payload, subsystemReq); err != nil {
					if serverConn.Logger != nil {
						serverConn.Logger.Println("error unmarshalling subsystem:", err)
					}
					return
				}

				if serverConn.Logger != nil {
					serverConn.Logger.Println("unknown subsystem request:", subsystemReq.Subsystem)
				}
				sess = false
			default:
				if serverConn.Logger != nil {
					serverConn.Logger.Println("unknown session request:", req.Type, req.Payload)
				}
				sess = false
			}
			if req.WantReply {
				req.Reply(sess, nil)
			}
		}
	}
}

func (s *Session) Setenv(serverConn *sshd.ServerConn, key, val string) {
	for i, env := range serverConn.Environ {
		se := strings.SplitN(env, "=", 2)
		if len(se) == 2 {
			if se[0] == key {
				serverConn.Environ[i] = fmt.Sprintf("%s=%s", key, val)
				return
			}
		}
	}
	serverConn.Environ = append(serverConn.Environ, fmt.Sprintf("%s=%s", key, val))
}

// Shell a process for the channel.
func (s *Session) Shell(ctx context.Context, serverConn *sshd.ServerConn, ch ssh.Channel, cancel func(), ptyReq *sshd.PtyRequestMsg, winChangeChan chan *sshd.PtyWindowChangeMsg) error {
	return fmt.Errorf("not support shell")
}

// Execute a process for the channel. Once the process has ended, and its
// output has been sent, the channel is sent its exit status and cancel is
// called.
//
// The output is sent until its end, also when it is held open by a process
// that the command left running, as OpenSSH does. Once ctx is done, which is
// when the session ends, the process and those it started in its process
// group are killed, and their output is no longer waited for.
func (s *Session) Execute(ctx context.Context, serverConn *sshd.ServerConn, ch ssh.Channel, cancel func(), cmd string) error {
	c, err := shlex.Split(cmd)
	if err != nil {
		return err
	}
	if len(c) == 0 {
		return fmt.Errorf("empty command")
	}
	command := exec.CommandContext(ctx, c[0], c[1:]...)
	command.Env = serverConn.Environ
	command.Dir = serverConn.Dir
	setProcessGroup(command)
	// Not the channel as Stdin: Wait would wait for the client to end its
	// input, also when the process has ended without reading it.
	stdin, err := command.StdinPipe()
	if err != nil {
		return err
	}
	// Nor as Stdout and Stderr: Wait would wait for their end, which a
	// process left running holds off, also once ctx is done. The pipes
	// here are read until their end, or until ctx is done.
	stdout, stdoutW, err := os.Pipe()
	if err != nil {
		stdin.Close()
		return err
	}
	stderr, stderrW, err := os.Pipe()
	if err != nil {
		stdin.Close()
		stdout.Close()
		stdoutW.Close()
		return err
	}
	command.Stdout = stdoutW
	command.Stderr = stderrW

	err = command.Start()
	// The process has its own copies of the write ends.
	stdoutW.Close()
	stderrW.Close()
	if err != nil {
		stdout.Close()
		stderr.Close()
		return err
	}
	go func() {
		io.Copy(stdin, ch)
		stdin.Close()
	}()
	var copies sync.WaitGroup
	copies.Add(2)
	go func() {
		defer copies.Done()
		io.Copy(ch, stdout)
	}()
	go func() {
		defer copies.Done()
		io.Copy(ch.Stderr(), stderr)
	}()
	copied := make(chan struct{})
	go func() {
		copies.Wait()
		close(copied)
	}()
	go func() {
		defer stdout.Close()
		defer stderr.Close()
		command.Wait()
		select {
		case <-copied:
		case <-ctx.Done():
			// Closing the read ends ends the copies.
			stdout.Close()
			stderr.Close()
			<-copied
		}
		b := ssh.Marshal(sshd.ExitStatusMsg{Status: exitStatus(command.ProcessState)})
		ch.SendRequest("exit-status", false, b)
		cancel()
	}()
	return nil
}
