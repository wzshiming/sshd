package session

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"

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

// Execute a process for the channel. Once the process has ended, the channel
// is sent its exit status and cancel is called.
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
	command.Stdout = ch
	command.Stderr = ch.Stderr()
	// Not the channel as Stdin: Wait would wait for the client to end its
	// input, also when the process has ended without reading it.
	stdin, err := command.StdinPipe()
	if err != nil {
		return err
	}

	err = command.Start()
	if err != nil {
		return err
	}
	go func() {
		io.Copy(stdin, ch)
		stdin.Close()
	}()
	go func() {
		// The output is written when Wait returns, whatever it returns:
		// how the process ended is in its state.
		command.Wait()
		b := ssh.Marshal(sshd.ExitStatusMsg{Status: exitStatus(command.ProcessState)})
		ch.SendRequest("exit-status", false, b)
		cancel()
	}()
	return nil
}
