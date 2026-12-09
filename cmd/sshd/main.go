package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	_ "github.com/wzshiming/sshd/directstreamlocal"
	_ "github.com/wzshiming/sshd/directtcp"
	_ "github.com/wzshiming/sshd/session"
	_ "github.com/wzshiming/sshd/streamlocalforward"
	_ "github.com/wzshiming/sshd/tcpforward"

	"github.com/wzshiming/sshd"
	"golang.org/x/crypto/ssh"
)

var address string
var username string
var password string
var authorized string
var hostkey string
var acceptEnv string
var gatewayPorts string
var maxConnections int
var maxChannels int
var maxForwards int
var idleTimeout time.Duration
var keepAliveInterval time.Duration
var keepAliveCountMax int
var shutdownTimeout time.Duration

func init() {
	flag.StringVar(&address, "a", ":22", "listen on the address")
	flag.StringVar(&username, "u", "", "username")
	flag.StringVar(&password, "p", "", "password")
	flag.StringVar(&authorized, "f", "", "authorized file")
	flag.StringVar(&hostkey, "h", "", "hostkey file")
	flag.StringVar(&acceptEnv, "accept-env", "*", "comma-separated patterns of the environment variables a client may set, as \"LANG,LC_*\"; empty for none")
	flag.StringVar(&gatewayPorts, "gateway-ports", "clientspecified", "addresses remote forwardings listen on: no (loopback only), yes (all interfaces) or clientspecified")
	flag.IntVar(&maxConnections, "max-conns", 0, "connections served at once, 0 for no limit")
	flag.IntVar(&maxChannels, "max-channels", 0, "channels a connection may have open at once, 0 for no limit")
	flag.IntVar(&maxForwards, "max-forwards", 0, "remote forwardings a connection may have at once, 0 for no limit")
	flag.DurationVar(&idleTimeout, "idle-timeout", 0, "close a connection with no channel and no forwarding for this long, 0 for never")
	flag.DurationVar(&keepAliveInterval, "keepalive-interval", 0, "ask clients for an answer this often, 0 for never")
	flag.IntVar(&keepAliveCountMax, "keepalive-count", 3, "close a connection whose client misses this many answers in a row")
	flag.DurationVar(&shutdownTimeout, "shutdown-timeout", 10*time.Second, "on SIGINT or SIGTERM, wait this long for connections to end before closing them")
}

func main() {
	flag.Parse()
	logger := log.New(os.Stderr, "[sshd] ", log.LstdFlags)
	if err := run(logger); err != nil {
		logger.Println(err)
		os.Exit(1)
	}
}

func run(logger *log.Logger) error {
	svc := sshd.NewServer()
	svc.Logger = logger
	if acceptEnv != "*" {
		var patterns []string
		for _, p := range strings.Split(acceptEnv, ",") {
			if p = strings.TrimSpace(p); p != "" {
				patterns = append(patterns, p)
			}
		}
		accept, err := sshd.AcceptEnvPatterns(patterns...)
		if err != nil {
			return err
		}
		svc.AcceptEnv = accept
	}
	gp, err := sshd.ParseGatewayPorts(gatewayPorts)
	if err != nil {
		return err
	}
	svc.GatewayPorts = gp
	svc.MaxConnections = maxConnections
	svc.MaxChannels = maxChannels
	svc.MaxForwards = maxForwards
	svc.IdleTimeout = idleTimeout
	svc.KeepAliveInterval = keepAliveInterval
	svc.KeepAliveCountMax = keepAliveCountMax
	if hostkey != "" {
		key, err := sshd.GetHostkey(hostkey)
		if err != nil {
			return err
		}
		svc.ServerConfig.AddHostKey(key)
	} else {
		key, err := sshd.RandomHostkey()
		if err != nil {
			return err
		}
		svc.ServerConfig.AddHostKey(key)
	}
	if username != "" {
		svc.ServerConfig.PasswordCallback = func(conn ssh.ConnMetadata, pwd []byte) (*ssh.Permissions, error) {
			// Both compared, and in a time that does not tell how far
			// they match.
			user := subtle.ConstantTimeCompare([]byte(conn.User()), []byte(username))
			pass := subtle.ConstantTimeCompare(pwd, []byte(password))
			if user&pass == 1 {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		}
	}
	if authorized != "" {
		keys, err := sshd.GetAuthorizedFile(authorized)
		if err != nil {
			return err
		}
		svc.ServerConfig.PublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			ok, _ := keys.Allow(key)
			if ok {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		}
	}
	if username == "" && authorized == "" {
		logger.Println("WARNING: neither -u nor -f is given: whoever reaches", address, "is let in without authentication, to run commands and forward connections")
		svc.ServerConfig.NoClientAuth = true
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	served := make(chan error, 1)
	go func() { served <- svc.ListenAndServe("tcp", address) }()
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	stop()
	logger.Println("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := svc.Shutdown(shutdownCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if err := <-served; !errors.Is(err, sshd.ErrServerClosed) {
		return err
	}
	return nil
}
