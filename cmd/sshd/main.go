package main

import (
	"crypto/subtle"
	"flag"
	"fmt"
	"log"
	"os"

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

func init() {
	flag.StringVar(&address, "a", ":22", "listen on the address")
	flag.StringVar(&username, "u", "", "username")
	flag.StringVar(&password, "p", "", "password")
	flag.StringVar(&authorized, "f", "", "authorized file")
	flag.StringVar(&hostkey, "h", "", "hostkey file")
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
	return svc.ListenAndServe("tcp", address)
}
