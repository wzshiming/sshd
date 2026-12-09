package sshd_test

import (
	"errors"
	"io"
	"net"
	"testing"

	"github.com/wzshiming/sshd"
)

func TestIsClosedConnError(t *testing.T) {
	a, b := net.Pipe()
	b.Close()
	a.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	_, acceptErr := ln.Accept()

	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"EOF", io.EOF, false},
		{"net.ErrClosed", net.ErrClosed, true},
		{"accept on a closed listener", acceptErr, true},
		{"other", errors.New("other"), false},
	} {
		if got := sshd.IsClosedConnError(tt.err); got != tt.want {
			t.Errorf("IsClosedConnError(%s) = %v, want %v", tt.name, got, tt.want)
		}
	}
}
