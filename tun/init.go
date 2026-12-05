package tun

import (
	"github.com/wzshiming/sshd"
)

var name = ChannelType

func init() {
	tun := Tun{}
	sshd.RegistryHandleChannel(name, tun.Handle)
}
