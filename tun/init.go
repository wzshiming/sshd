package tun

import (
	"github.com/wzshiming/sshd"
)

var name = sshd.TunChannelType

func init() {
	tun := Tun{}
	sshd.RegistryHandleChannel(name, tun.Handle)
}
