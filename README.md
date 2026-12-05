# sshd

ssh server

[![Build](https://github.com/wzshiming/sshd/actions/workflows/go-cross-build.yml/badge.svg)](https://github.com/wzshiming/sshd/actions/workflows/go-cross-build.yml)
[![GoDoc](https://godoc.org/github.com/wzshiming/sshd?status.svg)](https://godoc.org/github.com/wzshiming/sshd)
[![GitHub license](https://img.shields.io/github/license/wzshiming/sshd.svg)](https://github.com/wzshiming/sshd/blob/master/LICENSE)

This project is to add protocol support for the [sshproxy](https://github.com/wzshiming/sshproxy), or it can be used alone

## Usage

[API Documentation](https://godoc.org/github.com/wzshiming/sshd)

[Example](https://github.com/wzshiming/sshd/blob/master/cmd/sshd/main.go)

- [x] Support for the Direct TCP IP command
- [x] Support for the TCP IP Forward command
- [x] Support for the Direct Stream Local command
- [x] Support for the Stream Local Forward command
- [x] Support for the Session command
  - [x] env
  - [x] exec
  - [ ] shell
  - [ ] subsystem
- [x] Support for the Tunnel command (`tun@openssh.com`, as `ssh -w`), point-to-point only

### Tunnel

The server opens no TUN device itself. Import the handler, and `ProxyDial` is asked for the device as it is asked for any other connection, with the network `tun` and the unit the client wants as the address:

```go
import (
	"github.com/wzshiming/sshd"
	_ "github.com/wzshiming/sshd/tun"
)

srv := sshd.NewServer()
srv.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
	if network == sshd.TunNetwork {
		// address is "5" for tun5, or sshd.TunAddressAny.
		dev, err := openMyDevice(address)
		if err != nil {
			return nil, err
		}
		return sshd.TunDeviceConn(dev, address), nil
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, address)
}
```

Each `Read` of the device must return one IP packet and each `Write` take one, without a packet information header, as a Linux TUN opened with `IFF_NO_PI` does. The device is closed as the channel ends. Creating the device and giving it addresses and routes is up to the function.

Without a `ProxyDial` the channel is rejected. With `Permissions`, the tunnel is asked about as `tun@openssh.com` with the unit, `5` or `any`, as the argument.

Ethernet tunnels (`ssh -o Tunnel=ethernet`) are rejected: `golang.org/x/crypto/ssh` hands out channel data as a stream, and an Ethernet frame, unlike an IP packet, carries no length to cut it out again.

## License

Licensed under the MIT License. See [LICENSE](https://github.com/wzshiming/sshd/blob/master/LICENSE) for the full license text.
