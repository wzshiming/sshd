# sshd

ssh server

[![Build](https://github.com/wzshiming/sshd/actions/workflows/go-cross-build.yml/badge.svg)](https://github.com/wzshiming/sshd/actions/workflows/go-cross-build.yml)
[![Test](https://github.com/wzshiming/sshd/actions/workflows/test.yml/badge.svg)](https://github.com/wzshiming/sshd/actions/workflows/test.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/wzshiming/sshd.svg)](https://pkg.go.dev/github.com/wzshiming/sshd)
[![GitHub license](https://img.shields.io/github/license/wzshiming/sshd.svg)](https://github.com/wzshiming/sshd/blob/master/LICENSE)

This project is to add protocol support for the [sshproxy](https://github.com/wzshiming/sshproxy), or it can be used alone

## Usage

[API Documentation](https://pkg.go.dev/github.com/wzshiming/sshd)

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
- [ ] Support for the Tunnel command (`tun@openssh.com`, as `ssh -w`): only the communication is defined, point-to-point and Ethernet, there is no implementation of the tunnel device

## License

Licensed under the MIT License. See [LICENSE](https://github.com/wzshiming/sshd/blob/master/LICENSE) for the full license text.
