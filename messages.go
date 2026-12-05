package sshd

// ExitStatusMsg copy from golang.org/x/crypto/ssh.exitStatusMsg
type ExitStatusMsg struct {
	Status uint32
}

// PtyRequestMsg copy from golang.org/x/crypto/ssh.ptyRequestMsg
type PtyRequestMsg struct {
	Term     string
	Columns  uint32
	Rows     uint32
	Width    uint32
	Height   uint32
	Modelist string
}

// PtyWindowChangeMsg copy from golang.org/x/crypto/ssh.ptyWindowChangeMsg
type PtyWindowChangeMsg struct {
	Columns uint32
	Rows    uint32
	Width   uint32
	Height  uint32
}

// SetenvRequest copy from golang.org/x/crypto/ssh.setenvRequest
type SetenvRequest struct {
	Name  string
	Value string
}

// ExecMsg copy from golang.org/x/crypto/ssh.execMsg
type ExecMsg struct {
	Command string
}

// ChannelOpenDirectMsg copy from golang.org/x/crypto/ssh.channelOpenDirectMsg
type ChannelOpenDirectMsg struct {
	RAddr string
	RPort uint32
	LAddr string
	LPort uint32
}

// ForwardMsg copy from golang.org/x/crypto/ssh.channelForwardMsg
type ForwardMsg struct {
	LAddr string
	LPort uint32
}

type ForwardResponseMsg struct {
	Port uint32
}

// ForwardedTCPPayload copy from golang.org/x/crypto/ssh.forwardedTCPPayload
type ForwardedTCPPayload struct {
	Addr       string
	Port       uint32
	OriginAddr string
	OriginPort uint32
}

// StreamLocalChannelForwardMsg copy from golang.org/x/crypto/ssh.streamLocalChannelForwardMsg
type StreamLocalChannelForwardMsg struct {
	SocketPath string
}

// ForwardedStreamLocalPayload copy from golang.org/x/crypto/ssh.forwardedStreamLocalPayload
type ForwardedStreamLocalPayload struct {
	SocketPath string
	Reserved0  string
}

// StreamLocalChannelOpenDirectMsg copy from golang.org/x/crypto/ssh.streamLocalChannelOpenDirectMsg
type StreamLocalChannelOpenDirectMsg struct {
	SocketPath string
	Reserved0  string
	Reserved1  uint32
}

// StreamLocalChannelOpenDirectMsg copy from golang.org/x/crypto/ssh.subsystemRequestMsg
type SubsystemRequestMsg struct {
	Subsystem string
}

// TunChannelOpenMsg is the payload of a "tun@openssh.com" channel open,
// see section 2.3 of the OpenSSH PROTOCOL file.
type TunChannelOpenMsg struct {
	Mode uint32
	Unit uint32
}

const (
	// TunModePointToPoint forwards layer 3 packets.
	TunModePointToPoint uint32 = 1
	// TunModeEthernet forwards layer 2 frames.
	TunModeEthernet uint32 = 2
	// TunUnitAny lets the peer choose the unit of its tunnel device.
	TunUnitAny uint32 = 0x7fffffff
)
