package tun

import (
	"fmt"
	"io"
	"reflect"
	"sync"
	"unsafe"
)

// ChannelOpenMsg is the payload of a "tun@openssh.com" channel open,
// see section 2.3 of the OpenSSH PROTOCOL file.
type ChannelOpenMsg struct {
	Mode uint32
	Unit uint32
}

const (
	// ModePointToPoint forwards layer 3 packets.
	ModePointToPoint uint32 = 1
	// ModeEthernet forwards layer 2 frames.
	ModeEthernet uint32 = 2
	// UnitAny lets the peer choose the unit of its tunnel device.
	UnitAny uint32 = 0x7fffffff
)

// An ssh.Channel is a stream, and a tunnel needs messages: OpenSSH sends one
// packet per channel data message, and takes each message it receives for
// one packet. golang.org/x/crypto/ssh has an API for neither direction:
//
//   - When the data of several messages has queued up, one Read returns it
//     in one piece. An IP packet has a length by which it is cut out of that
//     stream again, a frame of an Ethernet tunnel has none.
//   - When the window of the peer has less room than a Write is given, the
//     Write sends what there is room for in one message and the rest in
//     another, once the peer has made room.
//
// The channel of that package does keep the messages it received apart until
// they are read, and knows the window of its peer. The types below mirror
// where it keeps the two, to look at the length of the message that is next,
// and to wait until the window takes a packet whole. Nothing in there is
// changed: the data is still read with Read and written with Write. look
// compares the mirrors with what a channel really holds, so that a version
// of that package which keeps these otherwise is noticed, rather than memory
// misread.

// chanBuffer mirrors buffer of golang.org/x/crypto/ssh: the list of the
// messages a channel has received and not read yet.
type chanBuffer struct {
	*sync.Cond
	head, tail *chanElement
	closed     bool
}

// chanElement mirrors element of golang.org/x/crypto/ssh: what is left to
// read of one message.
type chanElement struct {
	buf  []byte
	next *chanElement
}

// chanWindow mirrors window of golang.org/x/crypto/ssh: how many bytes the
// peer of a channel still takes.
type chanWindow struct {
	*sync.Cond
	win          uint32
	writeWaiters int
	closed       bool
}

// inside is what a channel of golang.org/x/crypto/ssh keeps to itself and
// this package looks at.
type inside struct {
	// unread is the list of the messages received and not read yet.
	unread *chanBuffer
	// window is how much the peer still takes.
	window *chanWindow
	// maxMessage is the most the peer takes in one message.
	maxMessage uint32
	// widest is the largest window the peer was seen with.
	widest uint32
}

// look returns the inside of ch. It returns nil if ch is not a channel of
// golang.org/x/crypto/ssh, or of a version that does not keep its messages
// and its window as mirrored here.
func look(ch any) *inside {
	v := reflect.ValueOf(ch)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return nil
	}
	v = v.Elem()
	pending, remoteWin, maxPayload := v.FieldByName("pending"), v.FieldByName("remoteWin"), v.FieldByName("maxRemotePayload")
	if !pending.IsValid() || !sameLayout(pending.Type(), reflect.TypeFor[*chanBuffer](), nil) || pending.IsNil() {
		return nil
	}
	if !remoteWin.IsValid() || !sameLayout(remoteWin.Type(), reflect.TypeFor[chanWindow](), nil) {
		return nil
	}
	if !maxPayload.IsValid() || maxPayload.Kind() != reflect.Uint32 {
		return nil
	}
	var list, window unsafe.Pointer = pending.UnsafePointer(), remoteWin.Addr().UnsafePointer()
	in := &inside{
		unread:     (*chanBuffer)(list),
		window:     (*chanWindow)(window),
		maxMessage: uint32(maxPayload.Uint()),
	}
	if in.unread.Cond == nil || in.window.Cond == nil {
		return nil
	}
	return in
}

// sameLayout reports whether a and b are laid out alike: of the same kind
// and size and, followed through pointers and slices, with the same fields
// by name and offset.
func sameLayout(a, b reflect.Type, seen map[[2]reflect.Type]bool) bool {
	if a == b {
		return true
	}
	if a.Kind() != b.Kind() || a.Size() != b.Size() {
		return false
	}
	switch a.Kind() {
	case reflect.Pointer, reflect.Slice:
		// A list points back to its own type.
		pair := [2]reflect.Type{a, b}
		if seen[pair] {
			return true
		}
		if seen == nil {
			seen = map[[2]reflect.Type]bool{}
		}
		seen[pair] = true
		return sameLayout(a.Elem(), b.Elem(), seen)
	case reflect.Struct:
		if a.NumField() != b.NumField() {
			return false
		}
		for i := range a.NumField() {
			fa, fb := a.Field(i), b.Field(i)
			if fa.Name != fb.Name || fa.Offset != fb.Offset || !sameLayout(fa.Type, fb.Type, seen) {
				return false
			}
		}
		return true
	case reflect.Array, reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.UnsafePointer:
		// Not in the mirrors: only the very same type would do.
		return false
	}
	return true
}

// next waits for a message that is not read yet and returns the length of
// what is left of it. It returns io.EOF once the channel is closed and all
// of its messages are read.
//
// The message stays where it is. As long as no one else reads the channel,
// a Read of that length returns it, and nothing of the message after it.
func (in *inside) next() (int, error) {
	b := in.unread
	b.L.Lock()
	defer b.L.Unlock()
	for {
		e := b.head
		for len(e.buf) == 0 && e != b.tail {
			e = e.next
		}
		if len(e.buf) > 0 {
			return len(e.buf), nil
		}
		if b.closed {
			return 0, io.EOF
		}
		b.Wait()
	}
}

// fit waits until the window of the peer has room for n bytes. As long as no
// one else writes to the channel, a Write of that length then sends them in
// one message. On a closed channel it does not wait: the Write tells.
//
// It returns an error for what the peer never takes in one message: more
// than it accepts in one, or than its window has ever had room for. Waiting
// for the latter would not end.
func (in *inside) fit(n int) error {
	if uint64(n) > uint64(in.maxMessage) {
		return fmt.Errorf("tun: %d bytes exceed the %d the peer takes in a message", n, in.maxMessage)
	}
	w := in.window
	w.L.Lock()
	defer w.L.Unlock()
	for {
		in.widest = max(in.widest, w.win)
		if w.closed || uint64(n) <= uint64(w.win) {
			return nil
		}
		if uint64(n) > uint64(in.widest) {
			return fmt.Errorf("tun: %d bytes exceed the window of the peer, %d", n, in.widest)
		}
		w.Wait()
	}
}
