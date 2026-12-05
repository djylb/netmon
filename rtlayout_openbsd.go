package netmon

import (
	"encoding/binary"
	"syscall"
	"unsafe"
)

const (
	// routeSkipFlags mark table entries that are not routes: link-layer
	// entries, clones of a route, the host's own (RTF_LOCAL) and broadcast
	// (RTF_BROADCAST) addresses, which syscall does not name.
	routeSkipFlags = syscall.RTF_LLINFO | syscall.RTF_CLONED | 0x200000 | 0x400000
	ifScopeFlag    = 0
)

// rtmInterface is the message type, besides RTM_IFINFO, that reports
// an interface's arrival or departure.
const rtmInterface = syscall.RTM_IFANNOUNCE

// saAlign is the alignment of the socket addresses after the header: a
// pointer's size.
const saAlign = int(unsafe.Sizeof(uintptr(0)))

// rtmHdrlen is the offset of rtm_hdrlen: OpenBSD writes the header's length
// in the header itself.
const rtmHdrlen = int(unsafe.Offsetof(syscall.RtMsghdr{}.Hdrlen))

// rtmHeaderLen is the length msg's header gives; 0 when msg is too short to
// give it.
func rtmHeaderLen(msg []byte) int {
	if len(msg) < rtmHdrlen+2 {
		return 0
	}
	return int(binary.NativeEndian.Uint16(msg[rtmHdrlen:]))
}

// rtmVersionOK reports a message version this parser reads.
func rtmVersionOK(v byte) bool { return v == syscall.RTM_VERSION }
