package netmon

import (
	"syscall"
	"unsafe"
)

const (
	// routeSkipFlags mark table entries that are not routes: link-layer
	// entries, clones of a route, the host's own and broadcast addresses.
	routeSkipFlags = syscall.RTF_LLINFO | syscall.RTF_WASCLONED | syscall.RTF_LOCAL | syscall.RTF_BROADCAST
	ifScopeFlag    = 0
)

// rtmInterface is the message type, besides RTM_IFINFO, that reports
// an interface's arrival or departure.
const rtmInterface = syscall.RTM_IFANNOUNCE

// saAlign is the alignment of the socket addresses after the header: a
// pointer's size.
const saAlign = int(unsafe.Sizeof(uintptr(0)))

// rtmHeaderLen is the length of msg's header, fixed; 0 when msg is shorter.
func rtmHeaderLen(msg []byte) int {
	if len(msg) < syscall.SizeofRtMsghdr {
		return 0
	}
	return syscall.SizeofRtMsghdr
}

// rtmVersionOK reports a message version this parser reads: DragonFly 5.8
// and later send version 7 (syscall knows 6) with the same header.
func rtmVersionOK(v byte) bool { return v == syscall.RTM_VERSION || v == 7 }
