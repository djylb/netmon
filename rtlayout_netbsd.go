package netmon

import "syscall"

const (
	// routeSkipFlags mark table entries that are not routes: link-layer
	// entries, clones of a route, the host's own (RTF_LOCAL) and broadcast
	// (RTF_BROADCAST) addresses, which syscall does not name.
	routeSkipFlags = syscall.RTF_LLINFO | syscall.RTF_CLONED | 0x40 | 0x80000
	ifScopeFlag    = 0
)

// rtmInterface is the message type, besides RTM_IFINFO, that reports
// an interface's arrival or departure.
const rtmInterface = syscall.RTM_IFANNOUNCE

// saAlign is the alignment of the socket addresses after the header:
// NetBSD 6 and later align them to 8 bytes on every architecture.
const saAlign = 8

// rtmHeaderLen is the length of msg's header, fixed; 0 when msg is shorter.
func rtmHeaderLen(msg []byte) int {
	if len(msg) < syscall.SizeofRtMsghdr {
		return 0
	}
	return syscall.SizeofRtMsghdr
}

// rtmVersionOK reports a message version this parser reads.
func rtmVersionOK(v byte) bool { return v == syscall.RTM_VERSION }
