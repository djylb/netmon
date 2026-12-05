package netmon

import "syscall"

const (
	// routeSkipFlags mark table entries that are not routes: link-layer
	// entries, clones of a route and the host's own addresses.
	routeSkipFlags = syscall.RTF_LLINFO | syscall.RTF_WASCLONED | syscall.RTF_LOCAL
	// ifScopeFlag marks a route scoped to its interface: besides the
	// primary default route, macOS keeps one for each interface.
	ifScopeFlag = syscall.RTF_IFSCOPE
)

// rtmInterface is the message type, besides RTM_IFINFO, that reports
// an interface's extended state.
const rtmInterface = syscall.RTM_IFINFO2

// saAlign is the alignment of the socket addresses after the header.
const saAlign = 4

// rtmHeaderLen is the length of msg's header, fixed; 0 when msg is shorter.
func rtmHeaderLen(msg []byte) int {
	if len(msg) < syscall.SizeofRtMsghdr {
		return 0
	}
	return syscall.SizeofRtMsghdr
}

// rtmVersionOK reports a message version this parser reads.
func rtmVersionOK(v byte) bool { return v == syscall.RTM_VERSION }
