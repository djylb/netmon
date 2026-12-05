package netmon

import (
	"strings"
	"syscall"
	"unsafe"
)

const (
	// routeSkipFlags mark table entries that are not routes: link-layer
	// entries, the host's own and broadcast addresses.
	routeSkipFlags = syscall.RTF_LLINFO | syscall.RTF_LOCAL | syscall.RTF_BROADCAST
	ifScopeFlag    = 0
)

// freebsdHeader64 is rt_msghdr's length on a 64-bit kernel.
const freebsdHeader64 = 0x98

// freebsdCompat32 reports a 32-bit program on a 64-bit kernel, whose
// routing messages have the kernel's layout: a longer header and socket
// addresses aligned to 8 bytes. The fields before the metrics keep their
// offsets. The kernel is fixed for the process, so it is asked once.
//
//nolint:gochecknoglobals // a property of the running kernel
var freebsdCompat32 = unsafe.Sizeof(uintptr(0)) == 4 && func() bool {
	archs, err := syscall.Sysctl("kern.supported_archs")
	return err == nil && (strings.Contains(archs, "amd64") || strings.Contains(archs, "aarch64") || strings.Contains(archs, "arm64"))
}()

// rtmInterface is the message type, besides RTM_IFINFO, that reports
// an interface's arrival or departure.
const rtmInterface = syscall.RTM_IFANNOUNCE

// saAlign is the alignment of the socket addresses after the header: the
// kernel's pointer size.
//
//nolint:gochecknoglobals,unparam,nolintlint // derived from freebsdCompat32; constant on a 64-bit build
var saAlign = func() int {
	if freebsdCompat32 {
		return 8
	}
	return int(unsafe.Sizeof(uintptr(0)))
}()

// rtmHeaderLen is the length of msg's header, the kernel's; 0 when msg is
// shorter.
func rtmHeaderLen(msg []byte) int {
	n := syscall.SizeofRtMsghdr
	if freebsdCompat32 {
		n = freebsdHeader64
	}
	if len(msg) < n {
		return 0
	}
	return n
}

// rtmVersionOK reports a message version this parser reads.
func rtmVersionOK(v byte) bool { return v == syscall.RTM_VERSION }
