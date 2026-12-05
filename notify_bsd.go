//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package netmon

import (
	"os"
	"syscall"
)

// notify reads the routing socket (PF_ROUTE).
func notify(c chan<- struct{}, _ NotifyOptions) (func(), error) {
	fd, err := syscall.Socket(syscall.AF_ROUTE, syscall.SOCK_RAW, syscall.AF_UNSPEC)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	syscall.CloseOnExec(fd)
	return watchSocket(c, fd, syscall.Read, routeChange)
}

// routeChange reports a routing message that changes the network: a
// route added, deleted or changed, an address added or removed, or an
// interface's state; not the lookups and misses of other programs.
func routeChange(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch b[3] { // rt_msghdr: msglen (2), version (1), type (1)
	case syscall.RTM_ADD, syscall.RTM_DELETE, syscall.RTM_CHANGE, syscall.RTM_NEWADDR, syscall.RTM_DELADDR, syscall.RTM_IFINFO, rtmInterface:
		return true
	}
	return false
}
