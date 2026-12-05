//go:build darwin

package netmon

import (
	"net"
	"os"
	"syscall"
)

// Options of a socket bound to an interface (netinet/in.h, netinet6/in6.h).
const (
	ipBoundIf   = 0x19 // IP_BOUND_IF
	ipv6BoundIf = 125  // IPV6_BOUND_IF
)

func bindInterface(name string) (Control, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	return func(network, _ string, c syscall.RawConn) error {
		level, option := syscall.IPPROTO_IP, ipBoundIf
		if network == "tcp6" || network == "udp6" || network == "ip6" {
			level, option = syscall.IPPROTO_IPV6, ipv6BoundIf
		}
		var err error
		if ctlErr := c.Control(func(fd uintptr) { err = syscall.SetsockoptInt(int(fd), level, option, ifi.Index) }); ctlErr != nil {
			return ctlErr
		}
		return os.NewSyscallError("setsockopt", err)
	}, nil
}
