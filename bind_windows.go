//go:build windows

package netmon

import (
	"math"
	"math/bits"
	"net"
	"os"
	"syscall"
)

const unicastIf = 31 // IP_UNICAST_IF and IPV6_UNICAST_IF

func bindInterface(name string) (Control, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	if ifi.Index <= 0 || uint64(ifi.Index) > math.MaxUint32 {
		return nil, &net.OpError{Op: "bind", Net: "ip", Err: syscall.EINVAL}
	}
	index := uint32(ifi.Index)
	return func(network, _ string, c syscall.RawConn) error {
		var level, value int
		// The dialer passes each socket's family, also on fallbacks.
		switch network {
		case "tcp4", "udp4", "ip4":
			// IP_UNICAST_IF takes the index in network byte order.
			level, value = syscall.IPPROTO_IP, int(bits.ReverseBytes32(index))
		case "tcp6", "udp6", "ip6":
			level, value = syscall.IPPROTO_IPV6, int(index)
		default:
			return net.UnknownNetworkError(network)
		}
		var err error
		if ctlErr := c.Control(func(fd uintptr) {
			err = syscall.SetsockoptInt(syscall.Handle(fd), level, unicastIf, value)
		}); ctlErr != nil {
			return ctlErr
		}
		return os.NewSyscallError("setsockopt", err)
	}, nil
}
