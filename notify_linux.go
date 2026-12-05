//go:build linux

package netmon

import (
	"encoding/binary"
	"io"
	"math"
	"os"
	"syscall"
)

// rtnetlink multicast groups (linux/rtnetlink.h RTMGRP_*; not in syscall).
const (
	rtmgrpLink       = 0x1
	rtmgrpIPv4Ifaddr = 0x10
	rtmgrpIPv4Route  = 0x40
	rtmgrpIPv4Rule   = 0x80
	rtmgrpIPv6Ifaddr = 0x100
	rtmgrpIPv6Route  = 0x400
	rtmgrpIPv6Rule   = 1 << (19 - 1) // RTNLGRP_IPV6_RULE
)

// notify subscribes to rtnetlink link, address, route and rule changes.
func notify(c chan<- struct{}, opts NotifyOptions) (func(), error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	groups := uint32(rtmgrpLink | rtmgrpIPv4Ifaddr | rtmgrpIPv6Ifaddr | rtmgrpIPv4Route | rtmgrpIPv6Route | rtmgrpIPv4Rule | rtmgrpIPv6Rule)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: groups}); err != nil {
		_ = syscall.Close(fd)
		return nil, os.NewSyscallError("bind", err)
	}
	return watchSocket(c, fd, func(fd int, buf []byte) (int, error) {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if n <= 0 && err == nil {
			return 0, io.EOF
		}
		if err == nil && opts.InterfaceRemoved != nil {
			removedLinks(buf[:n], opts.InterfaceRemoved)
		}
		return n, err
	}, nil)
}

// removedLinks reports the interface of each RTM_DELLINK message.
func removedLinks(b []byte, removed func(int)) {
	ms, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return
	}
	for _, m := range ms {
		if m.Header.Type == syscall.RTM_DELLINK && len(m.Data) >= syscall.SizeofIfInfomsg {
			if index := binary.NativeEndian.Uint32(m.Data[4:8]); index > 0 && index <= math.MaxInt32 {
				removed(int(index))
			}
		}
	}
}
