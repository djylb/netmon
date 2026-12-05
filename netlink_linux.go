//go:build linux

package netmon

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
)

// netlinkDump reads a whole table (RTM_GETROUTE, RTM_GETADDR) with a dump
// request on an unbound socket. Unlike syscall.NetlinkRIB it does not
// bind, which Android 11 and later deny ordinary apps.
func netlinkDump(kind int) ([]syscall.NetlinkMessage, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer func() { _ = syscall.Close(fd) }()
	// The kernel always ends a dump; the timeout bounds a stuck one.
	tv := syscall.NsecToTimeval(4 * recvWake.Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return nil, err
	}
	const seq = 1
	req := make([]byte, syscall.NLMSG_HDRLEN+syscall.SizeofRtGenmsg)
	binary.NativeEndian.PutUint32(req[0:], uint32(len(req))) //nolint:gosec // G115: 17 bytes.
	binary.NativeEndian.PutUint16(req[4:], uint16(kind))     //nolint:gosec // G115: an RTM_GET* type.
	binary.NativeEndian.PutUint16(req[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[8:], seq)
	req[syscall.NLMSG_HDRLEN] = syscall.AF_UNSPEC
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}
	var out []syscall.NetlinkMessage
	buf := make([]byte, 1<<16)
	for {
		n, sender, err := syscall.Recvfrom(fd, buf, 0)
		if errors.Is(err, syscall.EINTR) {
			continue // a signal; with a receive timeout the kernel does not restart
		}
		if err != nil {
			return nil, err
		}
		if peer, ok := sender.(*syscall.SockaddrNetlink); !ok || peer.Pid != 0 {
			continue // not from the kernel
		}
		ms, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if m.Header.Seq != seq {
				continue
			}
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				return append(out, m), nil
			case syscall.NLMSG_ERROR:
				return nil, netlinkError(m.Data)
			}
			m.Data = append([]byte(nil), m.Data...) // buf is reused
			out = append(out, m)
		}
	}
}

// addresses reads the addresses of ifaces (every interface when nil) from
// an address dump, which works where package net's listing is refused.
func addresses(ifaces []net.Interface) ([]Address, error) {
	ms, err := dump(syscall.RTM_GETADDR)
	if err != nil {
		return nil, err
	}
	wanted := wantedIndexes(ifaces)
	var out []Address
	for _, m := range ms {
		if a, _, _, ok := decodeAddressAttrs(m); ok && (ifaces == nil || wanted[a.InterfaceIndex]) {
			out = append(out, a)
		}
	}
	return out, nil
}

// decodeAddressAttrs decodes an RTM_NEWADDR message into its address,
// whether it has a distinct peer (a point-to-point link) and the
// interface's label (IPv4 only).
func decodeAddressAttrs(m syscall.NetlinkMessage) (Address, bool, string, bool) {
	if m.Header.Type != syscall.RTM_NEWADDR || len(m.Data) < syscall.SizeofIfAddrmsg {
		return Address{}, false, "", false
	}
	family, bits := m.Data[0], int(m.Data[1])
	index := int(attrUint32(m.Data[4:8]))
	if family != syscall.AF_INET && family != syscall.AF_INET6 || index <= 0 {
		return Address{}, false, "", false
	}
	attrs, err := syscall.ParseNetlinkRouteAttr(&m)
	if err != nil {
		return Address{}, false, "", false
	}
	var local, peer netip.Addr
	var label string
	for _, a := range attrs {
		switch a.Attr.Type {
		case syscall.IFA_LOCAL:
			local, _ = netip.AddrFromSlice(a.Value)
		case syscall.IFA_ADDRESS:
			peer, _ = netip.AddrFromSlice(a.Value)
		case syscall.IFA_LABEL:
			label = cString(a.Value)
		}
	}
	addr := local
	if !addr.IsValid() {
		addr = peer
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return Address{}, false, "", false
	}
	p := netip.PrefixFrom(addr, min(bits, addr.BitLen()))
	return Address{Prefix: p, InterfaceIndex: index}, local.IsValid() && peer.IsValid() && local != peer, label, true
}

// interfacesFallback lists the interfaces that have an address, from an
// address dump, for systems that refuse package net's listing: Android 11
// and later deny ordinary apps RTM_GETLINK and binding a netlink socket;
// a sandbox may deny the first. Without link flags, an interface with an
// address is taken to be up, one with a loopback address to be loopback
// and one whose address has a peer to be point-to-point; names come from
// the IPv4 labels (an IPv6-only interface has none).
func interfacesFallback() ([]net.Interface, error) {
	ms, err := dump(syscall.RTM_GETADDR)
	if err != nil {
		return nil, err
	}
	var out []net.Interface
	at := map[int]int{} // interface index -> position in out
	for _, m := range ms {
		a, p2p, label, ok := decodeAddressAttrs(m)
		if !ok {
			continue
		}
		i, seen := at[a.InterfaceIndex]
		if !seen {
			i = len(out)
			at[a.InterfaceIndex] = i
			out = append(out, net.Interface{Index: a.InterfaceIndex, Flags: net.FlagUp})
		}
		ifc := &out[i]
		if ifc.Name == "" {
			ifc.Name, _, _ = strings.Cut(label, ":") // an alias label is name:alias
		}
		if a.Prefix.Addr().IsLoopback() {
			ifc.Flags |= net.FlagLoopback
		}
		if p2p {
			ifc.Flags |= net.FlagPointToPoint
		}
	}
	return out, nil
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
