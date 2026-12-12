//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package netmon

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"unsafe"
)

// Offsets of the fields of the routing message header (syscall.RtMsghdr,
// the kernel's rt_msghdr). Every BSD starts it with the message length
// (2 bytes), version and type; the rest are read from the bytes, never
// through a pointer conversion, which need not be aligned. The header's
// length, the accepted versions and the alignment of the socket addresses
// after it are each system's (rtlayout_*.go).
const (
	rtmType  = 3
	rtmIndex = int(unsafe.Offsetof(syscall.RtMsghdr{}.Index))
	rtmFlags = int(unsafe.Offsetof(syscall.RtMsghdr{}.Flags))
	rtmAddrs = int(unsafe.Offsetof(syscall.RtMsghdr{}.Addrs))
	rtmPid   = int(unsafe.Offsetof(syscall.RtMsghdr{}.Pid))
	rtmSeq   = int(unsafe.Offsetof(syscall.RtMsghdr{}.Seq))
	rtmErrno = int(unsafe.Offsetof(syscall.RtMsghdr{}.Errno))
)

// routeMessage is a decoded routing message: its header and the socket
// addresses present, by RTAX_* position (raw, as the kernel wrote them).
type routeMessage struct {
	addrs [syscall.RTAX_MAX][]byte
	index int
	flags int32
	pid   int32
	seq   int32
	errno uint32
	typ   uint8
}

// parseRouteMessages decodes the route messages of a routing socket
// read or a route table dump. Messages of other kinds are skipped.
func parseRouteMessages(b []byte) []routeMessage {
	var out []routeMessage
	for len(b) >= 4 {
		size := int(binary.NativeEndian.Uint16(b))
		if size < 4 || size > len(b) {
			break
		}
		msg := b[:size]
		b = b[size:]
		hdr := rtmHeaderLen(msg)
		if !rtmVersionOK(msg[2]) || hdr < rtmErrno+4 || hdr > size {
			continue
		}
		switch msg[rtmType] {
		case syscall.RTM_ADD, syscall.RTM_DELETE, syscall.RTM_CHANGE, syscall.RTM_GET:
		default:
			continue
		}
		m := routeMessage{
			typ:   msg[rtmType],
			index: int(binary.NativeEndian.Uint16(msg[rtmIndex:])),
			flags: int32(binary.NativeEndian.Uint32(msg[rtmFlags:])), //nolint:gosec // G115: the kernel's int field.
			pid:   int32(binary.NativeEndian.Uint32(msg[rtmPid:])),   //nolint:gosec // G115: the kernel's int field.
			seq:   int32(binary.NativeEndian.Uint32(msg[rtmSeq:])),   //nolint:gosec // G115: the kernel's int field.
			errno: binary.NativeEndian.Uint32(msg[rtmErrno:]),
		}
		present := binary.NativeEndian.Uint32(msg[rtmAddrs:])
		rest := msg[hdr:]
		for i := range syscall.RTAX_MAX {
			if present&(1<<i) == 0 {
				continue
			}
			if len(rest) == 0 {
				break
			}
			l := int(rest[0])
			step := saAlign
			if l > 0 {
				step = (l + saAlign - 1) &^ (saAlign - 1)
			}
			if l > len(rest) {
				break
			}
			m.addrs[i] = rest[:l:l]
			rest = rest[min(step, len(rest)):]
		}
		out = append(out, m)
	}
	return out
}

// sockAddr decodes an IPv4 or IPv6 socket address; a netmask (which may be
// short and carry no family) is decoded with the family of like.
func sockAddr(b []byte, like netip.Addr) netip.Addr {
	if len(b) < 2 {
		return netip.Addr{}
	}
	family := b[1]
	if like.IsValid() && family != syscall.AF_INET && family != syscall.AF_INET6 {
		family = syscall.AF_INET6
		if like.Is4() {
			family = syscall.AF_INET
		}
	}
	switch family {
	case syscall.AF_INET:
		var ip [4]byte
		if len(b) > 4 {
			copy(ip[:], b[4:])
		}
		return netip.AddrFrom4(ip)
	case syscall.AF_INET6:
		var ip [16]byte
		if len(b) > 8 {
			copy(ip[:], b[8:])
		}
		a := netip.AddrFrom16(ip)
		if a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() {
			ip[2], ip[3] = 0, 0 // the kernel embeds the scope (KAME)
			a = netip.AddrFrom16(ip)
		}
		return a
	}
	return netip.Addr{}
}

// linkIndex is the interface index of an AF_LINK socket address.
func linkIndex(b []byte) (int, bool) {
	if len(b) < 4 || b[1] != syscall.AF_LINK {
		return 0, false
	}
	return int(binary.NativeEndian.Uint16(b[2:])), true
}

// readRoutes reads the main table (sysctl NET_RT_DUMP).
func readRoutes(_ bool) ([]Route, []DefaultRoute, error) {
	rib, err := dumpRIB(func() ([]byte, error) {
		// The standard library's route table dump; its replacement lives outside it.
		//lint:ignore SA1019 the module depends on the standard library only
		//goland:noinspection GoDeprecation -- no standard-library replacement; golang.org/x/net/route would add a dependency
		return syscall.RouteRIB(syscall.NET_RT_DUMP, 0) //nolint:staticcheck // SA1019: the module depends on the standard library only.
	})
	if err != nil {
		return nil, nil, os.NewSyscallError("sysctl", err)
	}
	routes, defaults := parseRoutes(parseRouteMessages(rib), interfaceNamer(Interfaces))
	return routes, defaults, nil
}

// dumpRIB retries a table dump that grew between the kernel's size probe
// and the copy (ENOMEM); each attempt probes the size again. A table that
// keeps changing faster than it can be read fails after a few attempts.
func dumpRIB(read func() ([]byte, error)) ([]byte, error) {
	const attempts = 4
	for i := 1; ; i++ {
		rib, err := read()
		if !errors.Is(err, syscall.ENOMEM) || i == attempts {
			return rib, err
		}
	}
}

func parseRoutes(ms []routeMessage, name func(int) string) ([]Route, []DefaultRoute) {
	var routes []Route
	var defaults []DefaultRoute
	for _, m := range ms {
		if m.flags&syscall.RTF_UP == 0 || m.flags&routeSkipFlags != 0 {
			continue
		}
		dst := sockAddr(m.addrs[syscall.RTAX_DST], netip.Addr{})
		bits, ok := prefixBits(m, dst)
		blocked := m.flags&(syscall.RTF_REJECT|syscall.RTF_BLACKHOLE) != 0
		switch {
		case !ok:
		case bits == 0:
			if dst.IsUnspecified() && !blocked && m.index > 0 {
				defaults = append(defaults, defaultRoute(m, dst, name))
			}
		default:
			routes = append(routes, specificRoute(m, netip.PrefixFrom(dst, bits).Masked(), blocked))
		}
	}
	return routes, defaults
}

// prefixBits is the destination's prefix length: a host route's full
// length, or the length of its contiguous netmask (an absent or empty
// netmask is all zeros).
func prefixBits(m routeMessage, dst netip.Addr) (int, bool) {
	if !dst.IsValid() {
		return 0, false
	}
	if m.flags&syscall.RTF_HOST != 0 {
		return dst.BitLen(), true
	}
	mask := m.addrs[syscall.RTAX_NETMASK]
	if len(mask) < 2 {
		return 0, true
	}
	ones, size := net.IPMask(sockAddr(mask, dst).AsSlice()).Size()
	return ones, size != 0
}

func defaultRoute(m routeMessage, dst netip.Addr, name func(int) string) DefaultRoute {
	r := DefaultRoute{Interface: name(m.index), InterfaceIndex: m.index, IPv6: dst.Is6()}
	if m.flags&syscall.RTF_GATEWAY != 0 {
		r.Gateway = sockAddr(m.addrs[syscall.RTAX_GATEWAY], netip.Addr{})
	}
	if m.flags&ifScopeFlag != 0 {
		r.Metric = 1
	}
	return r
}

func specificRoute(m routeMessage, prefix netip.Prefix, blocked bool) Route {
	r := Route{Prefix: prefix, InterfaceIndex: m.index, OnLink: m.flags&syscall.RTF_GATEWAY == 0 && !blocked}
	gw := m.addrs[syscall.RTAX_GATEWAY]
	switch {
	case m.flags&syscall.RTF_STATIC != 0:
		if index, ok := linkIndex(gw); ok && index == m.index {
			r.Origin = OriginStatic
		}
	case r.OnLink && sockAddr(gw, netip.Addr{}).IsValid():
		// Without RTF_GATEWAY, an IP gateway is one of the interface's own
		// addresses: the kernel installs such routes for an address on a
		// point-to-point interface (the prefix route of an IPv6 address on a
		// utun, or the host route of an IPv4 one). Routes added through the
		// routing socket on a link name the link (AF_LINK) instead.
		r.Origin = OriginConnected
	}
	return r
}
