//go:build darwin

package netmon

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"
	"unsafe"
)

// Offsets of struct rt_msghdr (net/route.h).
const (
	rtmType  = 3
	rtmIndex = 4
	rtmFlags = 8
	rtmAddrs = 12
	rtmPid   = 16
	rtmSeq   = 20
	rtmErrno = 24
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
		if msg[2] != syscall.RTM_VERSION || size < syscall.SizeofRtMsghdr {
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
		rest := msg[syscall.SizeofRtMsghdr:]
		for i := range syscall.RTAX_MAX {
			if present&(1<<i) == 0 {
				continue
			}
			if len(rest) == 0 {
				break
			}
			l := int(rest[0])
			step := (l + 3) &^ 3 // ROUNDUP to uint32
			if l == 0 {
				step = 4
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

func lookup(ctx context.Context, dst netip.Addr, zone int, opts LookupOptions) (Path, error) {
	m, err := getRoute(zoneless(dst), zone)
	if errors.Is(err, syscall.ESRCH) {
		return Path{}, nil // no route
	}
	if err != nil {
		return Path{}, err
	}
	if m.flags&(syscall.RTF_REJECT|syscall.RTF_BLACKHOLE) != 0 {
		return Path{}, nil
	}
	p := Path{InterfaceIndex: m.index, Interface: interfaceName(m.index)}
	if m.flags&syscall.RTF_IFSCOPE != 0 {
		p.Domain = uint32(m.index) //nolint:gosec // G115: a 16-bit index.
	}
	if m.flags&syscall.RTF_GATEWAY != 0 {
		p.NextHop = sockAddr(m.addrs[syscall.RTAX_GATEWAY], netip.Addr{})
	}
	// The routing socket reports the interface's address, not the
	// source address selection; ask the stack.
	p.Source = probeSource(ctx, dst, opts.Control)
	return p, nil
}

// getRoute asks the routing socket for the route to dst, on interface
// zone for a link-local dst.
func getRoute(dst netip.Addr, zone int) (routeMessage, error) {
	fd, err := syscall.Socket(syscall.AF_ROUTE, syscall.SOCK_RAW, syscall.AF_UNSPEC)
	if err != nil {
		return routeMessage{}, err
	}
	syscall.CloseOnExec(fd)
	defer func() { _ = syscall.Close(fd) }()
	tv := syscall.NsecToTimeval(recvWake.Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return routeMessage{}, err
	}
	seq := int32(fd)          //nolint:gosec // G115: a descriptor. Concurrent lookups differ by their open socket.
	pid := int32(os.Getpid()) //nolint:gosec // G115: a process id.
	if _, err := syscall.Write(fd, getRequest(dst, zone, pid, seq)); err != nil {
		return routeMessage{}, err
	}
	var buf [4096]byte
	for until := time.Now().Add(recvWake); time.Now().Before(until); {
		n, err := syscall.Read(fd, buf[:])
		if err != nil {
			return routeMessage{}, err
		}
		for _, m := range parseRouteMessages(buf[:n]) {
			if m.typ == syscall.RTM_GET && m.seq == seq && m.pid == pid {
				if m.errno != 0 {
					return routeMessage{}, syscall.Errno(uintptr(m.errno))
				}
				return m, nil
			}
		}
	}
	return routeMessage{}, syscall.ETIMEDOUT
}

// getRequest is an RTM_GET message for dst that asks for the interface
// address too.
func getRequest(dst netip.Addr, zone int, pid, seq int32) []byte {
	b := make([]byte, syscall.SizeofRtMsghdr, syscall.SizeofRtMsghdr+2*syscall.SizeofSockaddrInet6+8)
	b[2], b[rtmType] = syscall.RTM_VERSION, syscall.RTM_GET
	binary.NativeEndian.PutUint32(b[rtmAddrs:], syscall.RTA_DST|syscall.RTA_IFA)
	binary.NativeEndian.PutUint32(b[rtmPid:], uint32(pid)) //nolint:gosec // G115: the kernel's int field.
	binary.NativeEndian.PutUint32(b[rtmSeq:], uint32(seq)) //nolint:gosec // G115: the kernel's int field.
	unspecified := netip.IPv6Unspecified()
	if dst.Is4() {
		unspecified = netip.IPv4Unspecified()
	}
	b = appendSockaddr(appendSockaddr(b, dst), unspecified)
	if dst.Is6() && dst.IsLinkLocalUnicast() && zone > 0 && zone <= 0xffff {
		// The kernel takes the scope embedded in the address (KAME).
		binary.BigEndian.PutUint16(b[syscall.SizeofRtMsghdr+8+2:], uint16(zone))
	}
	binary.NativeEndian.PutUint16(b, uint16(len(b))) //nolint:gosec // G115: under 100 bytes.
	return b
}

func appendSockaddr(b []byte, a netip.Addr) []byte {
	if a.Is4() {
		sa := make([]byte, syscall.SizeofSockaddrInet4)
		sa[0], sa[1] = syscall.SizeofSockaddrInet4, syscall.AF_INET
		ip := a.As4()
		copy(sa[4:], ip[:])
		return append(b, sa...)
	}
	sa := make([]byte, syscall.SizeofSockaddrInet6)
	sa[0], sa[1] = syscall.SizeofSockaddrInet6, syscall.AF_INET6
	ip := a.As16()
	copy(sa[8:], ip[:])
	return append(b, sa...)
}

func readRoutes() ([]Route, []DefaultRoute, error) {
	// The standard library's route table dump; its replacement lives outside it.
	//lint:ignore SA1019 the module depends on the standard library only
	rib, err := syscall.RouteRIB(syscall.NET_RT_DUMP, 0) //nolint:staticcheck // SA1019: the module depends on the standard library only.
	if err != nil {
		return nil, nil, os.NewSyscallError("sysctl", err)
	}
	routes, defaults := parseRoutes(parseRouteMessages(rib), interfaceName)
	return routes, defaults, nil
}

func parseRoutes(ms []routeMessage, name func(int) string) ([]Route, []DefaultRoute) {
	var routes []Route
	var defaults []DefaultRoute
	for _, m := range ms {
		if m.flags&syscall.RTF_UP == 0 || m.flags&(syscall.RTF_LLINFO|syscall.RTF_WASCLONED|syscall.RTF_LOCAL) != 0 {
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
	if m.flags&syscall.RTF_IFSCOPE != 0 {
		r.Metric = 1
	}
	return r
}

func specificRoute(m routeMessage, prefix netip.Prefix, blocked bool) Route {
	r := Route{Prefix: prefix, InterfaceIndex: m.index, OnLink: m.flags&syscall.RTF_GATEWAY == 0 && !blocked}
	if m.flags&syscall.RTF_STATIC != 0 {
		if index, ok := linkIndex(m.addrs[syscall.RTAX_GATEWAY]); ok && index == m.index {
			r.Origin = OriginStatic
		}
	}
	return r
}

func addressDetails(now time.Time, ifaces []net.Interface) ([]AddressInfo, error) {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	syscall.CloseOnExec(fd)
	defer func() { _ = syscall.Close(fd) }()
	var out []AddressInfo
	for _, ifc := range ifaces {
		as, err := ifc.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			p, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			info := AddressInfo{Prefix: p, InterfaceIndex: ifc.Index}
			if p.Addr().Is6() {
				info, err = ipv6Details(fd, ifc.Name, info, now)
				switch {
				case errors.Is(err, errNotReady), errors.Is(err, syscall.EADDRNOTAVAIL):
					continue // not usable, or removed since the listing
				case err != nil:
					return nil, os.NewSyscallError("ioctl", err)
				}
			}
			out = append(out, info)
		}
	}
	return out, nil
}

// XNU's in6_ifreq has a name followed by a union sized by its largest
// member (icmp6_ifstat). These ioctls read the flags and the calendar
// expiration dates of an assigned address.
const (
	in6IfreqSize        = 288
	siocGetIPv6Flags    = 0xc0000000 | in6IfreqSize<<16 | 'i'<<8 | 73
	siocGetIPv6Lifetime = 0xc0000000 | in6IfreqSize<<16 | 'i'<<8 | 81
	in6Tentative        = 0x0002
	in6Duplicated       = 0x0004
	in6Detached         = 0x0008
	in6Deprecated       = 0x0010
	in6Autoconf         = 0x0040
	in6Temporary        = 0x0080
	in6Dynamic          = 0x0100
)

var errNotReady = errors.New("netmon: address not ready")

func ipv6Details(fd int, iface string, info AddressInfo, now time.Time) (AddressInfo, error) {
	var req [in6IfreqSize]byte
	copy(req[:syscall.IFNAMSIZ], iface)
	body := req[syscall.IFNAMSIZ:]
	body[0], body[1] = syscall.SizeofSockaddrInet6, syscall.AF_INET6
	copy(body[8:24], info.Prefix.Addr().AsSlice())

	flagsReq := req
	if err := ioctl(fd, siocGetIPv6Flags, &flagsReq); err != nil {
		return info, err
	}
	flags := binary.NativeEndian.Uint32(flagsReq[syscall.IFNAMSIZ:])
	if flags&(in6Tentative|in6Duplicated|in6Detached|in6Temporary) != 0 {
		return info, errNotReady
	}
	if err := ioctl(fd, siocGetIPv6Lifetime, &req); err != nil {
		return info, err
	}
	switch {
	case flags&in6Dynamic != 0:
		info.Origin = AddressDHCP
	case flags&in6Autoconf != 0:
		info.Origin = AddressRA
	default:
		info.Origin = AddressManual
	}
	info.Valid, info.Preferred = deadline(body[:8]), deadline(body[8:16])
	if flags&in6Deprecated != 0 {
		info.Preferred = Lifetime{Known: true, Until: now}
	}
	return info, nil
}

func ioctl(fd int, which uintptr, req *[in6IfreqSize]byte) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), which, uintptr(unsafe.Pointer(req))) //nolint:gosec // G103: ioctl reads the address and writes the result to the same buffer.
	if errno != 0 {
		return errno
	}
	return nil
}

// deadline decodes a time_t expiration date; 0 means infinite.
func deadline(b []byte) Lifetime {
	l := Lifetime{Known: true}
	if s := int64(binary.NativeEndian.Uint64(b)); s != 0 { //nolint:gosec // G115: the kernel's time_t.
		l.Until = time.Unix(s, 0)
	}
	return l
}
