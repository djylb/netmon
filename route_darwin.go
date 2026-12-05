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

func lookup(ctx context.Context, dst netip.Addr, zone int, opts LookupOptions) (Path, error) {
	m, err := getRoute(dst.WithZone(""), zone)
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
	// No Domain: RTF_IFSCOPE marks the route the lookup matched, and a
	// scoped clone appears for the same path once a socket connects
	// through it, so the flag changes while the path does not.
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
