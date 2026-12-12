//go:build linux

package netmon

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// Linux UAPI constants absent from syscall.
const (
	rtmLookupTable = 0x1000 // RTM_F_LOOKUP_TABLE
	frActToTbl     = 1
	fraPriority    = 6
	fraTable       = 15
	rtaMark        = 16
	rtaVia         = 18
	rtaEncapType   = 21
	rtaEncap       = 22
	rtaNHID        = 30
	ifaFlags       = 8
	ifaProto       = 11
	ifaProtoRA     = 2
)

func lookup(ctx context.Context, dst netip.Addr, zone int, opts LookupOptions) (Path, error) {
	m, err := lookupRoute(dst.WithZone(""), zone, opts.Mark)
	if err != nil {
		if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EACCES) {
			return Path{}, nil
		}
		return Path{}, err
	}
	if rtype := m.Data[7]; rtype != syscall.RTN_UNICAST && rtype != syscall.RTN_LOCAL {
		return Path{}, nil
	}
	r, err := decodeRoute(m)
	if err != nil {
		return Path{}, err
	}
	p := r.path
	p.Interface = interfaceName(p.InterfaceIndex)
	if !p.Source.IsValid() {
		p.Source = probeSource(ctx, dst, opts.Control)
	}
	return p, nil
}

func lookupRoute(dst netip.Addr, zone int, mark uint32) (syscall.NetlinkMessage, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return syscall.NetlinkMessage{}, err
	}
	defer func() { _ = syscall.Close(fd) }()
	tv := syscall.NsecToTimeval(recvWake.Nanoseconds())
	if err = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return syscall.NetlinkMessage{}, err
	}
	if err = syscall.Sendto(fd, routeRequest(dst, zone, mark), 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return syscall.NetlinkMessage{}, err
	}
	var buf [4096]byte
	n, sender, err := syscall.Recvfrom(fd, buf[:], 0)
	if err != nil {
		return syscall.NetlinkMessage{}, err
	}
	if peer, ok := sender.(*syscall.SockaddrNetlink); !ok || peer.Pid != 0 {
		return syscall.NetlinkMessage{}, syscall.EINVAL
	}
	return routeReply(buf[:n])
}

func routeRequest(dst netip.Addr, zone int, mark uint32) []byte {
	req := make([]byte, syscall.NLMSG_HDRLEN+syscall.SizeofRtMsg, 64)
	req[16], req[17] = syscall.AF_INET6, 128
	if dst.Is4() {
		req[16], req[17] = syscall.AF_INET, 32
		binary.NativeEndian.PutUint32(req[24:28], rtmLookupTable)
	}
	req = appendAttr(req, syscall.RTA_DST, dst.AsSlice())
	if zone > 0 && uint64(zone) <= math.MaxUint32 {
		req = appendAttr(req, syscall.RTA_OIF, binary.NativeEndian.AppendUint32(nil, uint32(zone)))
	}
	if mark != 0 {
		req = appendAttr(req, rtaMark, binary.NativeEndian.AppendUint32(nil, mark))
	}
	binary.NativeEndian.PutUint32(req[:4], uint32(len(req))) //nolint:gosec // G115: at most 64 bytes.
	binary.NativeEndian.PutUint16(req[4:6], syscall.RTM_GETROUTE)
	binary.NativeEndian.PutUint16(req[6:8], syscall.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(req[8:12], 1)
	return req
}

func routeReply(b []byte) (syscall.NetlinkMessage, error) {
	ms, err := syscall.ParseNetlinkMessage(b)
	if err != nil || len(ms) != 1 || ms[0].Header.Seq != 1 {
		return syscall.NetlinkMessage{}, syscall.EINVAL
	}
	m := ms[0]
	switch {
	case m.Header.Type == syscall.RTM_NEWROUTE && len(m.Data) >= syscall.SizeofRtMsg:
		return m, nil
	case m.Header.Type == syscall.NLMSG_ERROR && len(m.Data) >= 4:
		return syscall.NetlinkMessage{}, netlinkError(m.Data)
	default:
		return syscall.NetlinkMessage{}, syscall.EINVAL
	}
}

// netlinkError is the error of an NLMSG_ERROR message: the kernel sends
// errno as a negative, two's-complement int32.
func netlinkError(data []byte) error {
	if len(data) < 4 {
		return syscall.EINVAL
	}
	code := uint32(0) - binary.NativeEndian.Uint32(data[:4])
	if code == 0 || code > math.MaxInt32 {
		return syscall.EINVAL
	}
	return syscall.Errno(code)
}

func appendAttr(b []byte, kind uint16, v []byte) []byte {
	size := syscall.SizeofRtAttr + len(v)                 // callers pass fixed-size fields
	b = binary.NativeEndian.AppendUint16(b, uint16(size)) //nolint:gosec // G115: a fixed-size field.
	b = binary.NativeEndian.AppendUint16(b, kind)
	b = append(b, v...)
	var pad [3]byte
	return append(b, pad[:(-size)&3]...)
}

// route is one decoded route message. A source-, TOS- or
// next-hop-specific entry is not on-link: it cannot prove direct delivery
// for all traffic to its destination.
type route struct {
	path   Path
	prefix netip.Prefix
	// hops are the next hops of a multipath route (RTA_MULTIPATH).
	hops   []Path
	metric uint32
	onLink bool
}

func decodeRoute(m syscall.NetlinkMessage) (route, error) {
	if len(m.Data) < syscall.SizeofRtMsg {
		return route{}, syscall.EINVAL
	}
	as, err := syscall.ParseNetlinkRouteAttr(&m)
	if err != nil {
		return route{}, err
	}
	r := route{path: Path{Domain: uint32(m.Data[4])},
		onLink: m.Data[7] == syscall.RTN_UNICAST && m.Data[2] == 0 && m.Data[3] == 0}
	if m.Data[0] == syscall.AF_INET {
		r.prefix = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	} else {
		r.prefix = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	}
	for _, a := range as {
		switch a.Attr.Type {
		case syscall.RTA_DST:
			dst, _ := netip.AddrFromSlice(a.Value)
			r.prefix = netip.PrefixFrom(dst, int(m.Data[1])).Masked()
		case syscall.RTA_OIF:
			r.path.InterfaceIndex = int(attrUint32(a.Value))
		case syscall.RTA_TABLE:
			r.path.Domain = attrUint32(a.Value)
		case syscall.RTA_PRIORITY:
			r.metric = attrUint32(a.Value)
		case syscall.RTA_GATEWAY:
			r.path.NextHop, _ = netip.AddrFromSlice(a.Value)
			r.onLink = false
		case rtaVia:
			r.onLink = false
			if len(a.Value) > 2 {
				r.path.NextHop, _ = netip.AddrFromSlice(a.Value[2:]) // struct rtvia starts with the family
			}
		case syscall.RTA_MULTIPATH:
			r.onLink = false
			r.hops = nextHops(a.Value, r.path.Domain)
		case rtaEncapType, rtaEncap, rtaNHID:
			r.onLink = false
		case syscall.RTA_PREFSRC:
			r.path.Source, _ = netip.AddrFromSlice(a.Value)
		}
	}
	return r, nil
}

// nextHops decodes the struct rtnexthop entries of RTA_MULTIPATH, each
// followed by its own attributes.
func nextHops(b []byte, domain uint32) []Path {
	const sizeofRtNexthop = 8 // len (2), flags, hops, ifindex (4)
	var hops []Path
	for len(b) >= sizeofRtNexthop {
		size := int(binary.NativeEndian.Uint16(b))
		if size < sizeofRtNexthop || size > len(b) {
			break
		}
		const deadOrDown = 0x1 | 0x10 // RTNH_F_DEAD, RTNH_F_LINKDOWN
		usable := b[2]&deadOrDown == 0
		hop := Path{InterfaceIndex: int(int32(binary.NativeEndian.Uint32(b[4:]))), Domain: domain} //nolint:gosec // G115: the kernel's int ifindex.
		for rest := b[sizeofRtNexthop:size]; len(rest) >= syscall.SizeofRtAttr; {
			l := int(binary.NativeEndian.Uint16(rest))
			if l < syscall.SizeofRtAttr || l > len(rest) {
				break
			}
			switch value := rest[syscall.SizeofRtAttr:l]; binary.NativeEndian.Uint16(rest[2:]) {
			case syscall.RTA_GATEWAY:
				hop.NextHop, _ = netip.AddrFromSlice(value)
			case rtaVia:
				if len(value) > 2 {
					hop.NextHop, _ = netip.AddrFromSlice(value[2:]) // struct rtvia starts with the family
				}
			}
			rest = rest[min((l+3)&^3, len(rest)):]
		}
		if usable {
			hops = append(hops, hop)
		}
		b = b[min((size+3)&^3, len(b)):]
	}
	return hops
}

func attrUint32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return binary.NativeEndian.Uint32(b[:4])
}

// dump reads a table, again when a change interrupted the dump.
func dump(kind int) ([]syscall.NetlinkMessage, error) {
	var err error
	for range 3 {
		var ms []syscall.NetlinkMessage
		if ms, err = dumpOnce(kind); !errors.Is(err, syscall.EINTR) {
			return ms, err
		}
	}
	return nil, err
}

func dumpOnce(kind int) ([]syscall.NetlinkMessage, error) {
	ms, err := netlinkDump(kind)
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		const dumpInterrupted = 0x10 // NLM_F_DUMP_INTR
		if m.Header.Flags&dumpInterrupted != 0 || m.Header.Type == syscall.NLMSG_DONE && attrUint32(m.Data) != 0 {
			return nil, syscall.EINTR
		}
	}
	return ms, nil
}

// policyTables maps address family and table ID to the earliest lookup
// priority. A nil map selects only main.
type policyTables map[byte]map[uint32]uint32

func parseRules(ms []syscall.NetlinkMessage) (policyTables, error) {
	families := policyTables{syscall.AF_INET: {}, syscall.AF_INET6: {}}
	for _, m := range ms {
		if m.Header.Type != syscall.RTM_NEWRULE || len(m.Data) < syscall.SizeofRtMsg || m.Data[7] != frActToTbl {
			continue
		}
		tables := families[m.Data[0]]
		if tables == nil {
			continue
		}
		table, priority, err := decodeRule(m)
		if err != nil {
			return nil, err
		}
		// Lower numbers run first. An early, mark-specific main lookup
		// must not hide a table consulted before a later main lookup.
		if table == syscall.RT_TABLE_MAIN {
			tables[table] = max(tables[table], priority)
		} else if prev, ok := tables[table]; !ok || priority < prev {
			tables[table] = priority
		}
	}
	for _, tables := range families {
		main, ok := tables[syscall.RT_TABLE_MAIN]
		if !ok {
			main = 32766
		}
		delete(tables, syscall.RT_TABLE_LOCAL)
		delete(tables, syscall.RT_TABLE_DEFAULT)
		delete(tables, syscall.RT_TABLE_UNSPEC)
		for table, priority := range tables {
			if priority >= main {
				delete(tables, table)
			}
		}
	}
	return families, nil
}

// decodeRule reads a lookup rule regardless of its traffic selectors.
// fib_rule_hdr and rtmsg are both 12 bytes followed by aligned attributes.
// ParseNetlinkRouteAttr only recognizes the latter, so adjust the local copy.
func decodeRule(m syscall.NetlinkMessage) (uint32, uint32, error) {
	m.Header.Type = syscall.RTM_NEWROUTE
	as, err := syscall.ParseNetlinkRouteAttr(&m)
	if err != nil {
		return 0, 0, err
	}
	table := uint32(m.Data[4])
	var priority uint32 // The kernel omits FRA_PRIORITY for priority zero.
	for _, a := range as {
		switch a.Attr.Type {
		case fraPriority:
			priority = attrUint32(a.Value)
		case fraTable:
			table = attrUint32(a.Value)
		}
	}
	return table, priority, nil
}

func readRoutes(includePolicy bool) ([]Route, []DefaultRoute, error) {
	var tables policyTables
	if includePolicy {
		// Policy tables are best effort: where rules cannot be read (some
		// sandboxed apps), the main table alone still describes the host.
		if rules, err := dump(syscall.RTM_GETRULE); err == nil {
			tables, _ = parseRules(rules)
		}
	}
	ms, err := dump(syscall.RTM_GETROUTE)
	if err != nil {
		return nil, nil, err
	}
	return parseRoutes(ms, tables, interfaceNamer(Interfaces))
}

func parseRoutes(ms []syscall.NetlinkMessage, tables policyTables, name func(int) string) ([]Route, []DefaultRoute, error) {
	var routes []Route
	var defaults []DefaultRoute
	for _, m := range ms {
		if m.Header.Type != syscall.RTM_NEWROUTE || len(m.Data) < syscall.SizeofRtMsg ||
			m.Data[0] != syscall.AF_INET && m.Data[0] != syscall.AF_INET6 || attrUint32(m.Data[8:])&syscall.RTM_F_CLONED != 0 {
			continue
		}
		r, err := decodeRoute(m)
		if err != nil {
			return nil, nil, err
		}
		if r.prefix.Bits() == 0 {
			if r.path.Domain == syscall.RT_TABLE_MAIN && m.Data[7] == syscall.RTN_UNICAST {
				defaults = appendDefaults(defaults, r, m.Data[0] == syscall.AF_INET6, name)
			}
			continue
		}
		if r.path.Domain != syscall.RT_TABLE_MAIN {
			if _, ok := tables[m.Data[0]][r.path.Domain]; !ok || m.Data[7] != syscall.RTN_UNICAST {
				continue
			}
		}
		hr := Route{Prefix: r.prefix, InterfaceIndex: r.path.InterfaceIndex, Table: r.path.Domain, OnLink: r.onLink}
		switch m.Data[5] {
		case syscall.RTPROT_KERNEL:
			hr.Origin = OriginConnected
		case syscall.RTPROT_STATIC:
			hr.Origin = OriginStatic
		}
		routes = append(routes, hr)
	}
	return routes, defaults, nil
}

// appendDefaults adds a default route, one per next hop of a multipath
// route.
func appendDefaults(defaults []DefaultRoute, r route, ipv6 bool, name func(int) string) []DefaultRoute {
	hops := r.hops
	if len(hops) == 0 {
		hops = []Path{r.path}
	}
	for _, hop := range hops {
		if hop.InterfaceIndex > 0 {
			defaults = append(defaults, DefaultRoute{Gateway: hop.NextHop, Interface: name(hop.InterfaceIndex),
				InterfaceIndex: hop.InterfaceIndex, Metric: r.metric, IPv6: ipv6})
		}
	}
	return defaults
}

func addressDetails(now time.Time, ifaces []net.Interface) ([]AddressInfo, error) {
	ms, err := dump(syscall.RTM_GETADDR)
	if err != nil {
		return nil, err
	}
	return parseAddresses(ms, now, wantedIndexes(ifaces)), nil
}

func parseAddresses(ms []syscall.NetlinkMessage, now time.Time, wanted map[int]bool) []AddressInfo {
	var out []AddressInfo
	for _, m := range ms {
		if m.Header.Type != syscall.RTM_NEWADDR || len(m.Data) < syscall.SizeofIfAddrmsg {
			continue
		}
		if index := int(attrUint32(m.Data[4:8])); wanted[index] {
			if a, ok := decodeAddress(m, now); ok {
				a.InterfaceIndex = index
				out = append(out, a)
			}
		}
	}
	return out
}

func decodeAddress(m syscall.NetlinkMessage, now time.Time) (AddressInfo, bool) {
	as, err := syscall.ParseNetlinkRouteAttr(&m)
	if err != nil {
		return AddressInfo{}, false
	}
	var addr, local netip.Addr
	var info AddressInfo
	flags := uint32(m.Data[2])
	for _, a := range as {
		switch a.Attr.Type {
		case syscall.IFA_LOCAL:
			local, _ = netip.AddrFromSlice(a.Value)
		case syscall.IFA_ADDRESS:
			addr, _ = netip.AddrFromSlice(a.Value)
		case ifaFlags:
			flags = attrUint32(a.Value)
		case ifaProto:
			// Protocol tags outside the kernel-reserved values have
			// administrator-defined meanings.
			if len(a.Value) != 0 && a.Value[0] == ifaProtoRA {
				info.Origin = AddressRA
			}
		case syscall.IFA_CACHEINFO:
			if len(a.Value) >= 16 {
				info.Preferred = remaining(now, attrUint32(a.Value[:4]))
				info.Valid = remaining(now, attrUint32(a.Value[4:8]))
				info.Revision = binary.NativeEndian.Uint64(a.Value[8:16])
				info.HasRevision = true
			}
		}
	}
	if flags&(syscall.IFA_F_DADFAILED|syscall.IFA_F_TENTATIVE) != 0 ||
		m.Data[0] == syscall.AF_INET6 && flags&syscall.IFA_F_TEMPORARY != 0 {
		return AddressInfo{}, false
	}
	if flags&syscall.IFA_F_DEPRECATED != 0 {
		info.Preferred = Lifetime{Known: true, Until: now}
	}
	if local.IsValid() {
		addr = local
	}
	info.Prefix = netip.PrefixFrom(addr, int(m.Data[1]))
	return info, info.Prefix.IsValid()
}
