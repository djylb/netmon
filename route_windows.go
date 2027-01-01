//go:build windows

package netmon

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"syscall"
	"time"
	"unsafe"
)

var (
	iphlpapi              = syscall.NewLazyDLL("iphlpapi.dll")
	procBestInterface     = iphlpapi.NewProc("GetBestInterfaceEx")
	procBestRoute         = iphlpapi.NewProc("GetBestRoute2")
	procThreadCompartment = iphlpapi.NewProc("GetCurrentThreadCompartmentId")
	procForwardTable      = iphlpapi.NewProc("GetIpForwardTable2")
	procUnicastTable      = iphlpapi.NewProc("GetUnicastIpAddressTable")
	procFreeMIBTable      = iphlpapi.NewProc("FreeMibTable")
	procAdapterAddresses  = iphlpapi.NewProc("GetAdaptersAddresses")
)

// sockaddrInet is SOCKADDR_INET, a union of SOCKADDR_IN and SOCKADDR_IN6.
type sockaddrInet struct {
	family uint16
	_      uint16 // port
	data   [24]byte
}

func toSockaddr(a netip.Addr) sockaddrInet {
	var sa sockaddrInet
	if a.Is4() {
		sa.family = syscall.AF_INET
		copy(sa.data[:4], a.AsSlice())
	} else {
		sa.family = syscall.AF_INET6
		copy(sa.data[4:20], a.AsSlice())
	}
	return sa
}

func (s *sockaddrInet) addr() netip.Addr {
	switch s.family {
	case syscall.AF_INET:
		return netip.AddrFrom4([4]byte(s.data[:4]))
	case syscall.AF_INET6:
		return netip.AddrFrom16([16]byte(s.data[4:20]))
	default:
		return netip.Addr{}
	}
}

// mibRoute is MIB_IPFORWARD_ROW2.
type mibRoute struct {
	luid     uint64 // NET_LUID
	index    uint32
	dst      sockaddrInet
	bits     uint8
	_        [3]byte
	nextHop  sockaddrInet
	_        [12]byte // site prefix length, padding and lifetimes
	metric   uint32
	protocol uint32
	loopback uint8
	_        [11]byte
}

func lookup(ctx context.Context, dst netip.Addr, zone int, opts LookupOptions) (Path, error) {
	p, err := bestRoute(dst.WithZone(""), zone)
	if err != nil {
		const (
			errorNotFound           = 1168
			errorNetworkUnreachable = 1231
			errorHostUnreachable    = 1232
		)
		if errors.Is(err, syscall.Errno(errorNotFound)) || errors.Is(err, syscall.Errno(errorNetworkUnreachable)) ||
			errors.Is(err, syscall.Errno(errorHostUnreachable)) {
			return Path{}, nil // no route
		}
		return Path{}, os.NewSyscallError("GetBestRoute2", err)
	}
	p.Interface = interfaceName(p.InterfaceIndex)
	if !p.Source.IsValid() {
		p.Source = probeSource(ctx, dst, opts.Control)
	}
	return p, nil
}

func bestRoute(dst netip.Addr, zone int) (Path, error) {
	runtime.LockOSThread() // Both calls use the thread's compartment.
	defer runtime.UnlockOSThread()
	domain, _, _ := procThreadCompartment.Call()
	addr := toSockaddr(dst)
	if dst.Is6() && zone > 0 && uint64(zone) <= math.MaxUint32 {
		binary.NativeEndian.PutUint32(addr.data[20:], uint32(zone)) // sin6_scope_id
	}
	var index uint32
	r, _, _ := procBestInterface.Call(uintptr(unsafe.Pointer(&addr)), uintptr(unsafe.Pointer(&index))) //nolint:gosec // G103: the API reads the destination and writes the interface index.
	if r != 0 {
		return Path{}, syscall.Errno(r)
	}
	var row mibRoute
	var src sockaddrInet
	r, _, _ = procBestRoute.Call(0, uintptr(index), 0, uintptr(unsafe.Pointer(&addr)), 0, uintptr(unsafe.Pointer(&row)), uintptr(unsafe.Pointer(&src))) //nolint:gosec // G103: the API writes the route and source records.
	p := Path{InterfaceIndex: int(index), Domain: uint32(domain & math.MaxUint32)}
	if r != 0 {
		return p, syscall.Errno(r)
	}
	p.InterfaceIndex = int(row.index)
	p.Source = src.addr()
	if hop := row.nextHop.addr(); !hop.IsUnspecified() {
		p.NextHop = hop
	}
	return p, nil
}

// mibTable is the head of a MIB table: the entry count and alignment
// padding before the rows. The table memory belongs to the system.
type mibTable[T any] struct {
	count uint32
	_     uint32
	first T
}

func readTable[T any](proc *syscall.LazyProc) ([]T, func(), error) {
	var p *mibTable[T]
	r, _, _ := proc.Call(syscall.AF_UNSPEC, uintptr(unsafe.Pointer(&p))) //nolint:gosec // G103: the API writes the pointer to the table it allocates.
	if r != 0 {
		return nil, nil, os.NewSyscallError(proc.Name, syscall.Errno(r))
	}
	free := func() {
		_, _, _ = procFreeMIBTable.Call(uintptr(unsafe.Pointer(p))) //nolint:gosec // G103: the table was allocated by the API.
	}
	return unsafe.Slice(&p.first, p.count), free, nil //nolint:gosec // G103: the API supplies count rows starting at first.
}

const (
	adapterUp = 1 // IfOperStatusUp
	// GetAdaptersAddresses: skip unicast, anycast, multicast, DNS
	// servers and friendly names.
	adapterFlags = 0x2f
)

// adapterAddress is the IP_ADAPTER_ADDRESSES_LH prefix through Luid.
type adapterAddress struct {
	length     uint32
	index      uint32
	next       *adapterAddress
	name       *byte
	_          [7]unsafe.Pointer
	_          [syscall.MAX_ADAPTER_ADDRESS_LENGTH]byte
	_          [4]uint32
	status     uint32
	_          uint32            // IPv6 index
	_          [16]uint32        // zone indices
	_          unsafe.Pointer    // first prefix
	_          [2]uint64         // transmit and receive speeds
	_          [2]unsafe.Pointer // first WINS server and gateway
	ipv4Metric uint32
	ipv6Metric uint32
	luid       uint64
}

// adapter is what the route readers use of an adapter record.
type adapter struct {
	name                   string // the persistent (GUID) name
	ipv4Metric, ipv6Metric uint32
	up                     bool
}

// readAdapters reads the adapters by NET_LUID.
func readAdapters() (map[uint64]adapter, error) {
	size := uint32(16 << 10)
	for range 3 {
		bufSize := size
		buf := make([]byte, bufSize)
		head := (*adapterAddress)(unsafe.Pointer(&buf[0]))                                                                                           //nolint:gosec // G103: the API fills a byte buffer with linked records.
		status, _, _ := procAdapterAddresses.Call(syscall.AF_UNSPEC, adapterFlags, 0, uintptr(unsafe.Pointer(head)), uintptr(unsafe.Pointer(&size))) //nolint:gosec // G103: the API writes the records and the needed size.
		const errorNoData = 232
		switch {
		case status == uintptr(syscall.ERROR_BUFFER_OVERFLOW) && size > bufSize:
			continue
		case status == errorNoData || status == 0 && size == 0:
			return map[uint64]adapter{}, nil
		case status != 0:
			return nil, os.NewSyscallError("GetAdaptersAddresses", syscall.Errno(status))
		}
		out := make(map[uint64]adapter)
		for a := head; a != nil; a = a.next {
			out[a.luid] = adapter{name: adapterName(a.name), ipv4Metric: a.ipv4Metric, ipv6Metric: a.ipv6Metric, up: a.status == adapterUp}
		}
		return out, nil
	}
	return nil, os.NewSyscallError("GetAdaptersAddresses", syscall.ERROR_BUFFER_OVERFLOW)
}

func adapterName(p *byte) string {
	if p == nil {
		return ""
	}
	for i := range syscall.MAX_ADAPTER_NAME_LENGTH + 4 {
		if *(*byte)(unsafe.Add(unsafe.Pointer(p), i)) == 0 { //nolint:gosec // G103: the adapter name is a NUL-terminated string.
			return string(unsafe.Slice(p, i)) //nolint:gosec // G103: the terminator bounds the length.
		}
	}
	return ""
}

func readRoutes(_ bool) ([]Route, []DefaultRoute, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil, err
	}
	adapters, err := readAdapters()
	if err != nil {
		return nil, nil, err
	}
	rows, free, err := readTable[mibRoute](procForwardTable)
	if err != nil {
		return nil, nil, err
	}
	defer free()
	routes, defaults := parseRoutes(rows, adapters, ifaces)
	return routes, defaults, nil
}

func parseRoutes(rows []mibRoute, adapters map[uint64]adapter, ifaces []net.Interface) ([]Route, []DefaultRoute) {
	names := make(map[int]string, len(ifaces))
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp != 0 {
			names[ifc.Index] = ifc.Name
		}
	}
	markLocal(rows)
	var routes []Route
	var defaults []DefaultRoute
	for i := range rows {
		row := &rows[i]
		dst := row.dst.addr()
		switch {
		case !dst.IsValid():
		case row.bits > 0:
			if mainRoute(row, dst, names) {
				routes = append(routes, specificRoute(row, dst))
			}
		case dst.IsUnspecified():
			a, name := adapters[row.luid], names[int(row.index)]
			if a.up && name != "" {
				defaults = append(defaults, defaultRoute(row, a, name))
			}
		}
	}
	// Equal costs order by the persistent name, then the gateway.
	slices.SortFunc(defaults, func(a, b DefaultRoute) int {
		return cmp.Or(cmp.Compare(a.InterfaceID, b.InterfaceID), a.Gateway.Compare(b.Gateway))
	})
	return routes, defaults
}

const (
	ipProtoLocal   = 2 // MIB_IPPROTO_LOCAL
	ipProtoNetMgmt = 3 // MIB_IPPROTO_NETMGMT
)

// connectedMetric is the metric of a route Windows adds for an address.
const connectedMetric = 256

// markLocal gives the routes Windows added for its addresses the protocol
// that newer versions report. Windows 7 reports NETMGMT for every route and
// marks only the host and broadcast entries, as loopback ones. Newer versions
// always have a local entry, at least of the loopback interface.
func markLocal(rows []mibRoute) {
	if slices.ContainsFunc(rows, func(r mibRoute) bool { return r.protocol == ipProtoLocal }) {
		return
	}
	hosts := make(map[uint32][]netip.Addr)
	for i := range rows {
		if row := &rows[i]; row.loopback != 0 {
			row.protocol = ipProtoLocal
			hosts[row.index] = append(hosts[row.index], row.dst.addr())
		}
	}
	for i := range rows {
		row := &rows[i]
		dst := row.dst.addr()
		if row.loopback != 0 || row.bits == 0 || row.metric != connectedMetric || !dst.IsValid() || !row.nextHop.addr().IsUnspecified() {
			continue
		}
		if slices.ContainsFunc(hosts[row.index], netip.PrefixFrom(dst, int(row.bits)).Contains) {
			row.protocol = ipProtoLocal
		}
	}
}

// mainRoute reports whether a row belongs to what other platforms keep in
// their main table: not loopback, multicast or broadcast entries, not the
// host entries the stack adds for local and subnet broadcast addresses,
// and not routes of down interfaces.
func mainRoute(row *mibRoute, dst netip.Addr, up map[int]string) bool {
	return up[int(row.index)] != "" && !dst.IsLoopback() && !dst.IsMulticast() &&
		dst != netip.AddrFrom4([4]byte{255, 255, 255, 255}) &&
		(row.protocol != ipProtoLocal || int(row.bits) < dst.BitLen())
}

func specificRoute(row *mibRoute, dst netip.Addr) Route {
	r := Route{Prefix: netip.PrefixFrom(dst, int(row.bits)).Masked(), InterfaceIndex: int(row.index), OnLink: row.nextHop.addr().IsUnspecified()}
	switch row.protocol {
	case ipProtoLocal:
		r.Origin = OriginConnected
	case ipProtoNetMgmt:
		r.Origin = OriginStatic
	}
	return r
}

func defaultRoute(row *mibRoute, a adapter, name string) DefaultRoute {
	r := DefaultRoute{Interface: name, InterfaceID: a.name, InterfaceIndex: int(row.index), IPv6: row.dst.family == syscall.AF_INET6}
	if r.InterfaceID == "" {
		r.InterfaceID = name
	}
	if hop := row.nextHop.addr(); !hop.IsUnspecified() {
		r.Gateway = hop
	}
	// The effective cost adds the interface metric, saturating.
	interfaceMetric := a.ipv4Metric
	if r.IPv6 {
		interfaceMetric = a.ipv6Metric
	}
	r.Metric = uint32(min(uint64(row.metric)+uint64(interfaceMetric), math.MaxUint32))
	return r
}

// mibUnicast is MIB_UNICASTIPADDRESS_ROW. The padding before NET_LUID
// is present on both 32- and 64-bit Windows.
type mibUnicast struct {
	addr         sockaddrInet
	_            uint32
	_            uint64 // NET_LUID
	index        uint32
	origin       uint32
	suffixOrigin uint32
	valid        uint32
	preferred    uint32
	bits         uint8
	_            [3]byte
	dad          uint32
	_            uint32 // scope
	_            uint64 // creation timestamp
}

func addressDetails(now time.Time, ifaces []net.Interface) ([]AddressInfo, error) {
	rows, free, err := readTable[mibUnicast](procUnicastTable)
	if err != nil {
		return nil, err
	}
	defer free()
	return parseAddresses(rows, now, wantedIndexes(ifaces)), nil
}

func parseAddresses(rows []mibUnicast, now time.Time, wanted map[int]bool) []AddressInfo {
	const (
		dadDeprecated = 3 // IpDadStateDeprecated; below it the address is not usable
		suffixRandom  = 4 // IpSuffixOriginRandom: a temporary (privacy) address
	)
	var out []AddressInfo
	for i := range rows {
		row := &rows[i]
		index := int(row.index)
		if !wanted[index] || row.dad < dadDeprecated || row.addr.family == syscall.AF_INET6 && row.suffixOrigin == suffixRandom {
			continue
		}
		p := netip.PrefixFrom(row.addr.addr(), int(row.bits))
		if !p.IsValid() {
			continue
		}
		info := AddressInfo{Prefix: p, InterfaceIndex: index, Origin: addressOrigin(row.origin),
			Preferred: remaining(now, row.preferred), Valid: remaining(now, row.valid)}
		if row.dad == dadDeprecated {
			info.Preferred = Lifetime{Known: true, Until: now}
		}
		out = append(out, info)
	}
	return out
}

func addressOrigin(origin uint32) AddressOrigin {
	switch origin {
	case 1: // IpPrefixOriginManual
		return AddressManual
	case 3: // IpPrefixOriginDhcp
		return AddressDHCP
	case 4: // IpPrefixOriginRouterAdvertisement
		return AddressRA
	default:
		return AddressUnknown
	}
}
