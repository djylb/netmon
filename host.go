package netmon

import (
	"cmp"
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

// LookupOptions refine a route lookup. The zero value is a plain lookup.
type LookupOptions struct {
	// Control is applied to the UDP socket that Lookup connects (no
	// packet is sent) when the platform's route lookup does not report the
	// source address, so the probe obeys the caller's socket policy.
	Control Control
	// Mark looks the route up as for a socket with this firewall mark
	// (Linux SO_MARK policy routing; ignored elsewhere).
	Mark uint32
}

// Lookup returns the path the host selects for packets to dst: interface,
// next hop and source address. It returns the zero Path and no error when
// there is no route. The zone of a link-local dst selects its interface.
// ctx bounds the source probe.
//
// Linux, macOS and Windows report the whole path; other systems only the
// source address.
func Lookup(ctx context.Context, dst netip.Addr, opts LookupOptions) (Path, error) {
	if err := ctx.Err(); err != nil {
		return Path{}, err
	}
	zone := 0
	if name := dst.Zone(); name != "" {
		ifc, err := net.InterfaceByName(name)
		if index, convErr := strconv.Atoi(name); err != nil && convErr == nil {
			ifc, err = net.InterfaceByIndex(index) // a numeric zone
		}
		if err != nil {
			return Path{}, err
		}
		zone = ifc.Index
	}
	p, err := lookup(ctx, dst.Unmap(), zone, opts)
	if err != nil {
		return Path{}, err
	}
	p.NextHop, p.Source = scoped(p.NextHop, p.Interface), scoped(p.Source, p.Interface)
	return p, nil
}

// scoped gives an IPv6 link-local address the zone of its interface.
func scoped(a netip.Addr, iface string) netip.Addr {
	if iface != "" && a.Is6() && (a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast()) {
		return a.WithZone(iface)
	}
	return a
}

// probeSource is the source address the host selects for dst, from a
// connected UDP socket. Connecting sends no packet.
func probeSource(ctx context.Context, dst netip.Addr, control Control) netip.Addr {
	d := net.Dialer{Control: control}
	c, err := d.DialContext(ctx, "udp", netip.AddrPortFrom(dst, 9).String())
	if err != nil {
		return netip.Addr{}
	}
	defer func() { _ = c.Close() }()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return a.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}

func interfaceName(index int) string {
	if index <= 0 {
		return ""
	}
	if ifc, err := net.InterfaceByIndex(index); err == nil {
		return ifc.Name
	}
	ifaces, _ := interfacesFallback()
	for _, ifc := range ifaces {
		if ifc.Index == index {
			return ifc.Name
		}
	}
	return ""
}

// interfaceNamer resolves interface names for one table read: the first
// lookup lists the interfaces once and later lookups use that listing, so
// a table with many routes costs one interface dump rather than one per
// route. It reports "" for an index the listing lacks.
func interfaceNamer(list func() ([]net.Interface, error)) func(int) string {
	var names map[int]string
	return func(index int) string {
		if index <= 0 {
			return ""
		}
		if names == nil {
			names = map[int]string{}
			ifaces, _ := list()
			for _, ifc := range ifaces {
				names[ifc.Index] = ifc.Name
			}
		}
		return names[index]
	}
}

// Interfaces lists the host's interfaces as net.Interfaces does. Where the
// system refuses that listing (Android 11 and later to ordinary apps, some
// Linux sandboxes) it lists, from the addresses, the interfaces that have
// one: each is reported up, with the loopback and point-to-point flags its
// addresses show and the name of its IPv4 label (an IPv6-only interface
// has none).
func Interfaces() ([]net.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		if fallback, ferr := interfacesFallback(); ferr == nil {
			return fallback, nil
		}
	}
	return ifaces, err
}

// Addresses lists the addresses assigned to ifaces (every interface of
// Interfaces when ifaces is nil), ordered by interface index and prefix.
// An error means the list is incomplete.
func Addresses(ifaces []net.Interface) ([]Address, error) {
	out, err := addresses(ifaces)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b Address) int {
		return cmp.Or(cmp.Compare(a.InterfaceIndex, b.InterfaceIndex), a.Prefix.Compare(b.Prefix))
	})
	return slices.Compact(out), nil
}

// Routes lists specific (non-default) routes in sorted order. In addition
// to the main table, Linux includes unicast routes from policy tables
// looked up before the last main lookup of the same address family
// (priority 32766 if absent). Rules count even when they match only
// selected traffic. The local and default tables are excluded. Use
// DefaultRoutes for the default routes.
func Routes() ([]Route, error) {
	routes, _, err := readRoutes(true)
	if err != nil {
		return nil, err
	}
	return sortRoutes(routes), nil
}

// DefaultRoutes lists the default routes of the main routing table: IPv4
// before IPv6, each family by ascending metric.
func DefaultRoutes() ([]DefaultRoute, error) {
	_, defaults, err := readRoutes(false)
	if err != nil {
		return nil, err
	}
	for i := range defaults {
		r := &defaults[i]
		if r.InterfaceID == "" {
			r.InterfaceID = r.Interface
		}
		r.Gateway = scoped(r.Gateway, r.Interface)
	}
	return sortDefaults(defaults), nil
}

// Egresses lists the names of the interfaces that carry a default route
// through a gateway, of either family, sorted, once each. These are the
// interfaces a multi-homed host can spread outgoing connections over
// (see BindInterface).
func Egresses() ([]string, error) {
	defaults, err := DefaultRoutes()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range defaults {
		if r.Interface != "" && r.Gateway.IsValid() {
			out = append(out, r.Interface)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// AddressDetails lists the addresses of ifaces (every interface when ifaces
// is nil, as Interfaces lists them) with their lifetimes and origin, as far
// as the platform reports them; remaining lifetimes are converted to
// deadlines relative to now. The order is that of Addresses. It is available
// on Linux, macOS and Windows.
func AddressDetails(now time.Time, ifaces []net.Interface) ([]AddressInfo, error) {
	if ifaces == nil {
		var err error
		if ifaces, err = Interfaces(); err != nil {
			return nil, err
		}
	}
	out, err := addressDetails(now, ifaces)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b AddressInfo) int {
		return cmp.Or(cmp.Compare(a.InterfaceIndex, b.InterfaceIndex), a.Prefix.Compare(b.Prefix))
	})
	return out, nil
}
