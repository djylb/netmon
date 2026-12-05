package netmon

import (
	"cmp"
	"context"
	"net"
	"net/netip"
	"slices"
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
// there is no route. ctx bounds the source probe.
func Lookup(ctx context.Context, dst netip.Addr, opts LookupOptions) (Path, error) {
	if err := ctx.Err(); err != nil {
		return Path{}, err
	}
	return lookup(ctx, dst.Unmap(), opts)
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
	return ""
}

// Addresses lists the addresses assigned to ifaces (every interface when
// ifaces is nil), ordered by interface index and prefix. An error means
// the list is incomplete.
func Addresses(ifaces []net.Interface) ([]Address, error) {
	if ifaces == nil {
		var err error
		if ifaces, err = net.Interfaces(); err != nil {
			return nil, err
		}
	}
	var out []Address
	for _, ifc := range ifaces {
		as, err := ifc.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				out = append(out, Address{Prefix: p, InterfaceIndex: ifc.Index})
			}
		}
	}
	slices.SortFunc(out, func(a, b Address) int {
		return cmp.Or(cmp.Compare(a.InterfaceIndex, b.InterfaceIndex), a.Prefix.Compare(b.Prefix))
	})
	return slices.Compact(out), nil
}

// Routes lists the specific (non-default) routes of the main routing
// table, sorted. Use DefaultRoutes for the default routes.
func Routes() ([]Route, error) {
	routes, _, err := readRoutes()
	if err != nil {
		return nil, err
	}
	return sortRoutes(routes), nil
}

// DefaultRoutes lists the default routes of the main routing table: IPv4
// before IPv6, each family by ascending metric.
func DefaultRoutes() ([]DefaultRoute, error) {
	_, defaults, err := readRoutes()
	if err != nil {
		return nil, err
	}
	for i := range defaults {
		if defaults[i].InterfaceID == "" {
			defaults[i].InterfaceID = defaults[i].Interface
		}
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

// AddressDetails lists the addresses of ifaces with their lifetimes and
// origin, as far as the platform reports them; remaining lifetimes are
// converted to deadlines relative to now. Addresses of other interfaces
// are omitted.
func AddressDetails(now time.Time, ifaces []net.Interface) ([]AddressInfo, error) {
	if len(ifaces) == 0 {
		return nil, nil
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
