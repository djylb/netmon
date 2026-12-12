package netmon

import (
	"cmp"
	"net/netip"
	"slices"
	"syscall"
	"time"
)

// Path is the route the host selects for one destination. Zero fields are
// unknown or absent: an on-link route has no NextHop, and the zero Path
// means there is no usable route. IPv6 link-local addresses carry the
// interface name as their zone.
type Path struct {
	// Interface and InterfaceIndex identify the output interface.
	Interface      string
	NextHop        netip.Addr
	Source         netip.Addr
	InterfaceIndex int
	// Domain is the routing table (Linux) or the compartment (Windows);
	// 0 elsewhere and when unknown. It is part of the path's identity:
	// it changes only when the path does.
	Domain uint32
}

// Address is an address assigned to an interface, with its prefix length.
type Address struct {
	Prefix         netip.Prefix
	InterfaceIndex int
}

// Route is one specific (non-default) routing table entry.
// OnLink routes deliver directly on the interface, without a gateway. An
// entry without a single output interface (for example a reject or a
// multipath route) has InterfaceIndex 0.
type Route struct {
	Prefix         netip.Prefix
	InterfaceIndex int
	// Table is the Linux routing table ID (254 for main), or 0 on
	// other platforms, which expose a single routing view.
	Table  uint32
	OnLink bool
	Origin RouteOrigin
}

// RouteOrigin tells how a route was created.
type RouteOrigin uint8

// Route origins. OriginOther is the zero value, so the package never names it;
// it is public for callers comparing Route.Origin.
//
//goland:noinspection GoUnusedConst
const (
	OriginOther     RouteOrigin = iota // dynamic, unknown or another protocol
	OriginConnected                    // created automatically for an address
	OriginStatic                       // installed explicitly by an administrator or program
)

// DefaultRoute is a default route of the main routing table.
type DefaultRoute struct {
	// Gateway is the next hop, with the interface name as the zone of an
	// IPv6 link-local address; invalid for an on-link default route (for
	// example over a point-to-point link).
	Gateway   netip.Addr
	Interface string
	// InterfaceID identifies the interface persistently where the
	// platform has such a name (the Windows adapter GUID name, which
	// survives renaming); elsewhere it is the interface name.
	InterfaceID    string
	InterfaceIndex int
	// IPv6 is set for the IPv6 default route (::/0).
	IPv6 bool
	// Metric orders the routes of one family; lower is preferred. On
	// macOS the primary route has 0 and interface-scoped ones 1.
	Metric uint32
}

// AddressInfo describes an assigned address with its lifetimes, as reported
// by the platform. Tentative, duplicate and IPv6 temporary (privacy)
// addresses are not reported.
type AddressInfo struct {
	Preferred Lifetime
	Valid     Lifetime
	// Prefix is the address with its prefix length (not masked).
	Prefix         netip.Prefix
	InterfaceIndex int
	// Revision changes whenever the kernel updates the address (Linux).
	// It lets a caller tell an unchanged lifetime from a rounding
	// difference of the remaining seconds. HasRevision reports whether
	// the platform supplies it.
	Revision    uint64
	HasRevision bool
	Origin      AddressOrigin
}

// AddressOrigin tells how an address was assigned.
type AddressOrigin uint8

// Address origins.
const (
	AddressUnknown AddressOrigin = iota
	AddressManual
	AddressDHCP
	AddressRA // stateless autoconfiguration from router advertisements
)

// Lifetime is an absolute deadline. A known lifetime with a zero Until is
// infinite; an unknown one says nothing.
type Lifetime struct {
	Until time.Time
	Known bool
}

// Expired reports whether the lifetime is known and has elapsed at now.
func (l Lifetime) Expired(now time.Time) bool {
	return l.Known && !l.Until.IsZero() && !l.Until.After(now)
}

// Control is the type of net.Dialer.Control and net.ListenConfig.Control.
type Control = func(network, address string, c syscall.RawConn) error

// JoinControls returns a Control that runs each non-nil control in order
// and stops at the first error; nil when there is none.
func JoinControls(controls ...Control) Control {
	controls = slices.DeleteFunc(slices.Clone(controls), func(c Control) bool { return c == nil })
	switch len(controls) {
	case 0:
		return nil
	case 1:
		return controls[0]
	}
	return func(network, address string, c syscall.RawConn) error {
		for _, control := range controls {
			if err := control(network, address, c); err != nil {
				return err
			}
		}
		return nil
	}
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	default:
		return -1
	}
}

func sortRoutes(routes []Route) []Route {
	slices.SortFunc(routes, func(a, b Route) int {
		return cmp.Or(a.Prefix.Compare(b.Prefix), cmp.Compare(a.InterfaceIndex, b.InterfaceIndex),
			cmp.Compare(a.Table, b.Table), compareBool(a.OnLink, b.OnLink), cmp.Compare(a.Origin, b.Origin))
	})
	return slices.CompactFunc(routes, func(a, b Route) bool {
		if a.Table == 0 {
			return a == b
		}
		// Keep the conservative OnLink=false when Linux entries disagree.
		return a.Prefix == b.Prefix && a.InterfaceIndex == b.InterfaceIndex && a.Table == b.Table
	})
}

// sortDefaults orders IPv4 before IPv6, then by metric, keeping the
// platform's order among equals.
func sortDefaults(routes []DefaultRoute) []DefaultRoute {
	slices.SortStableFunc(routes, func(a, b DefaultRoute) int {
		return cmp.Or(compareBool(a.IPv6, b.IPv6), cmp.Compare(a.Metric, b.Metric))
	})
	return routes
}
