//go:build !linux

package netmon

import (
	"errors"
	"net"
	"net/netip"
)

// addresses reads the addresses of ifaces (every interface when nil)
// through package net, skipping an interface whose addresses cannot be
// read: one removed since the listing.
func addresses(ifaces []net.Interface) ([]Address, error) {
	if ifaces == nil {
		var err error
		if ifaces, err = Interfaces(); err != nil {
			return nil, err
		}
	}
	var out []Address
	for _, ifc := range ifaces {
		as, err := ifc.Addrs()
		if err != nil {
			continue // removed since the listing, or unreadable: list the rest
		}
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				out = append(out, Address{Prefix: p, InterfaceIndex: ifc.Index})
			}
		}
	}
	return out, nil
}

// interfacesFallback has nothing to fall back to outside Linux.
func interfacesFallback() ([]net.Interface, error) { return nil, errors.ErrUnsupported }
