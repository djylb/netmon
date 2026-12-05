//go:build linux

package netmon

import (
	"net"
	"net/netip"
	"slices"
	"testing"
)

// The address dump, which is what Android 11 and later leave an app, lists
// the addresses package net lists, and the interfaces with their IPv4
// labels as names and the loopback flag.
func TestAddressDump(t *testing.T) {
	want, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	ifaces, err := interfacesFallback()
	if err != nil {
		t.Fatal(err)
	}
	got, err := addresses(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range want {
		list, err := w.Addrs()
		if err != nil || len(list) == 0 {
			continue
		}
		for _, a := range list {
			p := netip.MustParsePrefix(a.String())
			if !slices.Contains(got, Address{Prefix: p, InterfaceIndex: w.Index}) {
				t.Errorf("%s: %v missing from the dump", w.Name, p)
			}
		}
		i := slices.IndexFunc(ifaces, func(f net.Interface) bool { return f.Index == w.Index })
		if i < 0 {
			t.Errorf("%s: not in the fallback list", w.Name)
			continue
		}
		if f := ifaces[i]; f.Flags&net.FlagLoopback != w.Flags&net.FlagLoopback || f.Name != "" && f.Name != w.Name {
			t.Errorf("%s: fallback says %q flags %v", w.Name, f.Name, f.Flags)
		}
	}
}
