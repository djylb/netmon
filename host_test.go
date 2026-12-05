package netmon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func supported(t *testing.T, err error) {
	t.Helper()
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// The host readers agree with each other and with the standard library.
func TestHostState(t *testing.T) {
	defaults, err := DefaultRoutes()
	supported(t, err)
	if !slices.IsSortedFunc(defaults, func(a, b DefaultRoute) int {
		return cmp2(compareBool(a.IPv6, b.IPv6), int(a.Metric)-int(b.Metric))
	}) {
		t.Fatalf("default routes out of order: %v", defaults)
	}
	for _, r := range defaults {
		if r.InterfaceIndex <= 0 || r.Interface == "" || r.InterfaceID == "" || r.Gateway.IsValid() && r.Gateway.Is6() != r.IPv6 {
			t.Errorf("default route %+v", r)
		}
	}
	egresses, err2 := Egresses()
	if err2 != nil {
		t.Fatal(err2)
	}
	if !slices.IsSorted(egresses) || len(slices.Compact(slices.Clone(egresses))) != len(egresses) {
		t.Fatalf("egresses %q", egresses)
	}
	for _, name := range egresses {
		if _, lookupErr := net.InterfaceByName(name); lookupErr != nil {
			t.Errorf("egress %q: %v", name, lookupErr)
		}
	}
	routes, err := Routes()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range routes {
		if !r.Prefix.IsValid() || r.Prefix.Bits() == 0 || r.Prefix != r.Prefix.Masked() {
			t.Errorf("route %+v", r)
		}
	}
	addrs, err := Addresses(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(addrs, func(a Address) bool { return a.Prefix.Addr().IsLoopback() }) {
		t.Errorf("no loopback address in %v", addrs)
	}
	t.Logf("%d default routes, %d egresses, %d routes, %d addresses", len(defaults), len(egresses), len(routes), len(addrs))
}

func cmp2(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}

func TestLookup(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	p, err := Lookup(ctx, netip.MustParseAddr("127.0.0.1"), LookupOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Source.IsValid() && !p.Source.IsLoopback() {
		t.Errorf("loopback path %+v", p)
	}
	for _, dst := range []string{"192.0.2.1", "2001:db8::1"} {
		p, err := Lookup(ctx, netip.MustParseAddr(dst), LookupOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if p.InterfaceIndex != 0 && p.Interface == "" {
			t.Errorf("%s: unnamed interface in %+v", dst, p)
		}
		t.Logf("%s: %+v", dst, p)
	}
	cancel()
	if _, err := Lookup(ctx, netip.MustParseAddr("192.0.2.1"), LookupOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled lookup: %v", err)
	}
}

func TestAddressDetails(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	got, err := AddressDetails(now, ifaces)
	supported(t, err)
	for _, a := range got {
		if !a.Prefix.IsValid() || a.InterfaceIndex <= 0 {
			t.Errorf("address %+v", a)
		}
		if a.Valid.Expired(now) {
			t.Errorf("expired address reported: %+v", a)
		}
	}
	if none, err := AddressDetails(now, []net.Interface{}); none != nil || err != nil {
		t.Fatalf("no interfaces: %v, %v", none, err)
	}
	if all, err := AddressDetails(now, nil); err != nil || len(all) != len(got) {
		t.Fatalf("all interfaces: %d, %v; want %d", len(all), err, len(got))
	}
	t.Logf("%d addresses", len(got))
}
