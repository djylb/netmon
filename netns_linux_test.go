//go:build linux

package netmon

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

// TestNetworkNamespace changes a private network namespace and checks
// every reader and the notifications against it. Run it as root inside
// a fresh namespace:
//
//	go test -c -o netmon.test && sudo unshare -n env NETMON_NETNS=1 ./netmon.test -test.run '^TestNetworkNamespace$'
func TestNetworkNamespace(t *testing.T) {
	if os.Getenv("NETMON_NETNS") != "1" {
		t.Skip("set NETMON_NETNS=1 and run as root in a fresh network namespace")
	}
	ip := func(args ...string) { runIP(t, args...) }
	changed := make(chan struct{}, 1)
	removed := make(chan int, 4)
	stop, err := Notify(changed, NotifyOptions{InterfaceRemoved: func(i int) { removed <- i }})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	expectSignal := func(step string) {
		t.Helper()
		select {
		case <-changed:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no change signal", step)
		}
	}

	ip("link", "set", "lo", "up")
	ip("link", "add", "nm0", "type", "dummy")
	expectSignal("link added")
	ifc, err := net.InterfaceByName("nm0")
	if err != nil {
		t.Fatal(err)
	}
	ip("addr", "add", "192.0.2.5/24", "dev", "nm0")
	ip("addr", "add", "2001:db8:1::5/64", "dev", "nm0", "valid_lft", "300", "preferred_lft", "100", "nodad")
	ip("link", "set", "nm0", "up")
	ip("route", "add", "default", "via", "192.0.2.1", "dev", "nm0", "metric", "50")
	ip("route", "add", "203.0.113.0/24", "via", "192.0.2.2", "dev", "nm0", "proto", "static")
	ip("rule", "add", "pref", "5270", "lookup", "52")
	ip("route", "add", "198.51.100.128/25", "dev", "nm0", "table", "52", "proto", "static")
	expectSignal("addresses and routes")

	checkNamespaceState(t, ifc)

	checkBoundDial(t)
	ip("link", "del", "nm0")
	select {
	case got := <-removed:
		if got != ifc.Index {
			t.Fatalf("removed interface %d, want %d", got, ifc.Index)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no removal reported")
	}
	if defaults, readErr := DefaultRoutes(); readErr != nil || len(defaults) != 0 {
		t.Fatalf("defaults after removal %+v %v", defaults, readErr)
	}
}

func runIP(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.CommandContext(t.Context(), "ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %v: %v: %s", args, err, out)
	}
}

// checkBoundDial dials out of the interface with a mark.
func checkBoundDial(t *testing.T) {
	t.Helper()
	bind, err := BindInterface("nm0")
	if err != nil {
		t.Fatal(err)
	}
	d := net.Dialer{Control: JoinControls(Mark(7), bind)}
	c, err := d.DialContext(t.Context(), "udp4", "192.0.2.1:9")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

// checkNamespaceState checks the readers against the namespace's setup.
func checkNamespaceState(t *testing.T, ifc *net.Interface) {
	t.Helper()
	defaults, err := DefaultRoutes()
	if err != nil {
		t.Fatal(err)
	}
	want := DefaultRoute{Gateway: netip.MustParseAddr("192.0.2.1"), Interface: "nm0", InterfaceID: "nm0", InterfaceIndex: ifc.Index, Metric: 50}
	if len(defaults) != 1 || defaults[0] != want {
		t.Fatalf("defaults %+v", defaults)
	}
	if egresses, egressErr := Egresses(); egressErr != nil || !slices.Equal(egresses, []string{"nm0"}) {
		t.Fatalf("egresses %q %v", egresses, egressErr)
	}
	routes, err := Routes()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []Route{
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), InterfaceIndex: ifc.Index, Table: 254, OnLink: true, Origin: OriginConnected},
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), InterfaceIndex: ifc.Index, Table: 254, Origin: OriginStatic},
		{Prefix: netip.MustParsePrefix("198.51.100.128/25"), InterfaceIndex: ifc.Index, Table: 52, OnLink: true, Origin: OriginStatic},
	} {
		if !slices.Contains(routes, r) {
			t.Errorf("missing route %+v in %+v", r, routes)
		}
	}
	p, err := Lookup(t.Context(), netip.MustParseAddr("198.51.100.1"), LookupOptions{Mark: 7})
	if err != nil {
		t.Fatal(err)
	}
	if p.Interface != "nm0" || p.NextHop != netip.MustParseAddr("192.0.2.1") || p.Source != netip.MustParseAddr("192.0.2.5") || p.Domain != 254 {
		t.Fatalf("path %+v", p)
	}
	if p, lookupErr := Lookup(t.Context(), netip.MustParseAddr("2001:db8:2::1"), LookupOptions{}); lookupErr != nil || p != (Path{}) {
		t.Fatalf("unreachable path %+v %v", p, lookupErr)
	}
	now := time.Now()
	infos, err := AddressDetails(now, []net.Interface{*ifc})
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(infos, func(a AddressInfo) bool { return a.Prefix == netip.MustParsePrefix("2001:db8:1::5/64") })
	if i < 0 {
		t.Fatalf("addresses %+v", infos)
	}
	if v := infos[i].Valid.Until.Sub(now); v < 290*time.Second || v > 300*time.Second || !infos[i].HasRevision {
		t.Fatalf("lifetimes %+v", infos[i])
	}
}
