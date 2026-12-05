//go:build windows

package netmon

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"
)

func TestParseRoutesWindows(t *testing.T) {
	route := func(luid uint64, index uint32, dst string, bits uint8, hop string, metric uint32) mibRoute {
		return mibRoute{luid: luid, index: index, metric: metric, bits: bits,
			dst: toSockaddr(netip.MustParseAddr(dst)), nextHop: toSockaddr(netip.MustParseAddr(hop))}
	}
	adapters := map[uint64]adapter{
		1: {name: "{a}", ipv4Metric: 10, ipv6Metric: 5, up: true},
		2: {name: "{b}", ipv4Metric: 30, ipv6Metric: 5, up: true},
		3: {name: "{c}"},
	}
	ifaces := []net.Interface{
		{Index: 5, Name: "Wi-Fi", Flags: net.FlagUp},
		{Index: 7, Name: "Ethernet 2", Flags: net.FlagUp},
		{Index: 9, Name: "Down"},
		{Index: 1, Name: "Loopback", Flags: net.FlagUp | net.FlagLoopback},
	}
	rows := []mibRoute{
		route(2, 7, "0.0.0.0", 0, "192.0.2.1", 5),        // cost 35
		route(1, 5, "0.0.0.0", 0, "192.0.2.1", 25),       // cost 35, ordered by persistent name
		route(1, 5, "::", 0, "fe80::1", 1),               // cost 6
		route(1, 5, "0.0.0.0", 0, "0.0.0.0", 100),        // on-link
		route(3, 9, "0.0.0.0", 0, "192.0.2.9", 0),        // adapter down
		route(4, 11, "0.0.0.0", 0, "192.0.2.10", 0),      // no adapter
		route(1, 5, "192.0.2.0", 24, "0.0.0.0", 256),     // connected
		route(2, 7, "10.0.0.0", 8, "192.0.2.254", 10),    // via a gateway
		route(1, 5, "192.0.2.17", 32, "0.0.0.0", 256),    // the local address
		route(1, 5, "224.0.0.0", 4, "0.0.0.0", 256),      // multicast
		route(1, 1, "127.0.0.0", 8, "0.0.0.0", 256),      // loopback
		route(3, 9, "198.51.100.0", 24, "0.0.0.0", 256),  // interface down
		route(1, 5, "203.0.113.9", 32, "192.0.2.254", 1), // static host route
	}
	rows[6].protocol, rows[7].protocol, rows[8].protocol, rows[12].protocol = 2, 3, 2, 3
	routes, defaults := parseRoutes(rows, adapters, ifaces)
	want := []DefaultRoute{
		{Interface: "Wi-Fi", InterfaceID: "{a}", InterfaceIndex: 5, Metric: 110},
		{Gateway: netip.MustParseAddr("192.0.2.1"), Interface: "Wi-Fi", InterfaceID: "{a}", InterfaceIndex: 5, Metric: 35},
		{Gateway: netip.MustParseAddr("fe80::1"), Interface: "Wi-Fi", InterfaceID: "{a}", InterfaceIndex: 5, Metric: 6, IPv6: true},
		{Gateway: netip.MustParseAddr("192.0.2.1"), Interface: "Ethernet 2", InterfaceID: "{b}", InterfaceIndex: 7, Metric: 35},
	}
	if !slices.Equal(defaults, want) {
		t.Errorf("defaults\n got %+v\nwant %+v", defaults, want)
	}
	sorted := sortDefaults(defaults)
	if sorted[0].InterfaceID != "{a}" || sorted[1].InterfaceID != "{b}" || sorted[2].Metric != 110 || !sorted[3].IPv6 {
		t.Errorf("sorted %+v", sorted)
	}
	wantRoutes := []Route{
		{Prefix: netip.MustParsePrefix("10.0.0.0/8"), InterfaceIndex: 7, Origin: OriginStatic},
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), InterfaceIndex: 5, OnLink: true, Origin: OriginConnected},
		{Prefix: netip.MustParsePrefix("203.0.113.9/32"), InterfaceIndex: 5, Origin: OriginStatic},
	}
	if got := sortRoutes(routes); !slices.Equal(got, wantRoutes) {
		t.Errorf("routes\n got %+v\nwant %+v", got, wantRoutes)
	}
}

func TestParseAddressesWindows(t *testing.T) {
	now := time.Unix(1700000000, 0)
	row := func(addr string, bits uint8, index, origin, dad, preferred, valid uint32) mibUnicast {
		return mibUnicast{addr: toSockaddr(netip.MustParseAddr(addr)), bits: bits, index: index, origin: origin, dad: dad, preferred: preferred, valid: valid}
	}
	rows := []mibUnicast{
		row("192.0.2.5", 24, 5, 3, 4, 3600, 7200),
		row("2001:db8::5", 64, 5, 4, 3, 0, 600),
		row("2001:db8::6", 64, 5, 4, 1, 100, 100), // tentative
		row("198.51.100.1", 24, 6, 1, 4, 1<<32-1, 1<<32-1),
		row("2001:db8::7", 64, 5, 4, 4, 100, 100), // temporary, below
	}
	rows[len(rows)-1].suffixOrigin = 4
	got := parseAddresses(rows, now, map[int]bool{5: true})
	want := []AddressInfo{
		{Prefix: netip.MustParsePrefix("192.0.2.5/24"), InterfaceIndex: 5, Origin: AddressDHCP,
			Preferred: Lifetime{Known: true, Until: now.Add(3599 * time.Second)}, Valid: Lifetime{Known: true, Until: now.Add(7199 * time.Second)}},
		{Prefix: netip.MustParsePrefix("2001:db8::5/64"), InterfaceIndex: 5, Origin: AddressRA,
			Preferred: Lifetime{Known: true, Until: now}, Valid: Lifetime{Known: true, Until: now.Add(599 * time.Second)}},
	}
	if !slices.Equal(got, want) {
		t.Errorf("addresses\n got %+v\nwant %+v", got, want)
	}
}

func socketIndex(t *testing.T, c net.Conn, level int) int {
	t.Helper()
	sc, ok := c.(syscall.Conn)
	if !ok {
		t.Fatal("not a system socket")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got int
	var readErr error
	if err := raw.Control(func(fd uintptr) {
		got, readErr = syscall.GetsockoptInt(syscall.Handle(fd), level, unicastIf)
	}); err != nil {
		t.Fatal(err)
	}
	if readErr != nil {
		t.Fatal(readErr)
	}
	return got
}

// Each family's socket carries the interface index, also on a fallback
// to the other family.
func TestBindInterfaceWindowsIndex(t *testing.T) {
	lo := loopback(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	bind, err := BindInterface(lo.Name)
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	v4, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v4.Close() }()
	_, port, _ := net.SplitHostPort(v4.Addr().String())
	v6, err := lc.Listen(ctx, "tcp6", net.JoinHostPort("::1", port))
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = v6.Close() }()
	for _, c := range []struct {
		network string
		level   int
	}{{"tcp4", syscall.IPPROTO_IP}, {"tcp6", syscall.IPPROTO_IPV6}} {
		d := net.Dialer{Control: bind}
		conn, err := d.DialContext(ctx, c.network, net.JoinHostPort("localhost", port))
		if err != nil {
			t.Fatalf("%s: %v", c.network, err)
		}
		got := socketIndex(t, conn, c.level)
		_ = conn.Close()
		// Windows reports the index in host order for both options.
		if got != lo.Index {
			t.Errorf("%s: index %d, want %d", c.network, got, lo.Index)
		}
	}
}
