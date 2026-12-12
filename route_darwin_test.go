//go:build darwin

package netmon

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"syscall"
	"testing"
)

// routeMsg encodes a route message with the given socket addresses by
// RTAX position (nil entries absent).
func routeMsg(typ uint8, flags int32, index int, addrs ...[]byte) []byte {
	var present uint32
	var body []byte
	for i, a := range addrs {
		if a == nil {
			continue
		}
		present |= 1 << i
		body = append(body, a...)
		if pad := (-len(a)) & 3; pad != 0 || len(a) == 0 {
			body = append(body, make([]byte, max(pad, 4*boolInt(len(a) == 0)))...)
		}
	}
	b := append(make([]byte, syscall.SizeofRtMsghdr), body...)
	b[2], b[rtmType] = syscall.RTM_VERSION, typ
	binary.NativeEndian.PutUint16(b[rtmIndex:], uint16(index))
	binary.NativeEndian.PutUint32(b[rtmFlags:], uint32(flags))
	binary.NativeEndian.PutUint32(b[rtmAddrs:], present)
	binary.NativeEndian.PutUint16(b, uint16(len(b)))
	return b
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func inet(s string) []byte { return appendSockaddr(nil, netip.MustParseAddr(s)) }

func link(index int) []byte {
	b := make([]byte, 20)
	b[0], b[1] = 20, syscall.AF_LINK
	binary.NativeEndian.PutUint16(b[2:], uint16(index))
	return b
}

func TestParseRoutesDarwin(t *testing.T) {
	const up, gw = syscall.RTF_UP, syscall.RTF_GATEWAY
	name := func(i int) string { return []string{"", "lo0", "en0", "en1"}[i] }
	shortMask := []byte{5, 0, 0, 0, 255} // a /8 IPv4 netmask, truncated by the kernel
	rib := []byte{0}                     // shift the messages off their alignment
	for _, m := range [][]byte{
		routeMsg(syscall.RTM_GET, up|gw|syscall.RTF_STATIC, 2, inet("0.0.0.0"), inet("192.0.2.1"), []byte{}),
		routeMsg(syscall.RTM_GET, up|gw|syscall.RTF_IFSCOPE, 3, inet("0.0.0.0"), inet("198.51.100.1"), []byte{}),
		routeMsg(syscall.RTM_GET, up|gw, 2, inet("::"), inet("fe80:2::1"), inet("::")),
		routeMsg(syscall.RTM_GET, up|syscall.RTF_REJECT, 2, inet("0.0.0.0"), inet("192.0.2.9")),
		routeMsg(syscall.RTM_GET, up, 2, inet("10.0.0.0"), link(2), shortMask),
		routeMsg(syscall.RTM_GET, up|syscall.RTF_STATIC, 3, inet("172.16.0.0"), link(3), inet("255.255.0.0")),
		routeMsg(syscall.RTM_GET, up|gw|syscall.RTF_HOST, 2, inet("203.0.113.7"), inet("192.0.2.1")),
		routeMsg(syscall.RTM_GET, up|syscall.RTF_LLINFO|syscall.RTF_HOST, 2, inet("192.0.2.1"), link(2)),
		routeMsg(syscall.RTM_GET, up, 2, inet("10.1.0.0"), link(2), inet("255.0.255.0")), // not contiguous
		routeMsg(syscall.RTM_GET, 0, 2, inet("10.2.0.0"), link(2), inet("255.255.0.0")),  // down
		routeMsg(syscall.RTM_IFINFO, up, 2, inet("10.3.0.0")),
		// The kernel's prefix route of an IPv6 address on a utun names the
		// interface's link-local address, without RTF_GATEWAY.
		routeMsg(syscall.RTM_GET, up|syscall.RTF_PRCLONING, 3, inet("fd00:1::"), inet("fe80:3::1"), inet("ffff:ffff:ffff:ffff::")),
	} {
		rib = append(rib, m...)
	}
	routes, defaults := parseRoutes(parseRouteMessages(rib[1:]), name)
	wantDefaults := []DefaultRoute{
		{Gateway: netip.MustParseAddr("192.0.2.1"), Interface: "en0", InterfaceIndex: 2},
		{Gateway: netip.MustParseAddr("198.51.100.1"), Interface: "en1", InterfaceIndex: 3, Metric: 1},
		{Gateway: netip.MustParseAddr("fe80::1"), Interface: "en0", InterfaceIndex: 2, IPv6: true},
	}
	if !slices.Equal(defaults, wantDefaults) {
		t.Errorf("defaults\n got %+v\nwant %+v", defaults, wantDefaults)
	}
	wantRoutes := []Route{
		{Prefix: netip.MustParsePrefix("10.0.0.0/8"), InterfaceIndex: 2, OnLink: true},
		{Prefix: netip.MustParsePrefix("172.16.0.0/16"), InterfaceIndex: 3, OnLink: true, Origin: OriginStatic},
		{Prefix: netip.MustParsePrefix("203.0.113.7/32"), InterfaceIndex: 2},
		{Prefix: netip.MustParsePrefix("fd00:1::/64"), InterfaceIndex: 3, OnLink: true, Origin: OriginConnected},
	}
	if !slices.Equal(routes, wantRoutes) {
		t.Errorf("routes\n got %+v\nwant %+v", routes, wantRoutes)
	}
}

func TestDumpRIBRetriesGrowth(t *testing.T) {
	calls := 0
	rib, err := dumpRIB(func() ([]byte, error) {
		if calls++; calls < 3 {
			return nil, syscall.ENOMEM
		}
		return []byte{1}, nil
	})
	if err != nil || len(rib) != 1 || calls != 3 {
		t.Fatalf("dumpRIB = %v, %v after %d reads", rib, err, calls)
	}
	calls = 0
	if _, err = dumpRIB(func() ([]byte, error) { calls++; return nil, syscall.ENOMEM }); !errors.Is(err, syscall.ENOMEM) || calls != 4 {
		t.Fatalf("persistent growth: %v after %d reads", err, calls)
	}
	calls = 0
	if _, err = dumpRIB(func() ([]byte, error) { calls++; return nil, syscall.EPERM }); !errors.Is(err, syscall.EPERM) || calls != 1 {
		t.Fatalf("other error retried: %v after %d reads", err, calls)
	}
}

func TestParseRouteMessagesTruncated(t *testing.T) {
	m := routeMsg(syscall.RTM_GET, syscall.RTF_UP, 2, inet("10.0.0.0"), link(2))
	for n := range m {
		_ = parseRouteMessages(m[:n]) // must not panic
	}
	bad := slices.Clone(m)
	bad[syscall.SizeofRtMsghdr] = 200 // a socket address longer than the message
	if got := parseRouteMessages(bad); len(got) != 1 || got[0].addrs[syscall.RTAX_DST] != nil {
		t.Fatalf("overlong address: %+v", got)
	}
}

func TestGetRequest(t *testing.T) {
	for _, dst := range []string{"192.0.2.1", "2001:db8::1"} {
		b := getRequest(netip.MustParseAddr(dst), 0, 7, 9)
		ms := parseRouteMessages(b)
		if len(ms) != 1 || ms[0].typ != syscall.RTM_GET || ms[0].pid != 7 || ms[0].seq != 9 ||
			sockAddr(ms[0].addrs[syscall.RTAX_DST], netip.Addr{}) != netip.MustParseAddr(dst) ||
			!sockAddr(ms[0].addrs[syscall.RTAX_IFA], netip.Addr{}).IsUnspecified() {
			t.Fatalf("%s: %+v", dst, ms)
		}
	}
}

// Only messages that change the network trigger a comparison; the
// lookups and misses other programs cause on the routing socket do not.
func TestRouteChange(t *testing.T) {
	for typ, want := range map[byte]bool{syscall.RTM_ADD: true, syscall.RTM_DELETE: true, syscall.RTM_CHANGE: true,
		syscall.RTM_NEWADDR: true, syscall.RTM_DELADDR: true, syscall.RTM_IFINFO: true, syscall.RTM_GET: false, syscall.RTM_MISS: false} {
		if got := routeChange([]byte{0, 0, 5, typ}); got != want {
			t.Errorf("type %d: %v", typ, got)
		}
	}
	if routeChange([]byte{1}) {
		t.Error("a short message")
	}
}
