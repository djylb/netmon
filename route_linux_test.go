//go:build linux

package netmon

import (
	"encoding/binary"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"
)

type attr struct {
	kind  uint16
	value []byte
}

func u32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func ip(s string) []byte { return netip.MustParseAddr(s).AsSlice() }

func attrs(as ...attr) []byte {
	var b []byte
	for _, a := range as {
		b = appendAttr(b, a.kind, a.value)
	}
	return b
}

// rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags.
func newRoute(family, dstLen, table, proto, rtype byte, as ...attr) syscall.NetlinkMessage {
	data := append(make([]byte, syscall.SizeofRtMsg), attrs(as...)...)
	data[0], data[1], data[4], data[5], data[7] = family, dstLen, table, proto, rtype
	return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: syscall.RTM_NEWROUTE}, Data: data}
}

func TestParseRoutesLinux(t *testing.T) {
	const main, local = syscall.RT_TABLE_MAIN, syscall.RT_TABLE_LOCAL
	v4, v6 := byte(syscall.AF_INET), byte(syscall.AF_INET6)
	uni := byte(syscall.RTN_UNICAST)
	name := func(i int) string { return []string{"", "lo", "eth0", "wlan0", "ppp0"}[i] }
	cloned := newRoute(v4, 32, main, syscall.RTPROT_KERNEL, uni, attr{syscall.RTA_DST, ip("192.0.2.9")}, attr{syscall.RTA_OIF, u32(2)})
	binary.NativeEndian.PutUint32(cloned.Data[8:], syscall.RTM_F_CLONED)
	ms := []syscall.NetlinkMessage{
		newRoute(v4, 0, main, syscall.RTPROT_DHCP, uni, attr{syscall.RTA_GATEWAY, ip("192.168.1.1")}, attr{syscall.RTA_OIF, u32(2)}, attr{syscall.RTA_PRIORITY, u32(600)}),
		newRoute(v4, 0, main, syscall.RTPROT_DHCP, uni, attr{syscall.RTA_GATEWAY, ip("192.168.8.1")}, attr{syscall.RTA_OIF, u32(3)}, attr{syscall.RTA_PRIORITY, u32(100)}),
		newRoute(v4, 0, main, syscall.RTPROT_BOOT, uni, attr{syscall.RTA_OIF, u32(4)}, attr{syscall.RTA_PRIORITY, u32(700)}),
		newRoute(v6, 0, main, syscall.RTPROT_RA, uni, attr{syscall.RTA_GATEWAY, ip("fe80::1")}, attr{syscall.RTA_OIF, u32(3)}, attr{syscall.RTA_PRIORITY, u32(1024)}),
		newRoute(v6, 0, main, syscall.RTPROT_KERNEL, syscall.RTN_UNREACHABLE, attr{syscall.RTA_OIF, u32(1)}),
		newRoute(v4, 0, 100, syscall.RTPROT_STATIC, uni, attr{syscall.RTA_GATEWAY, ip("10.9.9.9")}, attr{syscall.RTA_OIF, u32(2)}),
		newRoute(v4, 24, main, syscall.RTPROT_KERNEL, uni, attr{syscall.RTA_DST, ip("192.168.1.0")}, attr{syscall.RTA_OIF, u32(2)}),
		newRoute(v4, 16, main, syscall.RTPROT_STATIC, uni, attr{syscall.RTA_DST, ip("10.1.0.0")}, attr{syscall.RTA_GATEWAY, ip("192.168.1.2")}, attr{syscall.RTA_OIF, u32(2)}),
		newRoute(v6, 64, main, syscall.RTPROT_KERNEL, uni, attr{syscall.RTA_DST, ip("2001:db8:1::")}, attr{syscall.RTA_OIF, u32(3)}),
		newRoute(v4, 32, local, syscall.RTPROT_KERNEL, syscall.RTN_LOCAL, attr{syscall.RTA_DST, ip("192.168.1.5")}, attr{syscall.RTA_OIF, u32(2)}),
		newRoute(v4, 8, main, syscall.RTPROT_BOOT, syscall.RTN_BLACKHOLE, attr{syscall.RTA_DST, ip("10.0.0.0")}),
		cloned,
		newRoute(v6, 0, main, syscall.RTPROT_STATIC, uni, attr{syscall.RTA_PRIORITY, u32(5)}, attr{syscall.RTA_MULTIPATH, append(
			rtnexthop(2, attr{syscall.RTA_GATEWAY, ip("fe80::a")}), rtnexthop(4)...)}),
	}
	routes, defaults, err := parseRoutes(ms, nil, name)
	if err != nil {
		t.Fatal(err)
	}
	wantDefaults := []DefaultRoute{
		{Gateway: netip.MustParseAddr("192.168.1.1"), Interface: "eth0", InterfaceIndex: 2, Metric: 600},
		{Gateway: netip.MustParseAddr("192.168.8.1"), Interface: "wlan0", InterfaceIndex: 3, Metric: 100},
		{Interface: "ppp0", InterfaceIndex: 4, Metric: 700},
		{Gateway: netip.MustParseAddr("fe80::1"), Interface: "wlan0", InterfaceIndex: 3, Metric: 1024, IPv6: true},
		{Gateway: netip.MustParseAddr("fe80::a"), Interface: "eth0", InterfaceIndex: 2, Metric: 5, IPv6: true},
		{Interface: "ppp0", InterfaceIndex: 4, Metric: 5, IPv6: true},
	}
	if !slices.Equal(defaults, wantDefaults) {
		t.Errorf("defaults\n got %+v\nwant %+v", defaults, wantDefaults)
	}
	if got := sortDefaults(slices.Clone(defaults)); got[0].Interface != "wlan0" || got[1].Interface != "eth0" || got[3].Metric != 5 {
		t.Errorf("sorted defaults %+v", got)
	}
	wantRoutes := []Route{
		{Table: main, Prefix: netip.MustParsePrefix("10.0.0.0/8")},
		{Table: main, Prefix: netip.MustParsePrefix("10.1.0.0/16"), InterfaceIndex: 2, Origin: OriginStatic},
		{Table: main, Prefix: netip.MustParsePrefix("192.168.1.0/24"), InterfaceIndex: 2, OnLink: true, Origin: OriginConnected},
		{Table: main, Prefix: netip.MustParsePrefix("2001:db8:1::/64"), InterfaceIndex: 3, OnLink: true, Origin: OriginConnected},
	}
	if got := sortRoutes(routes); !slices.Equal(got, wantRoutes) {
		t.Errorf("routes\n got %+v\nwant %+v", got, wantRoutes)
	}
}

// fib_rule_hdr: family, dst_len, src_len, tos, table, res1, res2, action, flags.
func newRule(family, table, action byte, as ...attr) syscall.NetlinkMessage {
	data := append(make([]byte, 12), attrs(as...)...)
	data[0], data[4], data[7] = family, table, action
	return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: syscall.RTM_NEWRULE}, Data: data}
}

func TestParseRulesLinux(t *testing.T) {
	const v4, v6 = syscall.AF_INET, syscall.AF_INET6
	const lookup, priority, table, mark, src = 1, 6, 15, 10, 2
	from := newRule(v6, 0, lookup, attr{table, u32(70000)}, attr{src, ip("2001:db8::")}, attr{priority, u32(32765)})
	from.Data[2] = 32
	rules := []syscall.NetlinkMessage{
		newRule(v4, 254, lookup, attr{mark, u32(1)}, attr{priority, u32(5210)}),
		newRule(v4, 52, lookup, attr{mark, u32(7)}, attr{priority, u32(5270)}),
		newRule(v4, 52, lookup, attr{priority, u32(50000)}),
		newRule(v4, 53, lookup, attr{priority, u32(40000)}),
		newRule(v4, 54, lookup, attr{priority, u32(40001)}),
		newRule(v4, 55, 2, attr{priority, u32(1)}), // FR_ACT_GOTO
		newRule(v4, 56, lookup, attr{priority, u32(39999)}),
		newRule(v4, 57, lookup), // omitted priority means zero
		newRule(v4, 253, lookup),
		newRule(v4, 255, lookup),
		newRule(v4, 0, lookup, attr{priority, u32(40000)}, attr{table, u32(254)}),
		newRule(v4, 254, lookup, attr{priority, u32(30000)}),
		from,
		newRule(v6, 52, lookup, attr{priority, u32(32766)}), // no IPv6 main rule
		newRule(v6, 53, lookup, attr{priority, u32(32767)}),
		newRule(syscall.AF_UNSPEC, 58, lookup),
		{Header: syscall.NlMsghdr{Type: syscall.RTM_NEWRULE}, Data: []byte{v4}},
		{Header: syscall.NlMsghdr{Type: syscall.NLMSG_DONE}},
	}
	got, err := parseRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	want := policyTables{v4: {52: 5270, 56: 39999, 57: 0}, v6: {70000: 32765}}
	if !maps.EqualFunc(got, want, maps.Equal) {
		t.Fatalf("tables %v, want %v", got, want)
	}
}

func TestPolicyRoutesLinux(t *testing.T) {
	const v4, v6, main, uni = syscall.AF_INET, syscall.AF_INET6, syscall.RT_TABLE_MAIN, syscall.RTN_UNICAST
	tables := policyTables{v4: {52: 5270}, v6: {70000: 3000}}
	dst := attr{syscall.RTA_DST, ip("192.0.2.0")}
	oif := attr{syscall.RTA_OIF, u32(2)}
	ms := []syscall.NetlinkMessage{
		newRoute(v4, 24, main, 0, uni, dst, oif),
		newRoute(v4, 24, 52, 0, uni, dst, oif),
		newRoute(v4, 24, 52, syscall.RTPROT_STATIC, uni, dst, oif, attr{syscall.RTA_GATEWAY, ip("198.51.100.1")}),
		newRoute(v4, 24, 52, 0, uni, dst, attr{syscall.RTA_OIF, u32(3)}),
		newRoute(v4, 0, 52, 0, uni, oif),
		newRoute(v4, 24, 52, 0, syscall.RTN_THROW, dst),
		newRoute(v4, 24, 52, 0, syscall.RTN_UNREACHABLE, dst),
		newRoute(v4, 24, main, 0, uni, dst, oif, attr{syscall.RTA_TABLE, u32(70000)}),
		newRoute(v6, 64, 52, 0, uni, attr{syscall.RTA_DST, ip("2001:db8::")}, oif),
		newRoute(v6, 64, main, 0, uni, attr{syscall.RTA_DST, ip("2001:db8::")}, oif, attr{syscall.RTA_TABLE, u32(70000)}),
	}
	routes, defaults, err := parseRoutes(ms, tables, func(int) string { return "eth0" })
	if err != nil {
		t.Fatal(err)
	}
	if len(defaults) != 0 {
		t.Errorf("policy default routes %+v", defaults)
	}
	prefix := netip.MustParsePrefix("192.0.2.0/24")
	want := []Route{
		{Prefix: prefix, InterfaceIndex: 2, Table: 52, Origin: OriginStatic},
		{Prefix: prefix, InterfaceIndex: 2, Table: main, OnLink: true},
		{Prefix: prefix, InterfaceIndex: 3, Table: 52, OnLink: true},
		{Prefix: netip.MustParsePrefix("2001:db8::/64"), InterfaceIndex: 2, Table: 70000, OnLink: true},
	}
	if got := sortRoutes(routes); !slices.Equal(got, want) {
		t.Errorf("routes\n got %+v\nwant %+v", got, want)
	}
}

// rtnexthop encodes one next hop of RTA_MULTIPATH.
func rtnexthop(index uint32, as ...attr) []byte {
	body := attrs(as...)
	b := binary.NativeEndian.AppendUint16(nil, uint16(8+len(body)))
	b = append(b, 0, 0)
	b = binary.NativeEndian.AppendUint32(b, index)
	return append(b, body...)
}

func TestRouteRequestReply(t *testing.T) {
	req := routeRequest(netip.MustParseAddr("192.0.2.1"), 0, 7)
	ms, err := syscall.ParseNetlinkMessage(req)
	if err != nil || len(ms) != 1 || ms[0].Header.Type != syscall.RTM_GETROUTE || ms[0].Data[0] != syscall.AF_INET {
		t.Fatalf("request %v %v", ms, err)
	}
	ms[0].Header.Type = syscall.RTM_NEWROUTE // the attribute parser accepts route messages by this type
	as, err := syscall.ParseNetlinkRouteAttr(&ms[0])
	if err != nil || len(as) != 2 || as[1].Attr.Type != rtaMark || attrUint32(as[1].Value) != 7 {
		t.Fatalf("request attributes %v %v", as, err)
	}
	reply := func(typ uint16, data []byte) []byte {
		b := binary.NativeEndian.AppendUint32(nil, uint32(syscall.NLMSG_HDRLEN+len(data)))
		b = binary.NativeEndian.AppendUint16(b, typ)
		b = binary.NativeEndian.AppendUint16(b, 0)
		b = binary.NativeEndian.AppendUint32(b, 1)
		b = binary.NativeEndian.AppendUint32(b, 0)
		return append(b, data...)
	}
	errno := -int32(syscall.ENETUNREACH)
	unreachable := binary.NativeEndian.AppendUint32(nil, uint32(errno))
	if _, replyErr := routeReply(reply(syscall.NLMSG_ERROR, append(unreachable, make([]byte, 16)...))); !errors.Is(replyErr, syscall.ENETUNREACH) {
		t.Fatalf("error reply: %v", replyErr)
	}
	route := newRoute(syscall.AF_INET, 32, syscall.RT_TABLE_MAIN, 0, syscall.RTN_UNICAST, attr{syscall.RTA_OIF, u32(2)}, attr{syscall.RTA_PREFSRC, ip("192.168.1.5")})
	m, err := routeReply(reply(syscall.RTM_NEWROUTE, route.Data))
	if err != nil {
		t.Fatal(err)
	}
	if r, decodeErr := decodeRoute(m); decodeErr != nil || r.path.InterfaceIndex != 2 || r.path.Source != netip.MustParseAddr("192.168.1.5") || r.path.Domain != syscall.RT_TABLE_MAIN {
		t.Fatalf("decoded %+v %v", r, decodeErr)
	}
	if _, err := routeReply(reply(syscall.RTM_NEWROUTE, nil)); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("short reply: %v", err)
	}
}

func newAddr(family, bits, flags byte, index uint32, as ...attr) syscall.NetlinkMessage {
	data := []byte{family, bits, flags, 0}
	data = binary.NativeEndian.AppendUint32(data, index)
	return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: syscall.RTM_NEWADDR}, Data: append(data, attrs(as...)...)}
}

func cacheinfo(preferred, valid, cstamp, tstamp uint32) []byte {
	return append(append(append(u32(preferred), u32(valid)...), u32(cstamp)...), u32(tstamp)...)
}

func TestParseAddressesLinux(t *testing.T) {
	now := time.Unix(1700000000, 0)
	v4, v6 := byte(syscall.AF_INET), byte(syscall.AF_INET6)
	ms := []syscall.NetlinkMessage{
		newAddr(v4, 24, 0, 2, attr{syscall.IFA_ADDRESS, ip("192.168.1.5")}, attr{syscall.IFA_LOCAL, ip("192.168.1.5")},
			attr{syscall.IFA_CACHEINFO, cacheinfo(1<<32-1, 1<<32-1, 1, 1)}),
		newAddr(v6, 64, 0, 3, attr{syscall.IFA_ADDRESS, ip("2001:db8:1::5")}, attr{ifaProto, []byte{ifaProtoRA}},
			attr{syscall.IFA_CACHEINFO, cacheinfo(100, 200, 1, 7)}),
		newAddr(v6, 64, 0, 3, attr{syscall.IFA_ADDRESS, ip("2001:db8:2::5")}, attr{ifaFlags, u32(syscall.IFA_F_DEPRECATED)},
			attr{syscall.IFA_CACHEINFO, cacheinfo(0, 50, 1, 8)}),
		newAddr(v6, 64, syscall.IFA_F_TEMPORARY, 3, attr{syscall.IFA_ADDRESS, ip("2001:db8:1::abcd")}),
		newAddr(v6, 64, 0, 3, attr{syscall.IFA_ADDRESS, ip("2001:db8:3::1")}, attr{ifaFlags, u32(syscall.IFA_F_TENTATIVE)}),
		newAddr(v4, 8, 0, 1, attr{syscall.IFA_ADDRESS, ip("127.0.0.1")}),
	}
	got := parseAddresses(ms, now, map[int]bool{2: true, 3: true})
	want := []AddressInfo{
		{Prefix: netip.MustParsePrefix("192.168.1.5/24"), InterfaceIndex: 2, Preferred: Lifetime{Known: true}, Valid: Lifetime{Known: true},
			Revision: uint64(1)<<32 | 1, HasRevision: true},
		{Prefix: netip.MustParsePrefix("2001:db8:1::5/64"), InterfaceIndex: 3, Origin: AddressRA,
			Preferred: Lifetime{Known: true, Until: now.Add(99 * time.Second)}, Valid: Lifetime{Known: true, Until: now.Add(199 * time.Second)},
			Revision: uint64(7)<<32 | 1, HasRevision: true},
		{Prefix: netip.MustParsePrefix("2001:db8:2::5/64"), InterfaceIndex: 3,
			Preferred: Lifetime{Known: true, Until: now}, Valid: Lifetime{Known: true, Until: now.Add(49 * time.Second)},
			Revision: uint64(8)<<32 | 1, HasRevision: true},
	}
	if !slices.Equal(got, want) {
		t.Errorf("addresses\n got %+v\nwant %+v", got, want)
	}
}

func TestRemovedLinks(t *testing.T) {
	msg := func(typ uint16, index uint32) []byte {
		data := make([]byte, syscall.SizeofIfInfomsg)
		binary.NativeEndian.PutUint32(data[4:], index)
		b := binary.NativeEndian.AppendUint32(nil, uint32(syscall.NLMSG_HDRLEN+len(data)))
		b = binary.NativeEndian.AppendUint16(b, typ)
		b = append(b, make([]byte, 10)...)
		return append(b, data...)
	}
	var removed []int
	removedLinks(append(append(msg(syscall.RTM_NEWLINK, 3), msg(syscall.RTM_DELLINK, 4)...), msg(syscall.RTM_DELLINK, 0)...),
		func(i int) { removed = append(removed, i) })
	if !slices.Equal(removed, []int{4}) {
		t.Fatalf("removed %v", removed)
	}
}
