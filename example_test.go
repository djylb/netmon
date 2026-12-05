package netmon_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"github.com/djylb/netmon"
)

// Watch re-reads what the program depends on after every change and acts
// only when it differs.
func ExampleWatch() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var last []netmon.DefaultRoute
	netmon.Watch(ctx, netmon.WatchOptions{}, func(c netmon.Check) time.Time {
		cur, err := netmon.DefaultRoutes()
		if err != nil {
			return time.Time{} // keep the last reading; the next check retries
		}
		if c.Woke || !slices.Equal(cur, last) {
			// Reconnect, re-resolve or re-probe here.
			last = cur
		}
		return time.Time{}
	})
}

// Spread connections over every interface with a default route.
func ExampleBindInterface() {
	egresses, err := netmon.Egresses()
	if err != nil {
		return
	}
	for _, name := range egresses {
		bind, err := netmon.BindInterface(name)
		if err != nil {
			continue
		}
		d := net.Dialer{Control: bind}
		c, err := d.DialContext(context.Background(), "tcp", "example.com:443")
		if err == nil {
			_ = c.Close()
		}
	}
}

func ExampleLookup() {
	p, err := netmon.Lookup(context.Background(), netip.MustParseAddr("192.0.2.1"), netmon.LookupOptions{})
	if err != nil {
		return
	}
	_ = p.Source // the address peers see for traffic over this path
}

func ExampleJoinControls() {
	policy := func(network, _ string, _ syscall.RawConn) error {
		fmt.Println("policy for", network)
		return nil
	}
	// Mark(0) is nil and skipped; use the result as net.Dialer.Control.
	control := netmon.JoinControls(policy, netmon.Mark(0))
	_ = control("udp4", "192.0.2.1:9", nil)
	// Output: policy for udp4
}

func ExampleLifetime_Expired() {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, l := range []netmon.Lifetime{
		{},
		{Known: true},
		{Known: true, Until: now.Add(time.Minute)},
		{Known: true, Until: now},
	} {
		fmt.Println(l.Expired(now))
	}
	// Output:
	// false
	// false
	// false
	// true
}
