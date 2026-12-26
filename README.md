# netmon

**Tells your Go program when the network of its machine changes, and sends a connection out through the interface you choose.**

A laptop moves from cable to Wi-Fi, a VPN comes up, the machine wakes from sleep: open connections are dead, but a program only learns it when they time out. The operating system knows at once, and each one tells it in its own way.

Use it when:

- a client with long-lived connections should reconnect as soon as the network changes, not a minute later;
- a server with two uplinks should test or use each of them;
- you need the default gateway, the routes or the source address towards a destination, without parsing the output of `ip` or `netstat`.

It is not for changing the network: it adds no addresses and no routes. For a plain list of interfaces and addresses, `net.Interfaces` of the standard library is enough.

What sets it apart from a loop around `net.Interfaces`:

- It waits for the notifications of the system (rtnetlink, routing sockets, IP Helper) and polls only as a safety net, or where there are none.
- It notices that the machine slept.
- One API for Linux, Android, macOS, Windows and the BSDs, without running commands.
- It also reads lifetimes and origin of addresses, metrics and gateways, and lists interfaces on Android 11 and later, where the standard library may not.

```sh
go get github.com/djylb/netmon
```

Requires Go 1.26.

## Watch for changes

`Watch` calls your function at once and after each possible change. Read what you depend on and compare:

```go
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
```

## Choose the interface

Try each interface with a default route:

```go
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
```

## Good to know

- A notification means "look again", not "this changed". Several changes can arrive as one, and some change nothing you care about.
- `Watch` blocks until its context ends. Return a time from your function to be called again at that moment, for example when an address expires.
- `Lookup` returns the whole path (interface, next hop, source) on Linux, macOS and Windows, elsewhere the source address only.
- `Mark` sets a Linux firewall mark and needs `CAP_NET_ADMIN`.
- What a system cannot do returns an error that matches `errors.ErrUnsupported`.

See the [API reference](https://pkg.go.dev/github.com/djylb/netmon) for the rest.

## License

[Apache-2.0](LICENSE)
