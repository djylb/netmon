# netmon

Watch the host's network and steer sockets through it, on Linux (including Android), macOS, Windows and FreeBSD, OpenBSD, NetBSD and DragonFly. Standard library only (plus an injectable clock).

- **Change awareness.** `Notify` signals a channel when interfaces, addresses or routes change (rtnetlink, the BSD routing socket, IP Helper callbacks). `Watch` combines those signals with a fallback poll, caller deadlines and system sleep detection into one sequence of checks.
- **State.** `Interfaces` lists the interfaces, also where the standard library's listing is refused (Android 11 and later). `Lookup` returns the path the host selects for a destination (interface, next hop, source address). `Addresses`, `AddressDetails` (with lifetimes and origin), `Routes` (specific routes), `DefaultRoutes` and `Egresses` read the rest.
- **Sockets.** `BindInterface` and `Mark` return `net.Dialer` controls that send through a chosen interface or set a Linux firewall mark. `JoinControls` chains them with your own.

## Use

React to network changes by re-reading what you depend on:

```go
var last []netmon.DefaultRoute
netmon.Watch(ctx, netmon.WatchOptions{}, func(c netmon.Check) time.Time {
    cur, err := netmon.DefaultRoutes()
    if err != nil {
        return time.Time{} // keep the last reading; the next check retries
    }
    if c.Woke || !slices.Equal(cur, last) {
        last = cur
        reconnect()
    }
    return time.Time{} // or the next lifetime deadline to check at
})
```

Dial out of each egress of a multi-homed host:

```go
egresses, _ := netmon.Egresses()
for _, name := range egresses {
    bind, err := netmon.BindInterface(name)
    if err != nil {
        continue
    }
    d := net.Dialer{Control: netmon.JoinControls(myPolicy, bind)}
    conn, err := d.DialContext(ctx, "tcp", addr)
    // ...
}
```

## API

- `Notify(c chan<- struct{}, opts NotifyOptions) (stop func(), error)` sends on `c` without blocking after each change. A signal means "compare again": bursts merge, and lost kernel messages produce one. `NotifyOptions.InterfaceRemoved` reports deleted interface indexes (Linux), so an interface that reuses an index can be told from the original.
- `Watch(ctx, WatchOptions, check func(Check) time.Time)` calls `check` at once, after each notification, each receive from `WatchOptions.Kick`, each poll (`Poll`, default `DefaultPoll`) and at the deadline `check` returned. `Check.Woke` reports a system sleep since the previous check. `WatchOptions.Clock` takes a `timeshim.Clock` for tests. Without notifications it polls.
- `Lookup(ctx, dst, LookupOptions) (Path, error)` returns the selected path; the zero `Path` means no route. `LookupOptions.Mark` looks up as a marked socket (Linux policy routing), and `LookupOptions.Control` applies your socket policy to the connected UDP socket used to learn the source address where the route lookup does not report it.
- `Addresses(ifaces)` lists assigned addresses with prefix lengths (all interfaces for `nil`). `AddressDetails(now, ifaces)` adds preferred and valid lifetimes, origin (manual, DHCP, router advertisement) and a kernel revision; tentative, duplicate and temporary addresses are left out.
- `Routes()` lists specific routes with their interface, whether they are on-link, and whether they are connected or static. Linux also includes specific unicast routes from policy tables consulted before main, even for rules with selectors such as a source prefix or firewall mark. `Route.Table` identifies the Linux table (254 for main) and is zero elsewhere.
- `DefaultRoutes()` lists main-table default routes, IPv4 first, by metric. `InterfaceID` is a rename-proof identifier where the platform has one. `Egresses()` lists the interfaces with a default route through a gateway.
- `BindInterface(name) (Control, error)`, `Mark(mark) Control` and `JoinControls(...Control) Control` build `net.Dialer.Control` functions. `Mark` needs `CAP_NET_ADMIN`; without it the control fails with `syscall.EPERM`.

- `Interfaces()` is `net.Interfaces`, except where the system refuses it (Android 11 and later to ordinary apps, some Linux sandboxes): there it lists the interfaces that have an address, from an address dump, up, with the loopback and point-to-point flags their addresses show and their IPv4 label as name.

Platform coverage: route reading and notifications on Linux, macOS, Windows and the BSDs; route `Lookup` and `AddressDetails` on Linux, macOS and Windows (elsewhere `Lookup` reports the source address only). On Android 11 and later an app may not subscribe to rtnetlink, so `Notify` fails and `Watch` polls; the readers use unbound netlink dumps, which Android allows.

Functions a platform cannot support return an error wrapping `errors.ErrUnsupported`.

## Tests

`go test -race ./...` runs the portable suite and the decoders of each platform's kernel messages. On Linux, the privileged test builds a dummy interface with addresses and routes in a fresh network namespace and checks notifications, readers and socket controls against it:

```sh
go test -c -o netmon.test && sudo unshare -n env NETMON_NETNS=1 ./netmon.test -test.run '^TestNetworkNamespace$'
```
