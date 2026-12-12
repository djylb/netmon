// Package netmon observes the host's network and steers sockets through
// it, on Linux (including Android), macOS, Windows and the BSDs, with the
// standard library only.
//
// Change awareness: Notify signals a channel when interfaces, addresses or
// routes change (rtnetlink, the BSD routing socket, IP Helper callbacks), and
// Watch turns those signals, a fallback poll, caller deadlines and system
// sleep detection into a single sequence of checks.
//
// State: Interfaces lists the interfaces, also where the system refuses
// the standard library's listing (Android 11 and later); Lookup returns the
// path the host selects for a destination. Addresses and AddressDetails list
// assigned addresses (the latter with lifetimes and origin). Routes lists
// specific routes, including those from Linux policy tables consulted before
// main. DefaultRoutes and Egresses report main-table defaults and their
// interfaces.
//
// Sockets: BindInterface and Mark return net.Dialer controls that send
// through a chosen interface or set a firewall mark; JoinControls chains
// them with the caller's own.
//
// Functions that a platform cannot support return an error wrapping
// errors.ErrUnsupported.
package netmon
