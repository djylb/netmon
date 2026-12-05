package netmon

// BindInterface returns a Control that makes a socket send through the
// named interface, whatever the routing table prefers: SO_BINDTODEVICE on
// Linux, IP_BOUND_IF and IPV6_BOUND_IF on macOS, IP_UNICAST_IF and
// IPV6_UNICAST_IF on Windows. Use it as net.Dialer.Control (with
// JoinControls to add the caller's own socket policy) to dial out of one
// egress of a multi-homed host. The interface is resolved now; a
// replacement interface with the same name needs a new Control. Other
// platforms return an error wrapping errors.ErrUnsupported.
func BindInterface(name string) (Control, error) {
	return bindInterface(name)
}
