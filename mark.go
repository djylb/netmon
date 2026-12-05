package netmon

// Mark returns a Control that sets the firewall mark of a socket (Linux
// SO_MARK), so policy routing and packet filters can tell the program's
// own traffic apart, for example to keep it out of a tunnel that the
// program itself serves. Setting a mark needs CAP_NET_ADMIN; without it
// the Control fails with an error matching syscall.EPERM. Mark(0) is nil.
// On other platforms the Control fails with an error wrapping
// errors.ErrUnsupported.
func Mark(mark uint32) Control {
	if mark == 0 {
		return nil
	}
	return markControl(mark)
}
