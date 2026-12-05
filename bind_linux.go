//go:build linux

package netmon

import (
	"net"
	"os"
	"syscall"
)

func bindInterface(name string) (Control, error) {
	if _, err := net.InterfaceByName(name); err != nil {
		return nil, err
	}
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		if ctlErr := c.Control(func(fd uintptr) { err = syscall.BindToDevice(int(fd), name) }); ctlErr != nil {
			return ctlErr
		}
		return os.NewSyscallError("setsockopt", err)
	}, nil
}
