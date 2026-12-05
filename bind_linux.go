//go:build linux

package netmon

import (
	"errors"
	"net"
	"os"
	"syscall"
)

const soBindToIfindex = 62 // SO_BINDTOIFINDEX, Linux 5.0

func bindInterface(name string) (Control, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		if ctlErr := c.Control(func(fd uintptr) {
			// Bind by index so that a replacement interface with the
			// same name is not followed, as on other platforms.
			err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soBindToIfindex, ifi.Index)
			if errors.Is(err, syscall.ENOPROTOOPT) {
				err = syscall.BindToDevice(int(fd), name)
			}
		}); ctlErr != nil {
			return ctlErr
		}
		return os.NewSyscallError("setsockopt", err)
	}, nil
}
