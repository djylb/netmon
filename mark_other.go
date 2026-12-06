//go:build !linux

package netmon

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
)

func markControl(_ uint32) Control {
	return func(string, string, syscall.RawConn) error {
		return fmt.Errorf("netmon: socket marks on %s: %w", runtime.GOOS, errors.ErrUnsupported)
	}
}
